# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Spend limits that hold once prices are wired (oaf-runner#74): the price source and its hold,
the conservative per-call ceiling, in-flight reservations that survive a broker restart, and a
total re-read from M04 that is merged, never overwritten.

Every broker-level case goes through the real ``Broker`` with the broker token, as anything in the
box would, over the harness's M04 (``UsageRows``). Each test names the fault it catches.
"""

import asyncio
import json
import os
from collections.abc import AsyncIterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m04_providers import GetPrices, ModelPrice, PriceAnswer
from oaf_kernel.db import current_tenant_context
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.journal import (
    JOURNAL_NAME,
    FileJournal,
    JournalUnavailable,
    MemoryJournal,
)
from oaf_runner.broker.spend import (
    LONG_CONTEXT_BYTES,
    TOOL_OVERHEAD_TOKENS,
    Ceiling,
    Recorded,
    RunSpend,
    ceiling,
)
from oaf_runner.broker.steps import ModelLimits

from ..broker_harness import DEFAULT_MODEL, HARNESS_LIMITS, BrokerRun, World, world
from ..support import Reply

LLM = RouteSpec("llm", "provider", inject_header="x-api-key")
PRICE = ModelPrice(
    price_per_input_token=Decimal("0.0001"),
    price_per_output_token=Decimal("0.0001"),
    price_per_cached_token=None,
)
JSON = [("content-type", "application/json")]


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def _priced(w: World, model: str = DEFAULT_MODEL, price: ModelPrice = PRICE) -> None:
    w.usage.prices[("prv_llm", model)] = price


def _body(tokens: int, **extra: Any) -> bytes:
    """A body whose bytes plus ``max_tokens`` come to ``tokens`` (0.0001 each: tokens / 10000)."""
    document: dict[str, Any] = {"model": DEFAULT_MODEL, **extra, "max_tokens": 0}
    size = len(json.dumps(document, separators=(",", ":")))
    document["max_tokens"] = tokens - size - (len(str(tokens - size)) - 1)
    body = json.dumps(document, separators=(",", ":")).encode()
    assert len(body) + document["max_tokens"] == tokens
    return body


def _reply(input_tokens: int, output_tokens: int, model: str = DEFAULT_MODEL) -> bytes:
    usage = {"input_tokens": input_tokens, "output_tokens": output_tokens}
    return json.dumps({"model": model, "usage": usage}).encode()


def _held(w: World, run: BrokerRun) -> RunSpend:
    return w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].spend  # type: ignore[attr-defined]


def _reopen(w: World, run: BrokerRun, max_spend: Decimal | None) -> None:
    """What ``start_box`` does for the run's next box: open it again with its limits."""
    bindings, free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    w.broker.open_run(
        tenant_id,
        run.run_id,
        bindings,
        free,
        broker_token=SecretStr(run.token),
        model_limits=ModelLimits(
            max_steps=HARNESS_LIMITS.max_steps,
            models=frozenset(),
            any_model=True,
            max_spend=max_spend,
        ),
    )


# --- item 1: the conservative per-call ceiling ------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        # media and files the body only points at, or carries in a form billed per image or page
        {"messages": [{"role": "user", "content": [{"type": "image", "source": {"url": "x"}}]}]},
        {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": "x"}]}]},
        {"messages": [{"role": "user", "content": [{"type": "document", "source": {}}]}]},
        {"messages": [{"role": "user", "content": [{"type": "file", "file": {"file_id": "f"}}]}]},
        {"contents": [{"parts": [{"fileData": {"fileUri": "gs://x"}}]}]},
        {"contents": [{"parts": [{"inlineData": {"data": "AAAA"}}]}]},
        {"messages": [{"role": "user", "content": [{"image": {"source": {"bytes": "AA"}}}]}]},
        # an image inside a tool result
        {
            "messages": [
                {
                    "role": "user",
                    "content": [{"type": "tool_result", "content": [{"type": "image"}]}],
                }
            ]
        },
        # server-side tools whose results enter the context, and stored context
        {"tools": [{"type": "web_search_20250305", "name": "web_search"}]},
        {"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]},
        {"tools": [{"type": "code_execution_20250522", "name": "code_execution"}]},
        {"tools": [{"googleSearch": {}}]},
        {"mcp_servers": [{"url": "https://mcp.example"}]},
        {"cachedContent": "cachedContents/1"},
        {"previous_response_id": "resp_1"},
        {"input": [{"type": "input_image", "image_url": "x"}]},
    ],
)
def test_input_the_body_does_not_carry_has_no_ceiling(extra: dict[str, Any]) -> None:
    """Fault caught: the ceiling counting body bytes for input billed per image, page or fetched
    page (oaf-runner#74 path 1)."""
    assert ceiling(json.dumps({"model": "m", "max_tokens": 1, **extra}).encode()) is None


def test_a_parameter_named_like_a_file_is_not_a_file() -> None:
    """Free subtrees (a tool's schema, a tool call's arguments) are not read as content, so the
    refusal above is not a refusal of every tool that takes a ``file`` argument."""
    tool = {
        "name": "read",
        "input_schema": {"type": "object", "properties": {"file": {"type": "string"}}},
    }
    call = {"type": "tool_use", "id": "t", "name": "read", "input": {"file": "a.py", "image": 1}}
    document = {
        "model": "m",
        "max_tokens": 1,
        "tools": [tool],
        "messages": [{"role": "assistant", "content": [call]}],
    }
    body = json.dumps(document).encode()
    assert ceiling(body) == Ceiling(len(body) + TOOL_OVERHEAD_TOKENS)


def test_dearer_prices_raise_the_ceiling() -> None:
    plain = json.dumps({"model": "m", "max_tokens": 1}).encode()
    assert ceiling(plain) == Ceiling(len(plain))
    assert ceiling(b"") == Ceiling(0)
    assert ceiling(b"[1]") is None and ceiling(b"not json") is None
    cached = {"model": "m", "system": [{"type": "text", "text": "s", "cache_control": {}}]}
    assert ceiling(json.dumps(cached).encode()) == Ceiling(len(json.dumps(cached)), 2, 1)
    priority = json.dumps({"model": "m", "service_tier": "priority"}).encode()
    assert ceiling(priority) == Ceiling(len(priority), 2, 2)
    standard = json.dumps({"model": "m", "service_tier": "default"}).encode()
    assert ceiling(standard) == Ceiling(len(standard))
    long = json.dumps({"model": "m", "x": "a" * LONG_CONTEXT_BYTES}).encode()
    assert ceiling(long) == Ceiling(len(long), 2, 2)


async def test_a_limited_run_s_call_with_unbounded_input_is_refused_unsent(w: World) -> None:
    """Fault caught: the broker admitting an image call on the body's byte count."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("100"))
    _priced(w)
    image = _body(300, messages=[{"role": "user", "content": [{"type": "image", "source": {}}]}])
    refused = await w.broker_call(run, body=image)
    assert (refused.status, refused.code) == (403, "broker.max_spend_reached")
    assert not refused.upstream_called
    assert "detail=no-cost-bound" in "\n".join(w.logs.lines)
    # The same call in a run with no limit is never priced or refused for spend.
    free = await w.broker_run(routes=(LLM,))
    assert (await w.broker_call(free, body=image)).code is None


async def test_a_cache_write_reserves_twice_the_input(w: World) -> None:
    """Fault caught: a cache-writing call reserved at the plain input price. Limit 0.05: the body
    and its output bound come to 450 tokens, 0.045 plain; with input priced twice it is more than
    0.05 and refused, while the same tokens without a cache marker fit."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("0.05"))
    _priced(w)
    marked = _body(450, system=[{"type": "text", "text": "s", "cache_control": {"type": "x"}}])
    assert ceiling(marked) is not None and ceiling(marked).input_factor == 2  # type: ignore[union-attr]
    assert (await w.broker_call(run, body=marked)).code == "broker.max_spend_reached"
    await w.upstream_answers("llm", headers=JSON, body=_reply(1, 1))
    assert (await w.broker_call(run, body=_body(450))).code is None


async def test_a_dearer_answered_model_ends_the_run_s_billable_calls(w: World) -> None:
    """Fault caught: a provider that answers with a dearer model than the one priced keeps
    overrunning each reservation (oaf-runner#74 path 1, the answered model)."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("10"))
    _priced(w)
    _priced(w, "dearer", PRICE.model_copy(update={"price_per_output_token": Decimal("0.01")}))
    await w.upstream_answers("llm", headers=JSON, body=_reply(10, 100, model="dearer"))
    assert (await w.broker_call(run, body=_body(200))).code is None  # reserved 0.02, cost 1.001
    assert _held(w, run).overrun
    refused = await w.broker_call(run, body=_body(200))
    assert refused.code == "broker.max_spend_reached" and not refused.body_read
    assert "detail=answered-model-over-reservation" in "\n".join(w.logs.lines)
    assert len(await w.forwarded("llm")) == 1


async def test_an_answered_model_within_its_reservation_is_not_an_overrun(w: World) -> None:
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("10"))
    _priced(w)
    _priced(w, "dated-alias")
    await w.upstream_answers("llm", headers=JSON, body=_reply(10, 10, model="dated-alias"))
    assert (await w.broker_call(run, body=_body(200))).code is None
    assert (await w.broker_call(run, body=_body(200))).code is None
    assert not _held(w, run).overrun


# --- item 2: in-flight reservations survive a restart ------------------------------------------


async def _restart_with_one_call_in_flight(w: World) -> tuple[BrokerRun, asyncio.Task[Any]]:
    """Limit 0.05; one call reserving 0.02 is forwarded and held at the provider when the broker
    process ends. No row of it ever reaches M04."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("0.05"))
    _priced(w)
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(200, JSON, _reply(100, 100), hold=hold)
    in_flight = asyncio.create_task(w.broker_call(run, body=_body(200)))
    for _ in range(300):
        if w.sinks["llm"].seen:
            break
        await asyncio.sleep(0.01)
    assert len(w.sinks["llm"].seen) == 1
    w.usage.refuse = "auth.unauthenticated"  # the old process's row never lands
    w.restart_broker()
    _reopen(w, run, Decimal("0.05"))
    hold.set()
    return run, in_flight


@pytest.mark.parametrize("disk", [False, True])
async def test_a_restarted_broker_counts_the_call_in_flight(
    w: World, tmp_path: Path, disk: bool
) -> None:
    """Fault caught: reservations held in memory only. The restarted broker reads M04's total (0:
    nothing recorded), so without the journal it admits 0.04 on top of the 0.02 the provider is
    still billing: 0.06 against a limit of 0.05."""
    if disk:
        w.journal = FileJournal(tmp_path)
        w.restart_broker()
    run, in_flight = await _restart_with_one_call_in_flight(w)
    await in_flight
    w.usage.refuse = None
    refused = await w.broker_call(run, body=_body(400))  # 0.02 carried + 0.04 > 0.05
    assert refused.code == "broker.max_spend_reached" and not refused.upstream_called
    await w.upstream_answers("llm", headers=JSON, body=_reply(1, 1))
    assert (await w.broker_call(run, body=_body(300))).code is None  # 0.02 + 0.03 fits
    assert len(await w.forwarded("llm")) == 2


async def test_an_unknown_row_is_still_counted_after_the_run_s_box_closes(w: World) -> None:
    """Fault caught: the uncertain amount dropped with the run at ``close_run``, so the run's next
    box in the same broker starts from M04's total alone."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("0.05"))
    _priced(w)
    await w.upstream_answers("llm", headers=JSON, body=_reply(1, 1))
    w.usage.refuse = "auth.unauthenticated"
    assert (await w.broker_call(run, body=_body(200))).code is None  # 0.02, outcome unknown
    w.usage.refuse = None
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    w.broker.close_run(tenant, run.run_id)
    _reopen(w, run, Decimal("0.05"))
    assert (await w.broker_call(run, body=_body(400))).code == "broker.max_spend_reached"
    assert (await w.broker_call(run, body=_body(300))).code is None


async def test_a_journal_that_cannot_be_written_refuses_limited_calls_only(
    w: World, tmp_path: Path
) -> None:
    """Fail closed: a reservation that would not survive a restart is not made."""
    blocked = tmp_path / "file-not-dir"
    blocked.write_text("")
    w.journal = FileJournal(blocked)
    assert w.journal.broken is not None
    w.restart_broker()
    limited = await w.broker_run(routes=(LLM,), max_spend=Decimal("100"))
    _priced(w)
    refused = await w.broker_call(limited, body=_body(200))
    assert (refused.status, refused.code) == (502, "broker.upstream_unreachable")
    assert not refused.upstream_called
    free = await w.broker_run(routes=(LLM,))
    assert (await w.broker_call(free, body=_body(200))).code is None


def test_the_file_journal_reads_back_what_was_left(tmp_path: Path) -> None:
    journal = FileJournal(tmp_path)
    kept = journal.reserve("ten_a", "run_a", Decimal("0.02"))
    stored = journal.reserve("ten_a", "run_a", Decimal("0.5"))
    other = journal.reserve("ten_b", "run_b", Decimal("0.3"))
    journal.drop(stored)
    # In this process a reserved entry is in flight, not carried; an unknown one is.
    assert journal.carried("ten_a", "run_a") == 0
    journal.uncertain(other)
    assert journal.carried("ten_b", "run_b") == Decimal("0.3")
    journal.close()
    with (tmp_path / JOURNAL_NAME).open("ab") as torn:
        torn.write(b'{"op":"r","id":"cut-mid-wri')  # a process that ended mid-write
    again = FileJournal(tmp_path)
    assert again.broken is None
    assert again.carried("ten_a", "run_a") == Decimal("0.02")
    assert again.carried("ten_b", "run_b") == Decimal("0.3")
    assert again.carried("ten_a", "run_b") == 0  # per (tenant, run), never across
    # Compacted at start: only the live entries, no body, no model, no secret.
    lines = (tmp_path / JOURNAL_NAME).read_bytes().splitlines()
    assert len(lines) == 2 and all(
        set(json.loads(x)) == {"op", "id", "t", "r", "a", "at"} for x in lines
    )
    again.drop(kept)
    again.close()
    assert FileJournal(tmp_path).carried("ten_a", "run_a") == 0
    assert oct(os.stat(tmp_path / JOURNAL_NAME).st_mode & 0o777) == "0o600"


def test_an_uncertain_entry_is_never_dropped_by_age(tmp_path: Path) -> None:
    """Fault caught: an uncertain reservation expiring while its call may still be unbilled."""
    now = [1_000_000.0]
    journal = FileJournal(tmp_path, clock=lambda: now[0])
    journal.reserve("ten_a", "run_a", Decimal("1"))
    journal.close()
    now[0] += 10 * 365 * 24 * 3600
    assert FileJournal(tmp_path, clock=lambda: now[0]).carried("ten_a", "run_a") == 1


def test_a_full_journal_refuses_rather_than_drops(tmp_path: Path) -> None:
    """Disk is bounded by refusing the run's limited calls, never by dropping an entry."""
    journal = FileJournal(tmp_path, max_uncertain_per_run=2, max_entries=4)
    for _ in range(2):
        journal.uncertain(journal.reserve("ten_a", "run_a", Decimal("1")))
    with pytest.raises(JournalUnavailable) as full:
        journal.reserve("ten_a", "run_a", Decimal("1"))
    assert full.value.cause == "journal:run-uncertain-full"
    assert journal.carried("ten_a", "run_a") == 2  # both still counted
    journal.reserve("ten_b", "run_b", Decimal("1"))  # another run is not refused for it
    journal.reserve("ten_c", "run_c", Decimal("1"))
    with pytest.raises(JournalUnavailable) as total:
        journal.reserve("ten_d", "run_d", Decimal("1"))
    assert total.value.cause == "journal:full"


def test_short_writes_are_written_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fault caught: a reservation counted durable after an ``os.write`` that wrote part of its
    line. Every write here writes at most 7 bytes; the entries still read back whole, after the
    compaction at start too."""
    import oaf_runner.broker.journal as module

    real = os.write
    calls = [0]

    def short(fd: int, data: Any) -> int:
        calls[0] += 1
        return real(fd, bytes(data[:7]))

    monkeypatch.setattr(module.os, "write", short)
    journal = FileJournal(tmp_path)
    journal.reserve("ten_a", "run_a", Decimal("0.25"))
    journal.close()
    assert calls[0] > 2
    again = FileJournal(tmp_path)  # compaction rewrites through the same short writes
    again.close()
    monkeypatch.setattr(module.os, "write", real)
    assert FileJournal(tmp_path).carried("ten_a", "run_a") == Decimal("0.25")


def test_a_write_that_fails_part_way_breaks_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No line is ever appended to a torn one: after a failed write, reservations are refused."""
    import oaf_runner.broker.journal as module

    journal = FileJournal(tmp_path)
    real = os.write

    def fail(fd: int, data: Any) -> int:
        real(fd, bytes(data[:5]))
        raise OSError("disk full")

    monkeypatch.setattr(module.os, "write", fail)
    with pytest.raises(JournalUnavailable):
        journal.reserve("ten_a", "run_a", Decimal("1"))
    monkeypatch.setattr(module.os, "write", real)
    with pytest.raises(JournalUnavailable):
        journal.reserve("ten_a", "run_a", Decimal("1"))
    assert journal.broken is not None


def test_the_memory_journal_restarts_like_the_file() -> None:
    journal = MemoryJournal()
    journal.reserve("ten_a", "run_a", Decimal("2"))
    assert journal.carried("ten_a", "run_a") == 0
    assert journal.restarted().carried("ten_a", "run_a") == Decimal("2")


# --- item 3: a re-read total is merged, never overwritten --------------------------------------


def test_a_cost_settled_while_m04_is_read_is_kept() -> None:
    """Fault caught: ``_sync`` assigning M04's answer over a cost settled while it awaited it. The
    run's total is stale (an unknown outcome); while M04 is read again, another call's row is
    stored at 0.03. M04's answer was read before that row: without the merge the 0.03 is lost."""
    spend = RunSpend()
    spend.limit(Decimal("1"))
    reading = asyncio.Event()
    answer = asyncio.Event()

    async def first() -> Recorded:
        return Recorded(Decimal("0.10"))

    async def slow() -> Recorded:
        reading.set()
        await answer.wait()
        return Recorded(Decimal("0.10"))  # read before the 0.03 row was stored

    async def scenario() -> None:
        await spend.precheck(first)
        other = await spend.reserve(first, _cost("0.04"))
        spend.stale = True  # another call's outcome was unknown: the next call reads M04 again
        reload = asyncio.create_task(spend.precheck(slow))
        await reading.wait()
        spend.settle(other, ("stored", Decimal("0.03")))
        answer.set()
        await reload
        # 0.10 from M04 and the 0.03 stored during the read.
        assert spend.spent == Decimal("0.13")

    asyncio.run(scenario())


def test_a_reread_total_never_goes_down() -> None:
    spend = RunSpend()
    spend.limit(Decimal("1"))

    async def scenario() -> None:
        async def high() -> Recorded:
            return Recorded(Decimal("0.50"))

        async def low() -> Recorded:
            return Recorded(Decimal("0.20"))  # a lagging answer

        await spend.precheck(high)
        spend.stale = True
        await spend.precheck(low)
        assert spend.spent == Decimal("0.50")

    asyncio.run(scenario())


def _cost(amount: str) -> Any:
    async def cost() -> Decimal:
        return Decimal(amount)

    return cost


# --- the price source -------------------------------------------------------------------------


async def test_prices_are_held_per_run_for_their_ttl(w: World) -> None:
    """Fault caught: asking M04 on every call, or sharing one run's answer with another."""
    w.price_ttl_s = 60.0
    w.restart_broker()
    _priced(w)
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("100"))
    await w.upstream_answers("llm", headers=JSON, body=_reply(1, 1))
    for _ in range(3):
        assert (await w.broker_call(run, body=_body(200))).code is None
    assert len(w.usage.price_calls) == 1
    # Held: M04 unreachable now does not stop the run within the hold.
    w.usage.prices_down = True
    assert (await w.broker_call(run, body=_body(200))).code is None
    # Another run is asked on its own.
    other = await w.broker_run(routes=(LLM,), max_spend=Decimal("100"))
    down = await w.broker_call(other, body=_body(200))
    assert (down.status, down.code) == (502, "broker.upstream_unreachable")
    assert not down.upstream_called
    # Past the hold, M04 is asked again.
    held = w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].prices  # type: ignore[attr-defined]
    for key, (_expiry, price) in list(held.items()):
        held[key] = (0.0, price)
    assert (await w.broker_call(run, body=_body(200))).code == "broker.upstream_unreachable"


async def test_a_run_without_max_spend_never_asks_for_a_price(w: World) -> None:
    run = await w.broker_run(routes=(LLM,))
    for _ in range(2):
        assert (await w.broker_call(run, body=_body(200))).code is None
    assert w.usage.price_calls == []


async def test_remote_prices_ask_m04_under_the_run_credential() -> None:
    """``RemotePrices`` is what the broker process wires as its price source."""
    from oaf_runner.clients import RemotePrices

    class M04:
        def __init__(self) -> None:
            self.seen: list[tuple[GetPrices, TenantContext | None]] = []

        async def get_prices(self, request: GetPrices) -> PriceAnswer:
            self.seen.append((request, current_tenant_context.get()))
            return PriceAnswer(price=PRICE if request.model_name == "known" else None)

    m04 = M04()
    run_ctx = TenantContext(
        tenant_id="ten_" + "1" * 32,
        actor=Actor(kind="run", id="run_1"),
        credential="run",
        credential_hash="0" * 64,
        source="system",
        request_id=new_id("req"),
    )
    prices = RemotePrices(m04)  # type: ignore[arg-type]
    assert await prices.get_prices(run_ctx, "prv_1", "known") == PRICE
    assert await prices.get_prices(run_ctx, "prv_1", "unknown") is None
    assert [(r.provider_id, r.model_name, c) for r, c in m04.seen] == [
        ("prv_1", "known", run_ctx),
        ("prv_1", "unknown", run_ctx),
    ]


def test_the_broker_process_wires_prices_and_a_journal_on_disk(tmp_path: Path) -> None:
    """Fault caught: the broker process built with ``prices=None`` (every model call of a limited
    run refused in production) or with no journal on disk."""
    from oaf_runner.broker.main import build_broker
    from oaf_runner.clients import RemotePrices

    from ..test_slice_wiring import TOKEN, _settings

    password = tmp_path / "db.password"
    password.write_text("planted")
    token_file = tmp_path / "runner.token"
    token_file.write_text(TOKEN.get_secret_value())
    process = build_broker(
        _settings(
            database_password_file=password,
            public_api_url="http://api:8000",
            service_token_file=token_file,
            relay_gateway_networks=["172.28.0.0/16"],
            broker_state_dir=str(tmp_path / "state"),
        )
    )
    broker = process.broker
    assert isinstance(broker._prices, RemotePrices)  # type: ignore[attr-defined]
    journal = broker._journal  # type: ignore[attr-defined]
    assert isinstance(journal, FileJournal) and journal.broken is None
    assert (tmp_path / "state" / JOURNAL_NAME).exists()
    journal.close()


# --- review round 1 of oaf-runner#78 ------------------------------------------------------------


async def test_two_concurrent_dearer_answers_overrun_once(w: World) -> None:
    """Fault caught: concurrent billable calls in one limited run, each overrunning its
    reservation before any of them sets ``overrun``. With one billable call in flight at a time,
    the second waits while the first is at the provider, and is refused once the first's dearer
    answer is stored."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("10"))
    _priced(w)
    _priced(w, "dearer", PRICE.model_copy(update={"price_per_output_token": Decimal("0.01")}))
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(200, JSON, _reply(10, 100, model="dearer"), hold=hold)
    calls = [asyncio.create_task(w.broker_call(run, body=_body(200))) for _ in range(2)]
    for _ in range(300):
        if w.sinks["llm"].seen:
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    assert len(w.sinks["llm"].seen) == 1 and not any(c.done() for c in calls)
    hold.set()
    codes = sorted(str(a.code) for a in await asyncio.gather(*calls))
    assert codes == ["None", "broker.max_spend_reached"]
    assert len(await w.forwarded("llm")) == 1
    assert "detail=answered-model-over-reservation" in "\n".join(w.logs.lines)


async def test_a_run_without_max_spend_keeps_concurrent_calls(w: World) -> None:
    run = await w.broker_run(routes=(LLM,))
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(200, JSON, _reply(1, 1), hold=hold)
    calls = [asyncio.create_task(w.broker_call(run, body=_body(200))) for _ in range(3)]
    for _ in range(300):
        if len(w.sinks["llm"].seen) == 3:
            break
        await asyncio.sleep(0.01)
    assert len(w.sinks["llm"].seen) == 3  # all three at the provider at once
    hold.set()
    assert [a.code for a in await asyncio.gather(*calls)] == [None] * 3


async def test_a_confirmed_row_clears_its_uncertain_entry(w: World) -> None:
    """An unknown outcome is cleared only by confirmation: before the run's total is read again,
    the same record is sent again; M04 answers it stored, so it is in that total and its journal
    entry goes. A refused write is not sent again and stays carried."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("0.05"))
    _priced(w)
    await w.upstream_answers("llm", headers=JSON, body=_reply(1, 1))
    w.usage.lost_answers = 2  # stored, both answers lost: unknown
    assert (await w.broker_call(run, body=_body(200))).code is None
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    assert w.journal.carried(tenant, run.run_id) == Decimal("0.02")
    record_calls = len(w.usage.calls)
    assert (await w.broker_call(run, body=_body(100))).code is None  # re-sync confirms it
    assert len(w.usage.calls) == record_calls + 2  # the record again, then this call's own
    assert w.journal.carried(tenant, run.run_id) == 0
    w.broker.close_run(tenant, run.run_id)
    _reopen(w, run, Decimal("0.05"))
    # M04 holds 2 x 0.0002; nothing is carried: 0.04 more fits.
    assert (await w.broker_call(run, body=_body(400))).code is None


async def test_two_concurrent_zero_priced_calls_answered_dearer_overrun_once(w: World) -> None:
    """Fault caught (review round 2 of oaf-runner#78): a zero-cost reservation freeing the
    billable slot at once, so every concurrent call on a free-priced model goes out before the
    first dearer answer sets ``overrun``."""
    run = await w.broker_run(routes=(LLM,), max_spend=Decimal("10"))
    zero = ModelPrice(
        price_per_input_token=Decimal(0),
        price_per_output_token=Decimal(0),
        price_per_cached_token=None,
    )
    _priced(w, price=zero)
    _priced(w, "dearer", PRICE.model_copy(update={"price_per_output_token": Decimal("0.01")}))
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(200, JSON, _reply(10, 100, model="dearer"), hold=hold)
    calls = [asyncio.create_task(w.broker_call(run, body=_body(200))) for _ in range(2)]
    for _ in range(300):
        if w.sinks["llm"].seen:
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    assert len(w.sinks["llm"].seen) == 1 and not any(c.done() for c in calls)
    hold.set()
    codes = sorted(str(a.code) for a in await asyncio.gather(*calls))
    assert codes == ["None", "broker.max_spend_reached"]
    assert len(await w.forwarded("llm")) == 1
