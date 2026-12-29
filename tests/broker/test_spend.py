# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run's running cost and max spend at the broker (oaf-runner#6, P3-5e; contract M10 section 3
*Usage of record*; ADR 0001 rule 7).

Every call goes straight to the real ``Broker`` with the broker token, as anything in the box would.
M04 is the harness's ``UsageRows``: it answers each stored row with its ``estimated_cost`` (section
2's formula over its price table, or a run's fixed cost per call) and serves ``get_run_spend`` over
the same rows, so the broker's total and M04's total are compared on the same data.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from decimal import Decimal
from typing import Any

import pytest
from oaf_kernel.contracts.m04_providers import ModelPrice
from oaf_kernel.contracts.m07_engines import BROKER_LIMIT_CODES, LimitReached
from oaf_kernel.contracts.m10_runner import AllowedRequest
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.spend import Recorded, RunSpend, SpendRefused, max_cost, output_bound
from oaf_runner.broker.steps import ModelLimits

from ..broker_harness import DEFAULT_MODEL, HARNESS_LIMITS, BrokerRun, World, world
from ..support import Reply

LLM = RouteSpec("llm", "provider", inject_header="x-api-key")
GH = RouteSpec(
    "gh",
    "connection",
    inject_header="Authorization",
    inject_format="Bearer {}",
    auth="api_key",
    allowed=(AllowedRequest(method="GET", path="/v1/repos"),),
)
ROUTES = (LLM, GH)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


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


async def test_max_spend_refuses_next_call(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    await w.set_call_cost(run, Decimal("0.03"))
    assert (await w.broker_call(run)).code is None  # 0.03 recorded, under the limit
    assert (await w.broker_call(run)).code is None  # 0.06: the limit is reached
    refused = await w.broker_call(run)
    assert (refused.status, refused.code) == (403, "broker.max_spend_reached")
    # Before the body is read, the key fetched or the upstream contacted (section 3).
    assert not refused.body_read and not refused.upstream_called
    assert json.loads(refused.body)["error"]["message"] == (
        "oaf-broker: the run reached its spending limit."
    )
    assert len(await w.forwarded("llm")) == 2
    # Spend is LLM spend: the run's connection route still answers.
    assert (await w.broker_call(run, "/c/gh/v1/repos", method="GET")).code is None
    # The refusal names the code and the route kind, never the total or the limit.
    log = "\n".join(w.logs.lines)
    assert "code=broker.max_spend_reached route_kind=provider" in log
    assert "0.06" not in log and "0.05" not in log


async def test_max_spend_zero_refuses_every_provider_call(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal(0))
    assert (await w.broker_call(run)).code == "broker.max_spend_reached"
    assert await w.forwarded("llm") == []


async def test_a_run_without_max_spend_is_never_refused_for_spend(w: World) -> None:
    limited = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.01"))
    free = await w.broker_run(routes=ROUTES)
    for run in (limited, free):
        await w.set_call_cost(run, Decimal("1"))
    assert (await w.broker_call(limited)).code is None
    assert (await w.broker_call(limited)).code == "broker.max_spend_reached"
    for _ in range(3):
        assert (await w.broker_call(free)).code is None
    # Another run's limit is its own; and with no limit the broker never asks M04 for a total.
    assert [r for _kind, r in w.usage.spend_calls] == [limited.run_id]


async def test_spend_total_reloaded_after_broker_restart(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    await w.set_call_cost(run, Decimal("0.03"))
    assert (await w.broker_call(run)).code is None  # 0.03 recorded through M04

    w.restart_broker()  # the running total held in memory is gone
    _reopen(w, run, Decimal("0.05"))
    # The new broker starts from M04's total (0.03), not from zero: one more call, then refused.
    assert (await w.broker_call(run)).code is None
    refused = await w.broker_call(run)
    assert refused.code == "broker.max_spend_reached" and not refused.upstream_called
    assert len(await w.forwarded("llm")) == 2
    # Read once, under the run's own credential (ruling R2).
    assert w.usage.spend_calls == [("run", run.run_id), ("run", run.run_id)]

    # A run that already spent its limit gets no provider call at all from a restarted broker.
    w.restart_broker()
    _reopen(w, run, Decimal("0.05"))
    again = await w.broker_call(run)
    assert again.code == "broker.max_spend_reached" and not again.upstream_called
    assert len(await w.forwarded("llm")) == 2


async def test_a_new_box_in_the_same_broker_keeps_the_total(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    await w.set_call_cost(run, Decimal("0.06"))
    assert (await w.broker_call(run)).code is None
    _reopen(w, run, Decimal("0.05"))  # the run's next box, same broker
    assert (await w.broker_call(run)).code == "broker.max_spend_reached"
    assert len(w.usage.spend_calls) == 1  # the total held is kept, not read again


async def test_a_total_m04_cannot_answer_refuses_and_is_never_zero(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    await w.set_call_cost(run, Decimal("0.01"))
    w.usage.spend_down = True
    down = await w.broker_call(run)
    assert (down.status, down.code) == (502, "broker.upstream_unreachable")
    assert not down.body_read and not down.upstream_called
    w.usage.spend_down = False
    w.usage.spend_refuse = "auth.forbidden"
    refused = await w.broker_call(run)
    assert refused.code == "broker.upstream_unreachable" and not refused.upstream_called
    assert await w.forwarded("llm") == []
    # Asked again on the next call: once M04 answers, the call goes through.
    w.usage.spend_refuse = None
    assert (await w.broker_call(run)).code is None
    assert len(w.usage.spend_calls) == 3


async def test_a_broker_without_a_spend_source_refuses_a_limited_run(w: World) -> None:
    w.broker._spend = None  # type: ignore[attr-defined]
    limited = await w.broker_run(routes=ROUTES, max_spend=Decimal("100"))
    assert (await w.broker_call(limited)).code == "broker.upstream_unreachable"
    free = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(free)).code is None


# --- review round 1 of oaf-runner#73: reserve before forwarding -------------------------------

PRICE = ModelPrice(
    price_per_input_token=Decimal("0.0001"),
    price_per_output_token=Decimal("0.0001"),
    price_per_cached_token=None,
)


def _priced(w: World, price: ModelPrice = PRICE) -> None:
    w.usage.prices[("prv_llm", DEFAULT_MODEL)] = price


def _body(max_tokens: int | None) -> bytes:
    document: dict[str, Any] = {"model": DEFAULT_MODEL}
    if max_tokens is not None:
        document["max_tokens"] = max_tokens
    return json.dumps(document, separators=(",", ":")).encode()


def _usage_reply(input_tokens: int, output_tokens: int) -> bytes:
    usage = {"input_tokens": input_tokens, "output_tokens": output_tokens}
    return json.dumps({"model": DEFAULT_MODEL, "usage": usage}).encode()


async def test_a_call_that_could_pass_the_limit_is_refused(w: World) -> None:
    """Limit 0.05, total 0.03: a call whose most it can cost is 0.03 is refused before anything is
    forwarded; one whose most is 0.02 still fits."""
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    _priced(w)
    await w.upstream_answers(
        "llm", headers=[("content-type", "application/json")], body=_usage_reply(100, 200)
    )
    assert (await w.broker_call(run, body=_body(100))).code is None  # 100 + 200 tokens: 0.03
    assert w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].spend.spent == Decimal(  # type: ignore[attr-defined]
        "0.03"
    )
    could = _body(300 - len(_body(300)))  # body bytes + output bound = 300 tokens: 0.03
    assert len(could) + 300 - len(_body(300)) == 300
    refused = await w.broker_call(run, body=could)
    assert (refused.status, refused.code) == (403, "broker.max_spend_reached")
    assert not refused.upstream_called
    fits = _body(200 - len(_body(200)))  # 200 tokens at most: 0.02, so 0.05 in all
    assert (await w.broker_call(run, body=fits)).code is None
    assert len(await w.forwarded("llm")) == 2
    log = "\n".join(w.logs.lines)
    assert "code=broker.max_spend_reached route_kind=provider detail=would-exceed" in log


async def test_concurrent_calls_cannot_all_pass(w: World) -> None:
    """Five calls sent at once, each able to cost 0.02, against a limit of 0.05. A limited run has
    one billable call in flight at a time (review round 1 of oaf-runner#78), so while the first
    is held at the provider the other four wait and none is forwarded. Each then records 0.015:
    three are forwarded (0.045), the last two are refused, and the total stays inside the limit."""
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    _priced(w)
    body = _body(200 - len(_body(200)))  # 200 tokens at most: 0.02
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(
        200, [("content-type", "application/json")], _usage_reply(50, 100), hold=hold
    )
    calls = [asyncio.create_task(w.broker_call(run, body=body)) for _ in range(5)]
    for _ in range(200):
        if len(w.sinks["llm"].seen) >= 1:
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.2)
    assert len(w.sinks["llm"].seen) == 1 and not any(c.done() for c in calls)
    hold.set()
    answers = await asyncio.gather(*calls)
    codes = sorted(str(a.code) for a in answers)
    assert codes == ["None"] * 3 + ["broker.max_spend_reached"] * 2
    assert len(await w.forwarded("llm")) == 3
    held = w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].spend  # type: ignore[attr-defined]
    assert held.spent == Decimal("0.045") and held.reserved == 0  # 3 x (50 + 100) tokens


async def test_a_call_with_no_cost_bound_is_refused(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("100"))
    # No output bound in the body: the most it can cost is unknown.
    _priced(w)
    unbounded = await w.broker_call(run, body=_body(None))
    assert unbounded.code == "broker.max_spend_reached" and not unbounded.upstream_called
    # No price for the model: the same.
    w.usage.prices.clear()
    unpriced = await w.broker_call(run, body=_body(10))
    assert unpriced.code == "broker.max_spend_reached" and not unpriced.upstream_called
    # A run with no limit is never priced.
    free = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(free, body=_body(None))).code is None
    assert await w.forwarded("llm") != []


async def test_a_limited_run_with_an_unpriced_row_gets_no_further_call(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("100"))
    _priced(w)
    # The answer names no token counts, so M04 stores the call with a null cost.
    await w.upstream_answers("llm", headers=[("content-type", "application/json")], body=b"{}")
    assert (await w.broker_call(run, body=_body(10))).code is None
    refused = await w.broker_call(run, body=_body(10))
    assert refused.code == "broker.max_spend_reached" and not refused.body_read
    assert len(await w.forwarded("llm")) == 1
    # A restarted broker learns the same from M04's unpriced_calls.
    w.restart_broker()
    _reopen(w, run, Decimal("100"))
    again = await w.broker_call(run, body=_body(10))
    assert again.code == "broker.max_spend_reached" and not again.upstream_called


async def test_a_lost_usage_answer_resyncs_the_total_before_the_next_call(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    _priced(w)
    await w.upstream_answers(
        "llm", headers=[("content-type", "application/json")], body=_usage_reply(50, 50)
    )
    w.usage.lost_answers = 2  # stored, then both answers lost: the outcome stays unknown
    assert (await w.broker_call(run, body=_body(50))).code is None
    assert w.broker.usage_writes_lost == 1
    reads = len(w.usage.spend_calls)
    # Until M04's total is read again, the run's provider calls are refused.
    w.usage.spend_down = True
    blocked = await w.broker_call(run, body=_body(50))
    assert blocked.code == "broker.upstream_unreachable" and not blocked.upstream_called
    w.usage.spend_down = False
    assert (await w.broker_call(run, body=_body(50))).code is None
    assert len(w.usage.spend_calls) == reads + 2  # read again, not served from memory
    held = w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].spend  # type: ignore[attr-defined]
    # M04's 0.01 for the lost-answer row, its reservation on top (it may be that row: counted
    # twice, the safe side), and the last call's 0.01.
    assert held.spent >= Decimal("0.02") and not held.stale


async def test_a_refused_usage_write_resyncs_the_total_too(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.05"))
    _priced(w)
    w.usage.refuse = "auth.forbidden"
    assert (await w.broker_call(run, body=_body(10))).code is None
    w.usage.refuse = None
    reads = len(w.usage.spend_calls)
    assert (await w.broker_call(run, body=_body(10))).code is None
    assert len(w.usage.spend_calls) == reads + 1


def test_run_spend_reserves_settles_and_releases() -> None:
    spend = RunSpend()
    spend.settle(None, ("stored", Decimal("0.02")))  # recorded while the run had no max_spend
    spend.limit(Decimal("0.05"))

    async def m04() -> Recorded:
        return Recorded(Decimal("0.02"))  # the same row, already stored

    async def cost(amount: str) -> Decimal | None:
        return Decimal(amount)

    async def scenario() -> None:
        first = await spend.reserve(m04, lambda: cost("0.005"))
        assert spend.spent == Decimal("0.04")  # counted twice, never once too few
        assert first is not None and spend.reserved == Decimal("0.005")
        # One billable call at a time (oaf-runner#78 round 1): the next waits for the slot.
        waiting = asyncio.create_task(spend.reserve(m04, lambda: cost("0.006")))
        await asyncio.sleep(0.05)
        assert not waiting.done()
        spend.release(first)
        spend.release(first)  # once only
        assert spend.reserved == 0
        spend.release(await waiting)  # 0.04 + 0.006 fits once the first is gone
        with pytest.raises(SpendRefused):
            await spend.reserve(m04, lambda: cost("0.011"))  # 0.04 + 0.011 > 0.05
        second = await spend.reserve(m04, lambda: cost("0.01"))
        spend.settle(second, ("stored", Decimal("0.004")))
        assert (spend.spent, spend.reserved) == (Decimal("0.044"), 0)

    asyncio.run(scenario())
    with pytest.raises(ValueError):
        spend.limit(Decimal("-1"))


def test_output_bound_per_protocol_and_cost() -> None:
    def doc(value: Any) -> bytes:
        return json.dumps(value).encode()

    assert output_bound("anthropic_messages", doc({"max_tokens": 9})) == 9
    assert output_bound("openai_chat", doc({"max_tokens": 5, "max_completion_tokens": 7})) == 7
    assert output_bound("openai_chat", doc({"max_completion_tokens": 7, "n": 3})) == 21
    assert output_bound("openai_chat", doc({"n": 2})) is None
    # oaf-engines#87: OpenAI's Responses API, on the same route, names its cap max_output_tokens.
    assert output_bound("openai_chat", doc({"max_output_tokens": 11, "input": "hi"})) == 11
    assert output_bound("openai_chat", doc({"max_output_tokens": 11, "max_tokens": 3})) == 11
    gemini = {"generationConfig": {"maxOutputTokens": 4, "candidateCount": 2}}
    assert output_bound("gemini", doc(gemini)) == 8
    assert output_bound("bedrock_converse", doc({"inferenceConfig": {"maxTokens": 6}})) == 6
    assert output_bound("anthropic_messages", b'{"max_tokens":1,"max_tokens":9}') is None
    assert output_bound("anthropic_messages", doc({"max_tokens": True})) is None
    assert max_cost(PRICE, 10, 20) == Decimal("0.0030")
    assert max_cost(PRICE, 10, None) is None
    no_output = ModelPrice(
        price_per_input_token=Decimal(1), price_per_output_token=None, price_per_cached_token=None
    )
    assert max_cost(no_output, 10, 1) is None
    dear_cache = PRICE.model_copy(update={"price_per_cached_token": Decimal("0.001")})
    assert max_cost(dear_cache, 10, 0) == Decimal("0.010")


# --- Review focus 2, spend half --------------------------------------------------------------


def _stream(input_tokens: int, output_tokens: int) -> list[bytes]:
    """An Anthropic-style event stream naming its usage, as the minimal engine reads one."""
    start: dict[str, Any] = {
        "type": "message_start",
        "message": {
            "model": DEFAULT_MODEL,
            "usage": {"input_tokens": input_tokens, "output_tokens": 1},
        },
    }
    delta = {"type": "message_delta", "usage": {"output_tokens": output_tokens}}
    return [
        f"event: message_start\ndata: {json.dumps(start)}\n\n".encode(),
        b'event: content_block_delta\ndata: {"type":"content_block_delta"}\n\n',
        f"event: message_delta\ndata: {json.dumps(delta)}\n\n".encode(),
        b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    ]


async def _engine_loop(w: World, run: BrokerRun, attempts: int = 10) -> LimitReached:
    """The minimal engine's side of a limit: it makes model calls until one is refused, and a
    broker refusal in ``BROKER_LIMIT_CODES`` ends the run ``limit_reached(<limit>)`` with no
    further model call (M07 section 2, amended 2026-11-18). The engine's own mapping is
    oaf-engines'; this is the broker's half of the same case."""
    for _ in range(attempts):
        answer = await w.broker_call(run, headers=[("accept", "text/event-stream")])
        if answer.code is None:
            continue
        limit = BROKER_LIMIT_CODES.get(answer.code)
        assert limit is not None, answer.code
        return LimitReached(limit=limit)
    raise AssertionError("no limit ended the run")


async def test_each_limit_ends_the_run_naming_that_limit(w: World) -> None:
    """The ticket's case, under review round 1's reservation: a call that may cost what is left
    is refused before it is sent, so the provider sees one call, not two, and the run never
    spends past its limit."""
    run = await w.broker_run(routes=ROUTES, max_spend=Decimal("0.01"))
    # M04's prices for the model: 100 input and 50 output tokens cost 0.002 + 0.004 = 0.006.
    w.usage.prices[("prv_llm", DEFAULT_MODEL)] = ModelPrice(
        price_per_input_token=Decimal("0.00002"),
        price_per_output_token=Decimal("0.00008"),
        price_per_cached_token=None,
    )
    await w.upstream_answers(
        "llm", headers=[("content-type", "text/event-stream")], chunks=_stream(100, 50)
    )
    outcome = await _engine_loop(w, run)
    assert outcome == LimitReached(limit="max_spend")
    # One call (0.006 recorded); the next could cost about 0.006 more (its body's bytes and its
    # max_tokens of 64), which would pass 0.01, so it is refused and never reaches the provider.
    assert len(await w.forwarded("llm")) == 1
    costs = [r.estimated_cost for r in w.usage.stored.values() if r.run_id == run.run_id]
    assert costs == [Decimal("0.006")]


# --- how the limit reaches the broker -----------------------------------------------------------


async def test_box_spec_max_spend_crosses_the_control_channel(w: World) -> None:
    """``start_box`` takes ``BoxSpec.max_spend`` into the run's limits, the control channel carries
    it to the broker process, and the broker then holds the run to it."""
    import ipaddress

    import httpx
    from oaf_kernel.contracts.m10_runner import BoxSpec, Limits

    from oaf_runner.boxes.service import _model_limits
    from oaf_runner.broker.control import HttpBrokerControl, RunListeners, create_control_app

    from ..test_broker_steps import limited_engine_spec

    run = await w.broker_run(routes=ROUTES)
    await w.set_call_cost(run, Decimal("0.03"))
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    bindings, _free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    document = limited_engine_spec(run=50)
    document["run_id"] = run.run_id
    document["definition"]["model"] = {
        "model": {"provider_id": "prv_llm", "model_name": DEFAULT_MODEL},
        "fallback": [],
        "provider_ids": ["prv_llm"],
    }
    spec = BoxSpec(
        run_id=run.run_id,
        fencing=1,
        kind="agent",
        image="oaf-agent:planted",
        limits=Limits(cpu=1, memory_mb=512, disk_mb=1024, run_time_s=60),
        routes=bindings,
        run_token=SecretStr("planted-run-token-" + "7" * 16),
        engine_spec=document,
        model_calls_used=0,
        max_spend=Decimal("0.05"),
    )
    limits = _model_limits(spec)
    assert limits is not None and limits.max_spend == Decimal("0.05")
    listeners = RunListeners(
        w.broker, w.relay, ipaddress.ip_network("127.0.0.0/8"), broker_port=0, relay_port=0
    )
    token = SecretStr("control-token-planted-6a")
    client = HttpBrokerControl(
        "http://broker:8090",
        token,
        transport=httpx.ASGITransport(app=create_control_app(listeners, token)),
    )
    try:
        await client.open_run(
            tenant,
            run.run_id,
            bindings,
            "127.0.0.13",
            SecretStr(run.token),
            box_id="box_6",
            stamp=6,
            model_limits=limits,
        )
        held = w.broker._runs[(tenant, run.run_id)]  # type: ignore[attr-defined]
        assert held.limits == limits and held.spend.max_spend == Decimal("0.05")
        answers = [await w.broker_call(run) for _ in range(3)]
        assert [a.code for a in answers] == [None, None, "broker.max_spend_reached"]
        await client.close_run(tenant, run.run_id, box_id="box_6", stamp=6)
    finally:
        await client.aclose()
        await listeners.aclose()


def test_open_run_takes_max_spend_only_with_the_limits() -> None:
    from oaf_runner.broker.control import OpenRun

    base: dict[str, Any] = {
        "tenant_id": "ten_1",
        "run_id": "run_1",
        "box_id": "box_1",
        "stamp": 1,
        "listen_address": "10.0.0.2",
        "token_length": 10,
        "token_sha256": "0" * 64,
    }
    limits: dict[str, Any] = {"max_steps": 3, "pinned_models": [], "model_calls_used": 0}
    opened = OpenRun.model_validate_json(
        OpenRun(**base, **limits, max_spend=Decimal("0.25")).model_dump_json()
    )
    assert opened.model_limits() == ModelLimits(3, frozenset(), max_spend=Decimal("0.25"))
    for bad in ({"max_spend": Decimal("0.25")}, {**limits, "max_spend": Decimal("-1")}):
        with pytest.raises(ValueError):
            OpenRun(**base, **bad)
    for value in (Decimal("-0.01"), Decimal("NaN"), Decimal("Infinity")):
        with pytest.raises(ValueError):
            ModelLimits(1, frozenset(), max_spend=value)
