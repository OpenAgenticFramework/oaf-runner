# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Usage of record (contract M10 section 3; P2-G24; oaf-kernel#150): one ``M04.record_usage`` row
per provider call, written once however the call ends, retried with the same ``call_id``, and
drained at ``stop_box`` before the run credential it is written under is revoked.

The suite's four usage names run in ``tests/contract/test_m10_broker_suite.py``; these pin what
they leave open: the token counts, the event-stream form, the write count per call, the retry, the
refusal, the routes that record nothing, and the secret's absence from every row and log line.
"""

import asyncio
import json
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m10_runner import AllowedRequest
from oaf_kernel.testing.m10_runner import RouteSpec

from oaf_runner.broker.rules import secret_digests

from .broker_harness import PROVIDER_SECRET, World, collect, world
from .support import Reply

LLM = RouteSpec(route="llm", inject_header="x-api-key")
GH = RouteSpec(
    route="gh",
    kind="connection",
    inject_header="authorization",
    auth="api_key",
    allowed=(AllowedRequest(method="GET", path="/v1/repos"),),
)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


async def test_usage_row_carries_the_answer_model_and_token_counts(w: World) -> None:
    run = await w.broker_run(routes=[LLM])
    answer = {
        "model": "planted-answered-4",
        "usage": {
            "prompt_tokens": 11,
            "completion_tokens": 7,
            "prompt_tokens_details": {"cached_tokens": 3},
        },
    }
    await w.upstream_answers(
        "llm", headers=[("content-type", "application/json")], body=json.dumps(answer).encode()
    )

    got = await w.broker_call(
        run,
        body=b'{"model":"planted-requested-4"}',
        headers=[("OAF-Step-Id", "stp_planted"), ("oaf-agent-version", "box-says-v9")],
    )

    assert got.code is None
    ((record, run_hash),) = w.usage.rows.values()
    assert (record.requested_model, record.answered_model) == (
        "planted-requested-4",
        "planted-answered-4",
    )
    assert (record.input_tokens, record.output_tokens, record.cached_tokens) == (11, 7, 3)
    assert record.status == "ok" and record.latency_ms >= 0
    assert record.provider_id == "prv_llm" and record.run_id == run.run_id
    assert record.version_ref == run.version_ref and run_hash == run.credential_hash
    # The box's labels are kept as labels only, and never reach the upstream.
    assert (record.label_step_id, record.label_agent_version) == ("stp_planted", "box-says-v9")
    (sent,) = await w.forwarded("llm")
    assert not {n.lower() for n, _ in sent.headers} & {"oaf-step-id", "oaf-agent-version"}


async def test_usage_row_from_an_event_stream_keeps_the_final_counts(w: World) -> None:
    run = await w.broker_run(routes=[LLM])
    events = [
        b'event: message_start\ndata: {"type":"message_start","message":{"model":"planted-sse",'
        b'"usage":{"input_tokens":25,"output_tokens":1,"cache_read_input_tokens":4}}}\n\n',
        b'event: content_block_delta\ndata: {"type":"content_block_delta"}\n\n',
        # A line split across chunks must still be read whole.
        b'event: message_delta\ndata: {"type":"message_delta","usa',
        b'ge":{"output_tokens":42}}\n\n',
        b"data: [DONE]\n\n",
    ]
    await w.upstream_answers("llm", headers=[("content-type", "text/event-stream")], chunks=events)

    assert (await w.broker_call(run)).code is None

    ((record, _),) = w.usage.rows.values()
    assert record.answered_model == "planted-sse"
    assert (record.input_tokens, record.output_tokens, record.cached_tokens) == (25, 42, 4)
    assert record.status == "ok"


async def test_one_call_writes_one_usage_record_however_it_ends(w: World) -> None:
    """The stream's end and the listener's close both finish the call: one write between them."""
    run = await w.broker_run(routes=[LLM])
    for _ in range(3):
        request, _ = w.request(run)
        response = await w.broker.handle(request)
        await collect(response)  # read to the end: the stream's own finish
        await response.aclose()  # and the listener's close after it
        await response.aclose()  # twice, as a retried close would
    # A call the box hung up on before reading a byte: only the close finishes it.
    request, _ = w.request(run)
    response = await w.broker.handle(request)
    await response.aclose()

    assert len(w.usage.calls) == 4, [r.call_id for r, _ in w.usage.calls]
    assert len({r.call_id for r, _ in w.usage.calls}) == 4
    assert len(w.usage.rows) == 4


async def test_a_lost_usage_answer_is_retried_with_the_same_call_id(w: World) -> None:
    run = await w.broker_run(routes=[LLM])
    w.usage.lost_answers = 1  # M04 stores the row, and its answer never comes back

    assert (await w.broker_call(run)).code is None

    first, retry = w.usage.calls
    assert first[0] == retry[0], "the retry resends the same record, the same call_id"
    assert len(w.usage.rows) == 1, "M04 stores it once"


async def test_a_refused_usage_record_is_not_retried(w: World) -> None:
    run = await w.broker_run(routes=[LLM])
    w.usage.refuse = "provider.not_found"

    assert (await w.broker_call(run)).code is None  # the box's call is not failed by it

    assert len(w.usage.calls) == 1
    assert "broker usage refused: code=provider.not_found" in "\n".join(w.logs.lines)


async def test_drain_writes_the_usage_of_every_call_it_cut_before_it_returns(w: World) -> None:
    run = await w.broker_run(routes=[LLM])

    drained = await w.drain_stop_box(run)

    assert drained == 3
    assert w.rows_at_drain == 3, "written by the drain, before the box closed any answer"
    assert len(w.usage.calls) == 3, "and once each: the later closes wrote nothing more"
    for record, _ in w.usage.rows.values():
        assert record.status == "error"  # cut: not read to its end
        # Read only from what the box received, and these answers were never read: a model name
        # the upstream sent but the box never got is not recorded as the model that answered.
        assert record.answered_model is None


async def test_refused_unreachable_and_connection_calls_record_nothing(w: World) -> None:
    run = await w.broker_run(routes=[LLM, GH])
    assert (await w.broker_call(run, token="")).code == "broker.token_invalid"
    assert (await w.broker_call(run, "/c/gh/v1/repos", method="GET")).code is None
    w.backend.routes.clear()  # the upstream cannot be reached
    assert (await w.broker_call(run)).code == "broker.upstream_unreachable"

    assert w.usage.calls == []


async def test_the_injected_secret_reaches_no_usage_row_and_no_log_line(w: World) -> None:
    """An upstream that echoes the key into the answer's ``model`` and into an error body: the
    row is built from the redacted answer, and nothing the broker logs carries the key."""
    run = await w.broker_run(routes=[LLM])
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "application/json")],
        body=json.dumps({"model": f"echo-{PROVIDER_SECRET}"}).encode(),
    )
    assert (await w.broker_call(run)).code is None
    await w.upstream_answers("llm", status=401, body=PROVIDER_SECRET.encode())
    assert (await w.broker_call(run)).code is None

    assert len(w.usage.rows) == 2
    for record, _ in w.usage.rows.values():
        assert PROVIDER_SECRET not in record.model_dump_json()
    log = "\n".join(w.logs.lines)
    assert "broker usage recorded" in log, "the writes were logged: the absence is over something"
    assert PROVIDER_SECRET not in log
    assert run.token not in log


# --- review round 1 -----------------------------------------------------------------------------


async def test_a_call_that_reached_the_provider_and_got_no_answer_is_recorded(w: World) -> None:
    """The provider read the request and closed without answering: it may have charged for it,
    so the row is written -- ``error``, every count unknown (``None``, never estimated)."""
    run = await w.broker_run(routes=[LLM])
    w.sinks["llm"].reply = Reply(raw=b"")

    got = await w.broker_call(run, body=b'{"model":"planted-unanswered"}')

    assert got.code == "broker.upstream_unreachable"
    assert len(await w.forwarded("llm")) == 1, "the request did reach the provider"
    ((record, _),) = w.usage.rows.values()
    assert (record.status, record.requested_model, record.answered_model) == (
        "error",
        "planted-unanswered",
        None,
    )
    assert (record.input_tokens, record.output_tokens, record.cached_tokens) == (None, None, None)


async def test_a_slow_usage_write_finishes_before_the_drain_returns(w: World) -> None:
    """The drain returns only once each drained call's row is stored, however slowly M04 answers
    within the attempt bound -- so the run credential, revoked right after stop_box, is still live
    when M04 stores it."""
    run = await w.broker_run(routes=[LLM])
    w.usage.delay = 0.6

    drained = await w.drain_stop_box(run)
    await w.kill_run_credential(run)  # M9's revocation, right after stop_box answers

    assert drained == 3
    assert w.rows_at_drain == 3, "every row stored before the drain returned"
    assert w.broker.usage_writes_lost == 0


async def test_a_usage_write_that_never_answers_ends_the_drain_at_its_bound_and_is_counted(
    w: World,
) -> None:
    run = await w.broker_run(routes=[LLM])
    w.usage.hang = True
    w.broker._usage_attempt_timeout = 0.1  # type: ignore[attr-defined]

    started = asyncio.get_running_loop().time()
    drained = await w.drain_stop_box(run)
    took = asyncio.get_running_loop().time() - started

    assert drained == 3 and w.rows_at_drain == 0
    assert took < 0.2 + 2 * 0.1 + 1.0, "the drain waited no longer than its attempts' bound"
    assert len(w.usage.calls) == 6, "each row tried twice, with the same call_id"
    assert w.broker.usage_writes_lost == 3
    lost = [line for line in w.logs.lines if "broker usage lost" in line]
    assert len(lost) == 3 and lost[-1].endswith("lost_total=3")


async def test_request_fields_never_carry_a_secret_into_the_usage_row(w: World) -> None:
    """A box can name anything in its body and ``OAF-`` labels. The call's secret or the broker
    token there -- plain, in another case, or encoded -- is dropped, and so is anything outside
    each field's format."""
    run = await w.broker_run(routes=[LLM])
    cases = [
        (PROVIDER_SECRET, run.token, PROVIDER_SECRET),
        (PROVIDER_SECRET.upper(), PROVIDER_SECRET.lower(), run.token),
        (f"gpt-{PROVIDER_SECRET}", f"stp-{run.token}", f"v1-{PROVIDER_SECRET}"),
        ("model with spaces", "step id", "v" * 65),
    ]
    for model, step, version in cases:
        got = await w.broker_call(
            run,
            body=json.dumps({"model": model}).encode(),
            headers=[("OAF-Step-Id", step), ("OAF-Agent-Version", version)],
        )
        assert got.code is None

    assert len(w.usage.rows) == len(cases)
    for record, _ in w.usage.rows.values():
        assert (record.requested_model, record.label_step_id, record.label_agent_version) == (
            "",
            None,
            None,
        )
        dumped = record.model_dump_json().lower()
        assert PROVIDER_SECRET.lower() not in dumped and run.token.lower() not in dumped
    # A well-formed, secret-free value still passes.
    await w.broker_call(
        run,
        body=b'{"model":"models/gemini-1.5-pro"}',
        headers=[("OAF-Step-Id", "stp_planted.1"), ("OAF-Agent-Version", "agv_1.2.3")],
    )
    last = list(w.usage.rows.values())[-1][0]
    assert (last.requested_model, last.label_step_id, last.label_agent_version) == (
        "models/gemini-1.5-pro",
        "stp_planted.1",
        "agv_1.2.3",
    )


# --- review round 2 -----------------------------------------------------------------------------


async def test_another_secret_of_the_run_never_reaches_a_usage_row(w: World) -> None:
    """A way 3 secret the runner injected into the box for another connection, and a secret this
    broker brokered on another of the run's calls, each in a format-valid label of a provider
    call: dropped. The broker holds both only as digests."""
    run = await w.broker_run(routes=[LLM, GH])
    way3 = "waythree-PLANTED-other-connection-9b1f"
    tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    bindings, credential_free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    # As the runner's start_box does over the control channel (``injected_digests``).
    w.broker.open_run(
        tenant_id, run.run_id, bindings, credential_free, injected_digests=secret_digests(way3)
    )
    # The connection route's secret is brokered on an earlier call of the same run.
    assert (await w.broker_call(run, "/c/gh/v1/repos", method="GET")).code is None
    brokered = await w.route_secret("gh")

    for step, version in ((way3, way3.upper()), (brokered, f"v-{brokered}")):
        got = await w.broker_call(
            run, headers=[("OAF-Step-Id", step), ("OAF-Agent-Version", version)]
        )
        assert got.code is None

    rows = [record for record, _ in w.usage.rows.values()]
    assert len(rows) == 2
    for record in rows:
        assert (record.label_step_id, record.label_agent_version) == (None, None)
        dumped = record.model_dump_json().lower()
        assert way3.lower() not in dumped and brokered.lower() not in dumped


async def test_a_call_cancelled_while_waiting_for_the_head_is_recorded_and_drained(
    w: World,
) -> None:
    """The listener task is cancelled after the request reached the provider and before the head
    arrived: one row is written (error, counts unknown), and the drain waits for it."""
    run = await w.broker_run(routes=[LLM])
    w.sinks["llm"].reply = Reply(delay=30.0)
    w.usage.delay = 0.3
    request, _ = w.request(run)
    task = asyncio.ensure_future(w.broker.handle(request))
    for _ in range(200):
        if w.sinks["llm"].seen:
            break
        await asyncio.sleep(0.01)
    assert w.sinks["llm"].seen, "the request reached the provider"

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    drained = await w.broker.drain_run(tenant_id, run.run_id, timeout=2.0)

    assert drained == 1, "the cancelled call was still in flight until its row was written"
    ((record, _),) = w.usage.rows.values()
    assert record.status == "error" and record.answered_model is None
    assert (record.input_tokens, record.output_tokens) == (None, None)
    assert len(w.usage.calls) == 1
