# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's per-run model limits (oaf-runner#64): ``max_steps`` and the pinned models,
server-side, on provider routes.

Every call here goes straight to the broker with the broker token, as a process in the box that
skips the engine's step gate would. The limits are given to the broker the way ``start_box`` gives
them (``open_run(model_limits=...)``), and in the last tests through ``start_box``'s own limits
and the control channel.

oaf-kernel#179: the run's step count starts at ``BoxSpec.model_calls_used``, so a run restarted in a
new box keeps the steps its earlier boxes took. Past the limit the answer is 403
``broker.max_steps_reached``; a model the run does not pin is 403 ``broker.model_not_pinned``.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import RouteBinding
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.control import HttpBrokerControl, OpenRun, RunListeners, create_control_app
from oaf_runner.broker.steps import DEFAULT_MAX_STEPS, ModelLimits, model_call, per_input_count

from .broker_harness import BrokerRun, World, world

LLM = RouteSpec("llm", "provider", inject_header="x-api-key")
OTHER = RouteSpec("other", "provider", inject_header="x-api-key")
PINNED = "model-pinned-1"
FALLBACK = "model-fallback-1"


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def _limit(
    w: World,
    run: BrokerRun,
    max_steps: int,
    models: set[tuple[str, str]],
    used: int = 0,
) -> None:
    """What ``start_box`` does through the control channel: the run opened again, with limits
    counted from ``used`` (``BoxSpec.model_calls_used``)."""
    bindings, credential_free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    w.broker.open_run(
        tenant_id,
        run.run_id,
        bindings,
        credential_free,
        model_limits=ModelLimits(
            max_steps=max_steps, models=frozenset(models), model_calls_used=used
        ),
    )


def _protocol(w: World, provider_id: str, protocol: str) -> None:
    route = w.providers.routes[provider_id]
    w.providers.routes[provider_id] = route.model_copy(update={"protocol": protocol})


def _body(model: Any = PINNED, **extra: Any) -> bytes:
    return json.dumps({"model": model, "messages": [], **extra}).encode()


async def _limited(w: World, max_steps: int = 2, used: int = 0) -> BrokerRun:
    run = await w.broker_run(routes=(LLM, OTHER))
    _limit(
        w,
        run,
        max_steps,
        {("prv_llm", PINNED), ("prv_llm", FALLBACK), ("prv_other", "x")},
        used,
    )
    return run


# --- max_steps -------------------------------------------------------------------------------


async def test_a_call_past_max_steps_is_refused_and_never_forwarded(w: World) -> None:
    run = await _limited(w, max_steps=2)

    first = await w.broker_call(run, body=_body())
    second = await w.broker_call(run, body=_body(FALLBACK))  # a fallback call is a step too
    third = await w.broker_call(run, body=_body())

    assert (first.status, second.status) == (200, 200)
    assert third.code == "broker.max_steps_reached" and third.status == 403
    assert not third.upstream_called
    assert len(await w.forwarded("llm")) == 2
    assert any(
        "code=broker.max_steps_reached" in line and "max-steps" in line for line in w.logs.lines
    )


async def test_steps_are_counted_per_run_not_per_route(w: World) -> None:
    run = await _limited(w, max_steps=2)

    assert (await w.broker_call(run, body=_body())).status == 200
    assert (await w.broker_call(run, "/c/other/v1/messages", body=_body("x"))).status == 200
    refused = await w.broker_call(run, "/c/other/v1/messages", body=_body("x"))

    assert refused.code == "broker.max_steps_reached"


async def test_two_calls_in_flight_cannot_both_take_the_last_step(w: World) -> None:
    run = await _limited(w, max_steps=1)
    real = w.vault.credential_for_broker_provider

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.05)  # both calls are in flight here at once
        return await real(*args, **kwargs)

    w.vault.credential_for_broker_provider = slow  # type: ignore[method-assign]

    answers = await asyncio.gather(
        w.broker_call(run, body=_body()), w.broker_call(run, body=_body())
    )

    assert sorted(a.status for a in answers) == [200, 403]
    assert {a.code for a in answers if a.status == 403} == {"broker.max_steps_reached"}
    assert len(await w.forwarded("llm")) == 1


async def test_opening_the_run_again_keeps_its_steps(w: World) -> None:
    run = await _limited(w, max_steps=1)
    assert (await w.broker_call(run, body=_body())).status == 200

    await _limited_again(w, run)

    assert (await w.broker_call(run, body=_body())).code == "broker.max_steps_reached"


async def _limited_again(w: World, run: BrokerRun, used: int = 0) -> None:
    _limit(w, run, 1, {("prv_llm", PINNED)}, used)


# --- the count survives a new box (oaf-kernel#179) -------------------------------------------


async def test_a_box_restarted_with_every_step_used_gets_no_provider_call(w: World) -> None:
    """The broker's count starts at ``model_calls_used``: a run whose earlier boxes took all of
    its steps gets every model call refused in its new box, and the upstream never sees one."""
    run = await _limited(w, max_steps=3, used=3)

    answers = [await w.broker_call(run, body=_body()) for _ in range(4)]

    assert {(a.code, a.status) for a in answers} == {("broker.max_steps_reached", 403)}
    assert not any(a.upstream_called for a in answers)
    assert await w.forwarded("llm") == []
    # A request that is not a model call is not a step, and still goes through.
    assert (await w.broker_call(run, "/c/llm/v1/models", method="GET", body=b"")).status == 200


async def test_a_box_restarted_with_one_step_left_gets_exactly_one(w: World) -> None:
    run = await _limited(w, max_steps=3, used=2)

    call = await w.broker_call(run, body=_body())
    past = await w.broker_call(run, body=_body())

    assert call.status == 200 and past.code == "broker.max_steps_reached"
    assert len(await w.forwarded("llm")) == 1


async def test_a_reopen_keeps_the_larger_of_its_count_and_model_calls_used(w: World) -> None:
    held = await _limited(w, max_steps=1)
    assert (await w.broker_call(held, body=_body())).status == 200
    await _limited_again(w, held, used=0)  # M9's count lags the broker's: the broker's stands
    assert (await w.broker_call(held, body=_body())).code == "broker.max_steps_reached"

    told = await _limited(w, max_steps=2)
    assert (await w.broker_call(told, body=_body())).status == 200  # one held here
    _limit(w, told, 2, {("prv_llm", PINNED)}, used=2)  # M9 counted more: its count stands
    assert (await w.broker_call(told, body=_body())).code == "broker.max_steps_reached"


def test_model_calls_used_is_never_negative_or_a_bool() -> None:
    for bad in (-1, True, 1.0):
        with pytest.raises(ValueError):
            ModelLimits(max_steps=1, models=frozenset(), model_calls_used=bad)  # type: ignore[arg-type]


async def test_a_request_that_is_not_a_model_call_takes_no_step(w: World) -> None:
    run = await _limited(w, max_steps=1)

    listing = await w.broker_call(run, "/c/llm/v1/models", method="GET", body=b"")
    call = await w.broker_call(run, body=_body())

    assert listing.status == 200 and call.status == 200


# --- the pinned models -----------------------------------------------------------------------


async def test_a_model_the_run_does_not_pin_is_refused_before_the_upstream(w: World) -> None:
    run = await _limited(w)

    answer = await w.broker_call(run, body=_body("model-not-pinned"))

    assert answer.code == "broker.model_not_pinned" and answer.status == 403
    assert not answer.upstream_called
    assert await w.forwarded("llm") == []
    # A refused model takes no step.
    assert (await w.broker_call(run, body=_body())).status == 200


async def test_a_model_pinned_on_another_provider_is_refused_on_this_route(w: World) -> None:
    run = await _limited(w)

    answer = await w.broker_call(run, body=_body("x"))  # pinned on prv_other, sent on prv_llm

    assert answer.code == "broker.model_not_pinned"


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        json.dumps({"messages": []}).encode(),
        json.dumps({"model": None}).encode(),
        json.dumps({"model": ["model-pinned-1"]}).encode(),
        b'{"model":"other-model","model":"model-pinned-1"}',
        b'{"model":"model-pinned-1","model":"other-model"}',
        b"",
    ],
    ids=["not-json", "array", "no-model", "null", "list", "dup-last", "dup-first", "empty"],
)
async def test_a_model_call_naming_no_readable_model_is_refused(w: World, body: bytes) -> None:
    run = await _limited(w)

    answer = await w.broker_call(run, body=body)

    assert answer.code == "broker.model_not_pinned"
    assert await w.forwarded("llm") == []


async def test_anthropic_token_count_is_checked_but_takes_no_step(w: World) -> None:
    run = await _limited(w, max_steps=1)
    _protocol(w, "prv_llm", "anthropic_messages")
    count = "/c/llm/v1/messages/count_tokens"

    counts = [await w.broker_call(run, count, body=_body()) for _ in range(3)]
    unpinned = await w.broker_call(run, count, body=_body("model-not-pinned"))
    call = await w.broker_call(run, body=_body())
    past = await w.broker_call(run, body=_body())

    assert [c.status for c in counts] == [200, 200, 200]
    assert unpinned.code == "broker.model_not_pinned"
    assert call.status == 200 and past.code == "broker.max_steps_reached"


async def test_gemini_reads_the_model_from_the_path(w: World) -> None:
    run = await w.broker_run(routes=(LLM,))
    _limit(w, run, 1, {("prv_llm", "models/gemini-pinned")})
    _protocol(w, "prv_llm", "gemini")
    base = "/c/llm/v1beta"

    count = await w.broker_call(run, f"{base}/models/gemini-pinned:countTokens", body=b"{}")
    other = await w.broker_call(run, f"{base}/models/gemini-other:generateContent", body=b"{}")
    encoded = await w.broker_call(
        run, f"{base}/models/gemini-pinned%2Fx:generateContent", body=b"{}"
    )
    no_model = await w.broker_call(run, f"{base}/cachedContents", body=b"{}")
    call = await w.broker_call(run, f"{base}/models/gemini-pinned:generateContent", body=b"{}")
    past = await w.broker_call(run, f"{base}/models/gemini-pinned:streamGenerateContent", body=b"")

    assert count.status == 200
    assert other.code == encoded.code == no_model.code == "broker.model_not_pinned"
    assert call.status == 200
    assert past.code == "broker.max_steps_reached"


async def test_a_run_opened_without_model_limits_gets_no_provider_call(w: World) -> None:
    """Fail closed (round 1): no limits is never "unlimited"."""
    run = await w.broker_run(routes=(LLM,))
    w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)].limits = None  # type: ignore[attr-defined]

    answer = await w.broker_call(run, body=_body())

    assert answer.code == "broker.destination_not_bound" and not answer.upstream_called
    assert any("no-model-limits" in line for line in w.logs.lines)


async def test_the_diagnostic_bound_admits_any_model_up_to_its_step_limit(w: World) -> None:
    run = await w.broker_run(routes=(LLM,))
    bindings, credential_free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    w.broker.open_run(
        tenant_id, run.run_id, bindings, credential_free, model_limits=ModelLimits.diagnostic()
    )

    answers = [
        await w.broker_call(run, body=_body(f"model-{i}")) for i in range(50)
    ]  # M9's MAX_ACTIONS, written out: the bound is checked against the script's, not itself
    past = await w.broker_call(run, body=_body("model-x"))
    unnamed = await w.broker_call(run, body=b"{}")

    assert {a.status for a in answers} == {200}
    assert past.code == "broker.max_steps_reached"
    assert unnamed.code == "broker.model_not_pinned"


# --- the rule, and where the limits come from ------------------------------------------------


def test_model_call_by_protocol() -> None:
    assert model_call("openai_chat", "GET", "/v1/models", None) is None
    assert model_call("openai_chat", "post", "/v1/chat/completions", _body()) is not None
    assert model_call("openai_chat", "POST", "/v1/embeddings", _body()).step  # type: ignore[union-attr]
    count = model_call("anthropic_messages", "POST", "/v1/messages/count_tokens", _body())
    assert count is not None and not count.step and count.model == PINNED
    gemini = model_call("gemini", "POST", "/v1beta/models/g-1:generateContent", b"")
    assert gemini is not None and gemini.model == "g-1" and gemini.step


def limited_engine_spec(**limits: Any) -> dict[str, Any]:
    from tests.boxes.doubles import engine_spec

    document = engine_spec("run_1")
    definition = dict(document["definition"])
    definition["model"] = {
        "model": {"provider_id": "prv_1", "model_name": "model-a"},
        "fallback": [{"provider_id": "prv_2", "model_name": "model-b"}],
        "provider_ids": ["prv_1", "prv_2"],
    }
    if "agent" in limits:
        definition["limits"] = {"max_steps": limits["agent"]}
    document["definition"] = definition
    if "run" in limits:
        document["limits"] = {"max_steps": limits["run"]}
    return document


def test_limits_follow_the_engines_rule_run_then_agent_then_default() -> None:
    pinned = frozenset({("prv_1", "model-a"), ("prv_2", "model-b")})

    assert ModelLimits.from_engine_spec(limited_engine_spec(run=3, agent=9), 0) == ModelLimits(
        3, pinned
    )
    assert ModelLimits.from_engine_spec(limited_engine_spec(agent=9), 0) == ModelLimits(9, pinned)
    assert ModelLimits.from_engine_spec(limited_engine_spec(), 0) == ModelLimits(
        DEFAULT_MAX_STEPS, pinned
    )
    # oaf-kernel#179: the count M9 passed rides with the limits.
    assert ModelLimits.from_engine_spec(limited_engine_spec(run=3), 2) == ModelLimits(
        3, pinned, model_calls_used=2
    )


async def test_the_control_channel_carries_the_limits_to_the_broker(w: World) -> None:
    import ipaddress

    listeners = RunListeners(
        w.broker, w.relay, ipaddress.ip_network("127.0.0.0/8"), broker_port=0, relay_port=0
    )
    token = SecretStr("control-token-planted-5a")
    client = HttpBrokerControl(
        "http://broker:8090",
        token,
        transport=httpx.ASGITransport(app=create_control_app(listeners, token)),
    )
    limits = ModelLimits(max_steps=5, models=frozenset({("prv_1", "m")}), model_calls_used=4)
    tenant = w.tenant("A")
    try:
        await client.open_run(
            tenant,
            "run_1",
            [RouteBinding(route="llm", provider_id="prv_1")],
            "127.0.0.11",
            SecretStr("brk_control_planted_token"),
            box_id="box_1",
            stamp=1,
            model_limits=limits,
        )
        assert w.broker._runs[(tenant, "run_1")].limits == limits  # type: ignore[attr-defined]
        await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)
    finally:
        await client.aclose()
        await listeners.aclose()


async def test_a_restarted_box_spec_reaches_the_broker_with_its_count(w: World) -> None:
    """End to end on the runner's side: the limits ``start_box`` builds from a ``BoxSpec`` whose
    ``model_calls_used`` equals its ``max_steps`` cross the control channel, and the broker then
    refuses every model call of the run, forwarding none."""
    import ipaddress

    from oaf_kernel.contracts.m10_runner import BoxSpec, Limits

    from oaf_runner.boxes.service import _model_limits

    run = await w.broker_run(routes=(LLM,))
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    bindings, _free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    document = limited_engine_spec(run=2)
    document["run_id"] = run.run_id
    document["definition"]["model"] = {
        "model": {"provider_id": "prv_llm", "model_name": PINNED},
        "fallback": [],
        "provider_ids": ["prv_llm"],
    }

    def box(used: int) -> BoxSpec:
        return BoxSpec(
            run_id=run.run_id,
            fencing=1,
            kind="agent",
            image="oaf-agent:planted",
            limits=Limits(cpu=1, memory_mb=512, disk_mb=1024, run_time_s=60),
            routes=bindings,
            run_token=SecretStr("planted-run-token-" + "7" * 16),
            engine_spec=document,
            model_calls_used=used,
        )

    listeners = RunListeners(
        w.broker, w.relay, ipaddress.ip_network("127.0.0.0/8"), broker_port=0, relay_port=0
    )
    token = SecretStr("control-token-planted-5b")
    client = HttpBrokerControl(
        "http://broker:8090",
        token,
        transport=httpx.ASGITransport(app=create_control_app(listeners, token)),
    )
    try:
        limits = _model_limits(box(used=2))
        assert limits is not None and (limits.max_steps, limits.model_calls_used) == (2, 2)
        await client.open_run(
            tenant,
            run.run_id,
            bindings,
            "127.0.0.12",
            SecretStr(run.token),
            box_id="box_2",
            stamp=2,
            model_limits=limits,
        )
        answers = [await w.broker_call(run, body=_body()) for _ in range(3)]
        assert {(a.code, a.status) for a in answers} == {("broker.max_steps_reached", 403)}
        assert await w.forwarded("llm") == []
        await client.close_run(tenant, run.run_id, box_id="box_2", stamp=2)
    finally:
        await client.aclose()
        await listeners.aclose()


def test_open_run_takes_both_limits_or_neither() -> None:
    base: dict[str, Any] = {
        "tenant_id": "ten_1",
        "run_id": "run_1",
        "box_id": "box_1",
        "stamp": 1,
        "listen_address": "10.0.0.2",
        "token_length": 10,
        "token_sha256": "0" * 64,
    }
    with pytest.raises(ValueError):
        OpenRun(**base, max_steps=3)
    with pytest.raises(ValueError):
        OpenRun(**base, pinned_models=[("prv_1", "m")])
    with pytest.raises(ValueError):
        OpenRun(**base, max_steps=0, pinned_models=[], model_calls_used=0)
    # oaf-kernel#179: the count comes with the limits, never alone and never left out.
    with pytest.raises(ValueError):
        OpenRun(**base, max_steps=3, pinned_models=[])
    with pytest.raises(ValueError):
        OpenRun(**base, model_calls_used=0)
    with pytest.raises(ValueError):
        OpenRun(**base, max_steps=3, pinned_models=[], model_calls_used=-1)
    with pytest.raises(ValueError):
        OpenRun(**base, max_steps=3, pinned_models=[], model_calls_used="2")
    limits = OpenRun(**base, max_steps=3, pinned_models=[], model_calls_used=2).model_limits()
    assert limits == ModelLimits(3, frozenset(), model_calls_used=2)
    assert OpenRun(**base).model_limits() is None


# --- oaf-runner#94: a long-lived run's steps are per input ---------------------------------------


def test_per_input_count_is_the_reopen_rule() -> None:
    assert per_input_count(5, 2, 1, 2) == (5, 2)  # same input: the larger
    assert per_input_count(1, 2, 4, 2) == (4, 2)
    assert per_input_count(5, 2, 0, 3) == (0, 3)  # greater: M9's count
    assert per_input_count(5, 3, 0, 2) == (5, 3)  # smaller: nothing
    assert per_input_count(5, 0, 0, 0) == (5, 0)  # no input on either side: run-wide larger-of


def test_input_seq_is_never_negative_or_a_bool() -> None:
    for bad in (-1, True, 1.0):
        with pytest.raises(ValueError):
            ModelLimits(max_steps=1, models=frozenset(), input_seq=bad)  # type: ignore[arg-type]


async def test_begin_input_crosses_the_control_channel_for_the_current_attempt_only(
    w: World,
) -> None:
    """The open carries ``input_seq``; ``begin_input`` from the runner restarts a greater input's
    count for the run's current attempt, and is a no-op for any other attempt; the control
    listener refuses a caller without the service token."""
    import ipaddress

    from oaf_runner.broker.control import INPUT_PATH, BrokerControlFailed

    run = await w.broker_run(routes=(LLM,))
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    bindings, _free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    listeners = RunListeners(
        w.broker, w.relay, ipaddress.ip_network("127.0.0.0/8"), broker_port=0, relay_port=0
    )
    token = SecretStr("control-token-planted-5c")
    app = create_control_app(listeners, token)
    client = HttpBrokerControl("http://broker:8090", token, transport=httpx.ASGITransport(app=app))
    limits = ModelLimits(
        max_steps=1,
        models=frozenset({("prv_llm", PINNED)}),
        model_calls_used=1,
        input_seq=3,
    )
    try:
        await client.open_run(
            tenant,
            run.run_id,
            bindings,
            "127.0.0.13",
            SecretStr(run.token),
            box_id="box_3",
            stamp=3,
            model_limits=limits,
        )
        held = w.broker._runs[(tenant, run.run_id)]  # type: ignore[attr-defined]
        assert (held.steps, held.input_seq) == (1, 3)
        refused = await w.broker_call(run, body=_body())
        assert refused.code == "broker.max_steps_reached"
        # Another attempt's word, and no word at all from a caller without the token.
        with pytest.raises(BrokerControlFailed):  # not applied: the caller hears a failure
            await client.begin_input(
                tenant, run.run_id, box_id="box_2", input_seq=4, model_calls_used=0
            )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as raw:
            denied = await raw.post(
                f"http://broker:8090{INPUT_PATH}",
                json={
                    "tenant_id": tenant,
                    "run_id": run.run_id,
                    "box_id": "box_3",
                    "input_seq": 4,
                    "model_calls_used": 0,
                },
            )
        assert denied.status_code == 401
        assert (held.steps, held.input_seq) == (1, 3)
        # The current attempt's word for a greater input: one step again.
        await client.begin_input(
            tenant, run.run_id, box_id="box_3", input_seq=4, model_calls_used=0
        )
        assert (held.steps, held.input_seq) == (0, 4)
        assert (await w.broker_call(run, body=_body())).code is None
        await client.close_run(tenant, run.run_id, box_id="box_3", stamp=3)
    finally:
        await client.aclose()
        await listeners.aclose()


async def test_begin_input_never_moves_a_diagnostic_or_system_bound(w: World) -> None:
    run = await w.broker_run(routes=(LLM,))  # the harness opens with any-model limits
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    held = w.broker._runs[(tenant, run.run_id)]  # type: ignore[attr-defined]
    held.steps = 7
    assert w.broker.begin_input(tenant, run.run_id, 2, 0) is False
    assert (held.steps, held.input_seq) == (7, 0)
