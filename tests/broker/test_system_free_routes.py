# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A system box's free routes beyond the kernel suite (OpenAgenticFramework#379, ruling P4S-41;
oaf-orchestrator#6 item 5): what ``tests/contract/test_m10_system_free_routes.py`` cannot show with
the contract's caps, run here with the caps lowered, and the start and control-channel halves.

The broker side is the same harness as the suite (the real ``Broker`` over a local HTTPS upstream,
``tests.contract.test_m10_system_free_routes``), built with smaller caps so a case need not send
25 MiB or wait 30 s.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import (
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_TIMEOUT_S,
    RouteBinding,
)
from oaf_kernel.errors import ApiError
from pydantic import ValidationError

from oaf_runner.broker.control import OpenRun
from oaf_runner.broker.core import Broker
from oaf_runner.broker.steps import SYSTEM_MAX_CALLS, ModelLimits
from tests.boxes.doubles import RecordingBrokerControl, engine_spec, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.broker_harness import World
from tests.contract.test_m10_system_free_routes import (
    PUBLIC,
    SystemFreeRoutesHarness,
    system_harness,
)
from tests.phase3_doubles import service_for
from tests.support import Reply

DOCS = "docs.example.com"
FREE = f"free.{DOCS}"
CAP = 4096
TIMEOUT = 1.0
DIGEST = "sha256:" + "c4" * 32


@pytest.fixture
async def h() -> AsyncIterator[SystemFreeRoutesHarness]:
    async with system_harness(free_route_max_bytes=CAP, free_route_timeout_s=TIMEOUT) as built:
        await built.resolve(DOCS, PUBLIC)
        yield built


def _broker(**caps: Any) -> Broker:
    w = World()
    return Broker(identity=w.tokens, vault=w.vault, providers=w.providers, **caps)


def test_the_brokers_caps_default_to_the_contracts_and_are_never_raised() -> None:
    broker = _broker()
    assert broker.free_route_max_bytes == FREE_ROUTE_MAX_RESPONSE_BYTES == 25 * 1024 * 1024
    assert broker.free_route_timeout_s == FREE_ROUTE_TIMEOUT_S == 30
    assert broker.free_route_max_redirects == FREE_ROUTE_MAX_REDIRECTS == 5
    for caps in (
        {"free_route_max_bytes": FREE_ROUTE_MAX_RESPONSE_BYTES + 1},
        {"free_route_timeout_s": FREE_ROUTE_TIMEOUT_S + 0.5},
        {"free_route_max_redirects": FREE_ROUTE_MAX_REDIRECTS + 1},
        {"free_route_max_bytes": 0},
    ):
        with pytest.raises(ValueError):
            _broker(**caps)


async def test_a_chunked_body_over_the_cap_is_refused_and_none_of_it_reaches_the_box(
    h: SystemFreeRoutesHarness,
) -> None:
    """No ``Content-Length`` to refuse up front: the bytes are counted as they arrive."""
    h.replies[f"https://{DOCS}/stream"] = Reply(200, [], chunks=[b"Q" * 1024] * 5)
    h.replies[f"https://{DOCS}/fits"] = Reply(200, [], chunks=[b"Q" * 1024] * 4)
    run = await h.system_run([DOCS])
    over = await h.get(run, FREE, "/stream")
    assert (over.status, over.code) == (502, "broker.response_too_large")
    assert b"QQQQ" not in over.body
    fits = await h.get(run, FREE, "/fits")
    assert (fits.status, fits.body) == (200, b"Q" * CAP)


async def test_the_time_cap_covers_the_body_not_only_the_head(h: SystemFreeRoutesHarness) -> None:
    """The head arrives at once, the body trickles past the cap: still the timeout, nothing sent."""
    h.replies[f"https://{DOCS}/trickle"] = Reply(200, [], chunks=[b"ZQZQ"] * 4, gap=TIMEOUT / 2)
    run = await h.system_run([DOCS])
    got = await h.get(run, FREE, "/trickle")
    assert (got.status, got.code) == (504, "broker.upstream_timeout")
    assert b"ZQZQ" not in got.body


async def test_the_broker_token_echoed_by_the_upstream_is_redacted(
    h: SystemFreeRoutesHarness,
) -> None:
    run = await h.system_run([DOCS])
    await h.script(f"https://{DOCS}/echo", body=f"seen {run.token} here".encode())
    got = await h.get(run, FREE, "/echo")
    assert got.status == 200 and run.token.encode() not in got.body


async def test_an_agent_boxs_free_route_still_returns_a_redirect_unfollowed(
    h: SystemFreeRoutesHarness,
) -> None:
    """The caps and the redirects are a system box's alone: the same host given to the broker as
    an agent's ``free.<host>`` route answers the 302 itself, and its target is never contacted."""
    run = await h.system_run([])
    tenant_id = h.world.tenant("A")
    h.broker.open_run(tenant_id, run.run_id, [], [FREE])
    await h.script(f"https://{DOCS}/moved", status=302, headers=(("location", "/there"),))
    await h.script(f"https://{DOCS}/there", body=b"never")
    got = await h.get(run, FREE, "/moved")
    assert got.status == 302 and got.body != b"never"
    assert [hop.url for hop in await h.hops()] == [f"https://{DOCS}/moved"]
    # And a method a system box's route refuses is forwarded on the agent's.
    await h.script(f"https://{DOCS}/form", body=b"ok")
    assert (await h.get(run, FREE, "/form", method="POST")).code is None


def test_the_control_channel_checks_each_host_again() -> None:
    base: dict[str, Any] = {
        "tenant_id": "ten_x",
        "run_id": "run_x",
        "box_id": "box_x",
        "stamp": 1,
        "listen_address": "172.30.0.3",
        "token_length": 10,
        "token_sha256": "0" * 64,
    }
    assert OpenRun(**base, credential_free_hosts=[DOCS]).credential_free_hosts == [DOCS]
    for hosts in ([DOCS, DOCS], ["10.0.0.5"], ["Docs.example.com"], [f"{DOCS}:443"], [""]):
        with pytest.raises(ValidationError):
            OpenRun(**base, credential_free_hosts=hosts)
    with pytest.raises(ValueError):
        _broker().open_run("ten_x", "run_x", credential_free_hosts=["10.0.0.5"])


def _system(run_id: str, **update: Any) -> Any:
    base = spec(run_id=run_id, kind="system", with_engine=False)
    return type(base).model_validate({**base.model_dump(), "run_token": base.run_token, **update})


async def test_start_box_gives_the_broker_a_system_boxs_hosts_and_nothing_else() -> None:
    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    try:
        ctx = run_context()
        await service.start_box(ctx, _system(str(ctx.actor.id), credential_free_hosts=[DOCS]))
        assert broker.credential_free_hosts == [[DOCS]]
        assert broker.credential_free == [[]]  # no agent route: a system box has no definition
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize("kind", ["agent", "workflow", "diagnostic"])
async def test_start_box_refuses_hosts_on_another_kind_and_starts_the_same_spec_without(
    kind: str,
) -> None:
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        base = spec(run_id=str(ctx.actor.id), kind=kind, with_engine=kind == "agent")
        with_hosts = type(base).model_validate(
            {**base.model_dump(), "run_token": base.run_token, "credential_free_hosts": [DOCS]}
        )
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, with_hosts)
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {} and daemon.containers == {}
        # The control: the hosts were the only thing wrong with it.
        await service.start_box(ctx, base)
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize(
    "update",
    [
        {"packages": [PackagePin(package="acme.tools", version="1.0.0", identity_digest=DIGEST)]},
        {"model_calls_used": 0, "engine_spec": "engine"},
    ],
)
async def test_a_system_box_runs_no_engine_and_no_package(update: dict[str, Any]) -> None:
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        run_id = str(ctx.actor.id)
        if update.get("engine_spec") == "engine":
            update = {**update, "engine_spec": engine_spec(run_id)}
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, _system(run_id, **update))
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {} and daemon.containers == {}
        await service.start_box(ctx, _system(str(ctx.actor.id)))  # the control
    finally:
        await service.aclose()
        await api.aclose()


async def test_a_stalled_lookup_of_the_first_hop_counts_against_the_time_cap(
    h: SystemFreeRoutesHarness,
) -> None:
    """Review round 1: the deadline covers the first hop's resolution too."""
    run = await h.system_run([DOCS])
    real = h.broker._resolve

    async def stalled(host: str) -> Any:
        await asyncio.sleep(TIMEOUT * 3)
        return await real(host)

    h.broker._resolve = stalled
    got = await h.get(run, FREE, "/")
    assert (got.status, got.code) == (504, "broker.upstream_timeout")


async def test_a_system_boxs_embedding_route_is_opened_with_limits_of_its_own() -> None:
    """oaf-runner#87: M9's ingestion box names its embedding provider's route and no engine spec.
    It starts, and the broker holds it to the system box's own limits, never to none."""
    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    try:
        ctx = run_context()
        route = RouteBinding(route="provider-prv_embed", provider_id="prv_embed")
        await service.start_box(ctx, _system(str(ctx.actor.id), routes=[route]))
        assert broker.opened[-1][2] == [route]
        (limits,) = broker.model_limits
        assert limits == ModelLimits.system()
        assert (limits.any_model, limits.max_steps, limits.model_calls_used) == (
            True,
            SYSTEM_MAX_CALLS,
            0,
        )
    finally:
        await service.aclose()
        await api.aclose()


async def test_a_system_box_with_a_connection_route_is_refused() -> None:
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        run_id = str(ctx.actor.id)
        route = RouteBinding(route="con_x.api", connection_id="con_" + "1" * 32)
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, _system(run_id, routes=[route]))
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {} and daemon.containers == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_the_system_limits_admit_any_model_and_stop_at_the_backstop() -> None:
    limits = ModelLimits.system()
    assert limits.admits("prv_embed", "openai_chat", "text-embedding-3-small")
    assert not limits.admits("prv_embed", "openai_chat", None)
