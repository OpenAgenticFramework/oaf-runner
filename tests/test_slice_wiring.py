# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The thin slice's wiring (OpenAgenticFramework#246): G5, G6, G7, G11 in this repository.

What each test here pins is a **crossing**: the runner to the broker's control listener, the
components to other modules' internal contracts, the internal listener to ``BoxService``, the
backend to a broker that compose named. The components themselves are tested where they live.
"""

import ipaddress
import socket
from collections.abc import AsyncIterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant, BrokerToken
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import HeaderInjection, ProviderRoute, UsageRecordIn
from oaf_kernel.contracts.m05_tools import (
    GITHUB_TOKEN,
    ConnectionInfo,
    RouteSpec,
    RouteSpecs,
    route_specs_for,
)
from oaf_kernel.contracts.m09_orchestrator import (
    AskHostRequest,
    AskHostResponse,
    ClaimCurrent,
    Done,
    ReportHostRefusedRequest,
)
from oaf_kernel.contracts.m10_runner import Limits, RouteBinding, RunnerInternalV1
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import declared_operations, operation_path
from oaf_kernel.internal.idempotency import bound_idempotency_key
from pydantic import SecretStr

from oaf_runner.app import RunnerBoxes, create_internal_app, runner_boxes
from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService
from oaf_runner.broker.control import (
    CLOSE_PATH,
    DRAIN_PATH,
    OPEN_PATH,
    BrokerControlFailed,
    HttpBrokerControl,
    RunListeners,
    create_control_app,
)
from oaf_runner.broker.core import token_digest_of
from oaf_runner.broker.main import build_broker
from oaf_runner.broker.rules import secret_digests
from oaf_runner.clients import (
    RemoteBoxReports,
    RemoteBrokerIdentity,
    RemoteBrokerTokens,
    RemoteBrokerVault,
    RemoteConnectionRoutes,
    RemoteHostAccess,
    RemoteInjections,
    RemoteProviderRoutes,
    RemoteUsageRecorder,
)
from oaf_runner.internal import RunnerInternal
from oaf_runner.settings import SettingError, Settings
from tests.boxes.doubles import AGENT_IMAGE, StubBrokerTokens, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.broker_harness import World, world

TOKEN = SecretStr("svc-runner-planted-" + "4" * 24)
POOL = ipaddress.ip_network("127.0.0.0/8")  # a test's per-run pool: loopback, so it can bind
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)


def _settings(**over: object) -> Settings:
    values: dict[str, object] = {
        "bind_address": "172.28.0.10",
        "egress_platform_networks": ["172.28.0.0/16", "172.30.0.0/16"],
    }
    values.update(over)
    return Settings(**values)  # type: ignore[arg-type]


# --- the control channel (G7) --------------------------------------------------------------------


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


@pytest.fixture
async def control(w: World) -> AsyncIterator[tuple[RunListeners, HttpBrokerControl]]:
    listeners = RunListeners(w.broker, w.relay, POOL, broker_port=0, relay_port=0)
    app = create_control_app(listeners, TOKEN)
    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=httpx.ASGITransport(app=app))
    try:
        yield listeners, client
    finally:
        await client.aclose()
        await listeners.aclose()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def test_open_records_routes_and_digest_and_binds_on_the_run_address(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    routes = [RouteBinding(route="llm", provider_id="prv_1")]
    token = SecretStr("brk_control_planted_token")

    await client.open_run(tenant, "run_1", routes, "127.0.0.9", token, box_id="box_1", stamp=1)

    assert listeners.addresses() == ["127.0.0.9"]
    # Only the digest crossed: the broker keeps hashes and recognises the token in a query.
    assert f"{len(token.get_secret_value())}:" in w.broker.stored_token_material()[0]
    assert w.broker.carries_known_token(f"/v1/runs?k={token.get_secret_value()}")
    with socket.create_connection(("127.0.0.9", listeners.broker_port), timeout=1):
        pass  # the run's broker listener answers on its address
    with (
        pytest.raises(OSError),
        socket.create_connection(("127.0.0.10", listeners.broker_port), timeout=1),
    ):
        pass  # and on no other: the bind is the run's address, never a wildcard

    await client.drain(tenant, "run_1")
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)

    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []


async def test_open_carries_injected_secret_digests_never_values(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Way 3: the runner hands the broker digests of the secrets it wrote into the box, over the
    control channel, so the broker can keep them out of usage rows without ever holding one."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    planted = "waythree-PLANTED-control-5d2e"
    digests = sorted(secret_digests(planted))
    sent: list[bytes] = []
    real = client._http.send  # type: ignore[attr-defined]

    async def spy(request: httpx.Request, **kw: Any) -> httpx.Response:
        sent.append(request.content)
        return await real(request, **kw)

    client._http.send = spy  # type: ignore[attr-defined,method-assign]
    await client.open_run(
        tenant,
        "run_1",
        [],
        "127.0.0.9",
        SecretStr("brk_control_planted_token"),
        box_id="box_1",
        stamp=1,
        injected_digests=digests,
    )

    assert sent and all(planted.encode() not in body for body in sent)
    run = w.broker._runs[(tenant, "run_1")]  # type: ignore[attr-defined]
    assert set(digests) <= run.secrets
    await client.drain(tenant, "run_1")
    assert run.secrets == set(), "cleared at drain"
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)


async def test_open_refuses_an_address_outside_the_per_run_pool(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """A control call cannot put a box-facing listener on a platform address."""
    listeners, client = control

    with pytest.raises(ApiError) as refused:
        await client.open_run(
            w.tenant("A"), "run_1", [], "172.28.0.10", SecretStr("brk_x"), box_id="box_1", stamp=1
        )

    assert refused.value.code == "box.start_failed"
    assert listeners.addresses() == []


async def test_the_control_listener_refuses_any_other_token(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    listeners, _ = control
    app = create_control_app(listeners, TOKEN)
    body = {"tenant_id": w.tenant("A"), "run_id": "run_1"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://broker"
    ) as raw:
        for headers in (
            {},
            {"Authorization": "Service wrong"},
            {"Authorization": f"Bearer {TOKEN.get_secret_value()}"},
        ):
            for path in (OPEN_PATH, DRAIN_PATH, CLOSE_PATH):
                answer = await raw.post(path, json=body, headers=headers)
                assert answer.status_code == 401, (path, headers)
        good = {"Authorization": f"Service {TOKEN.get_secret_value()}"}
        assert (await raw.post(DRAIN_PATH, json=body, headers=good)).status_code == 200


async def test_a_drain_the_broker_cannot_answer_raises_for_stop_box_to_log(
    control: tuple[RunListeners, HttpBrokerControl],
) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=httpx.MockTransport(down))
    with pytest.raises(BrokerControlFailed):
        await client.drain("ten_x", "run_1")
    await client.aclose()


async def test_an_open_delayed_past_its_own_close_is_refused_and_leaves_nothing_open(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """oaf-runner#33 item 3: a start that failed closed the run; its open, delayed in flight, then
    lands. It must not reopen the run's listeners or bring back its token digest, because nothing
    will close the run again."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    token = SecretStr("brk_control_late_open_token")

    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)  # the failed start's cleanup
    with pytest.raises(ApiError) as refused:
        await client.open_run(tenant, "run_1", [], "127.0.0.9", token, box_id="box_1", stamp=1)

    assert refused.value.code == "box.start_failed"
    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []
    assert not w.broker.carries_known_token(token.get_secret_value())

    # The control: the run's next start is a new attempt, and it opens.
    await client.open_run(tenant, "run_1", [], "127.0.0.9", token, box_id="box_2", stamp=2)
    assert listeners.addresses() == ["127.0.0.9"]
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)
    assert listeners.addresses() == []


async def test_a_stale_close_of_an_old_attempt_leaves_the_retrys_listeners_and_digest(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Review round 1: the old attempt's close, delayed past the retry's open, must not close the
    run the retry now holds -- only what the old attempt opened itself."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    old, new = SecretStr("brk_old_attempt_token_1"), SecretStr("brk_new_attempt_token_2")

    await client.open_run(tenant, "run_1", [], "127.0.0.9", old, box_id="box_1", stamp=1)
    await client.open_run(tenant, "run_1", [], "127.0.0.10", new, box_id="box_2", stamp=2)
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)  # delayed, stale

    assert listeners.addresses() == ["127.0.0.10"], "only the old attempt's own listener ended"
    assert w.broker.carries_known_token(new.get_secret_value())
    with socket.create_connection(("127.0.0.10", listeners.broker_port), timeout=1):
        pass

    # The current attempt's close still closes the whole run.
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)
    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []


async def test_a_stale_close_does_not_take_an_address_the_retry_was_given_again(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """A per-run subnet can be reused: the retry got the old attempt's address, so the listener
    there is the retry's and a stale close leaves it."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    token = SecretStr("brk_same_address_token_3")

    await client.open_run(tenant, "run_1", [], "127.0.0.9", token, box_id="box_1", stamp=1)
    await client.open_run(tenant, "run_1", [], "127.0.0.9", token, box_id="box_2", stamp=2)
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)

    assert listeners.addresses() == ["127.0.0.9"]
    assert w.broker.carries_known_token(token.get_secret_value())
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)
    assert listeners.addresses() == []


async def test_an_older_attempt_landing_first_then_closing_late_leaves_the_newer_intact(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Review case (a): A opens, B opens, A's close arrives late. B keeps the run, and A's own
    open, repeated after B, is refused as older."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    a, b = SecretStr("brk_older_attempt_a_1"), SecretStr("brk_newer_attempt_b_2")

    await client.open_run(tenant, "run_1", [], "127.0.0.9", a, box_id="box_a", stamp=1)
    await client.open_run(tenant, "run_1", [], "127.0.0.10", b, box_id="box_b", stamp=2)
    with pytest.raises(ApiError):
        await client.open_run(tenant, "run_1", [], "127.0.0.9", a, box_id="box_a", stamp=1)
    await client.close_run(tenant, "run_1", box_id="box_a", stamp=1)

    assert listeners.addresses() == ["127.0.0.10"]
    assert w.broker.carries_known_token(b.get_secret_value())
    await client.close_run(tenant, "run_1", box_id="box_b", stamp=2)
    assert listeners.addresses() == []


async def test_an_older_attempts_open_delayed_past_the_newers_is_refused(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Review case (b): A's open never landed before B's. Arrival order would make A current and
    its close would tear B down; the stamp says A is older, so its open is refused and records
    nothing, and its close is stale."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    a, b = SecretStr("brk_delayed_attempt_a_3"), SecretStr("brk_landed_attempt_b_4")

    await client.open_run(tenant, "run_1", [], "127.0.0.10", b, box_id="box_b", stamp=2)
    with pytest.raises(ApiError) as refused:
        await client.open_run(tenant, "run_1", [], "127.0.0.9", a, box_id="box_a", stamp=1)
    assert refused.value.code == "box.start_failed"
    assert listeners.addresses() == ["127.0.0.10"], "no listener for the refused open"
    assert not w.broker.carries_known_token(a.get_secret_value()), "no digest either"

    await client.close_run(tenant, "run_1", box_id="box_a", stamp=1)

    assert listeners.addresses() == ["127.0.0.10"]
    assert w.broker.carries_known_token(b.get_secret_value())
    await client.close_run(tenant, "run_1", box_id="box_b", stamp=2)
    assert listeners.addresses() == []


async def test_an_older_open_after_the_newer_attempt_closed_is_still_refused(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """The run's newest stamp outlives the close, so a very late older open cannot reopen it."""
    listeners, client = control
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    tenant = w.tenant("A")
    await client.open_run(
        tenant, "run_1", [], "127.0.0.10", SecretStr("brk_b_5"), box_id="box_b", stamp=2
    )
    await client.close_run(tenant, "run_1", box_id="box_b", stamp=2)
    with pytest.raises(ApiError):
        await client.open_run(
            tenant, "run_1", [], "127.0.0.9", SecretStr("brk_a_6"), box_id="box_a", stamp=1
        )
    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []


async def test_a_closed_attempt_is_forgotten_after_its_ttl(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """The memory of closed attempts is bounded: past the TTL an entry goes."""
    from oaf_runner.broker.control import CLOSED_ATTEMPT_TTL_S

    listeners, client = control
    now = [1000.0]
    listeners.clock = lambda: now[0]
    await client.close_run(w.tenant("A"), "run_1", box_id="box_1", stamp=1)
    assert len(listeners._closed) == 1
    now[0] += CLOSED_ATTEMPT_TTL_S + 1
    await client.close_run(w.tenant("A"), "run_2", box_id="box_2", stamp=2)
    assert list(listeners._closed) == [(w.tenant("A"), "run_2", "box_2")]


async def test_the_drain_call_ends_at_its_overall_deadline_however_slow_the_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """oaf-runner#33 item 6: httpx's timeout bounds inactivity, not the call. A broker whose answer
    never finishes must not hold stop_box past the drain's bound, its usage writes and margin."""
    import asyncio
    import time

    from oaf_runner.broker import control as control_module

    monkeypatch.setattr(control_module, "DRAIN_TIMEOUT_S", 0.2)
    monkeypatch.setattr(control_module, "_DRAIN_MARGIN_S", 0.1)
    monkeypatch.setattr(control_module, "USAGE_WRITE_BOUND_S", 0.2)

    async def slow(request: httpx.Request) -> httpx.Response:
        # A transport that ignores httpx's per-read timeouts, as a trickling answer does.
        await asyncio.sleep(3)
        return httpx.Response(200, json={"in_flight": 0})

    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=httpx.MockTransport(slow))
    started = time.monotonic()
    try:
        with pytest.raises(BrokerControlFailed):
            await client.drain("ten_x", "run_1")
    finally:
        await client.aclose()
    assert time.monotonic() - started < 1.5


# --- the other modules, over internal calls ------------------------------------------------------


class Recording:
    """An internal client double: records each call with the credential and key bound then."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[tuple[str, Any, TenantContext | None, str | None]] = []

    def __getattr__(self, name: str) -> Any:
        async def call(request: Any) -> Any:
            self.calls.append(
                (name, request, current_tenant_context.get(), bound_idempotency_key())
            )
            return self.answers[name]

        return call


async def test_broker_tokens_forward_the_run_credential_with_stable_keys() -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    m01 = Recording(
        {
            "issue_broker_token": BrokerToken(token=SecretStr("brk_1")),
            "bind_broker_token": object(),
            "revoke_broker_tokens": object(),
        }
    )
    tokens = RemoteBrokerTokens(m01)  # type: ignore[arg-type]

    assert (await tokens.issue_broker_token(ctx, run_id)).get_secret_value() == "brk_1"
    await tokens.bind_broker_token(ctx, run_id, BrokerBinding(box_address="172.30.0.2"))
    await tokens.bind_broker_token(ctx, run_id, BrokerBinding(box_address="172.30.0.2"))
    await tokens.revoke_broker_tokens(ctx, run_id)

    assert [c[0] for c in m01.calls] == [
        "issue_broker_token",
        "bind_broker_token",
        "bind_broker_token",
        "revoke_broker_tokens",
    ]
    assert all(c[2] is ctx for c in m01.calls), "every call forwards the run's own credential"
    keys = [c[3] for c in m01.calls]
    assert len(set(keys)) == 4, "keys never collide: a run id recurs across fencing generations"
    assert current_tenant_context.get() is None, "nothing stays bound after the call"


async def test_box_reports_forward_the_boxs_credential_and_claims_take_none() -> None:
    ctx = run_context()
    m09 = Recording({"report_box_state": Done(), "claim_is_current": ClaimCurrent(current=True)})
    reports = RemoteBoxReports(m09)  # type: ignore[arg-type]

    await reports(ctx, "run_1", 2, "exited", "exit_0")
    assert await reports.claim_is_current("run_1", 2) is True

    (report, claim) = m09.calls
    assert report[2] is ctx and report[3] == "m10-box-state-run_1-2-exited"
    assert (report[1].run_id, report[1].fencing, report[1].state) == ("run_1", 2, "exited")
    assert claim[2] is None, "claim_is_current carries no credential"


async def test_host_access_asks_m09_under_the_runs_credential_with_a_fresh_key_each_time() -> None:
    """OpenAgenticFramework#55: ``ask_host`` is never deduplicated (M09 point 3), so two polls
    for one host carry two keys; a stored ``pending`` replayed to the second would hide the
    answer."""
    ctx = run_context()
    m09 = Recording(
        {
            "ask_host": AskHostResponse(answer="allowed", action_id="pa_1"),
            "report_host_refused": Done(),
        }
    )
    access = RemoteHostAccess(m09)  # type: ignore[arg-type]

    assert await access.ask_host(ctx, "run_1", 3, "news.example.com") == "allowed"
    assert await access.ask_host(ctx, "run_1", 3, "news.example.com") == "allowed"
    first, second = m09.calls
    assert first[1] == AskHostRequest(run_id="run_1", fencing=3, host="news.example.com")
    assert first[2] is ctx and second[2] is ctx
    assert first[3] and second[3] and first[3] != second[3]
    assert current_tenant_context.get() is None


async def test_host_refused_reports_are_keyed_by_run_fencing_and_host() -> None:
    ctx = run_context()
    m09 = Recording({"report_host_refused": Done()})
    access = RemoteHostAccess(m09)  # type: ignore[arg-type]

    await access.report_host_refused(ctx, "run_1", 3, "news.example.com")
    await access.report_host_refused(ctx, "run_1", 3, "news.example.com")
    (one, two) = m09.calls
    assert one[1] == ReportHostRefusedRequest(run_id="run_1", fencing=3, host="news.example.com")
    assert one[2] is ctx
    assert one[3] == two[3] == "m10-host-refused-run_1-3-news.example.com"


async def test_broker_ports_forward_the_grants_run_credential() -> None:
    ctx = run_context()
    grant = BrokerGrant(
        tenant_id=ctx.tenant_id,
        run_id="run_1",
        version_ref="agv_1",
        bound_connection_ids=frozenset(),
        providers=frozenset({"prv_1"}),
        run_credential_hash=SecretStr("h" * 64),
    )
    route = ProviderRoute(
        provider_id="prv_1",
        base_url="https://api.provider.example",
        protocol="openai_chat",
        injection=HeaderInjection(header="Authorization", scheme="Bearer"),
    )
    m01 = Recording({"resolve_broker_token": grant, "is_credential_live": _Live()})
    m04 = Recording({"get_provider_route": route})
    identity = RemoteBrokerIdentity(m01)  # type: ignore[arg-type]

    assert await identity.resolve_broker_token("a" * 64, BrokerBinding(box_address="x")) == grant
    assert await identity.is_credential_live(ctx) is True
    assert await RemoteProviderRoutes(m04).get_provider_route(ctx, "prv_1") == route  # type: ignore[arg-type]

    resolve, live = m01.calls
    assert resolve[2] is None, "the lookup runs before the broker holds any tenant"
    assert resolve[1].token_hash.get_secret_value() == "a" * 64
    assert live[2] is ctx and m04.calls[0][2] is ctx
    secret = SecretValue(kind="key_value", fields={"token": "ghp-PLANTED-wiring"})
    m03 = Recording({"credential_for_broker": secret})
    vault = RemoteBrokerVault(m03)  # type: ignore[arg-type]
    assert await vault.credential_for_broker(ctx, "con_1") == secret
    ((name, request, bound, _key),) = m03.calls
    assert (name, request.connection_id, bound) == ("credential_for_broker", "con_1", ctx)


def test_a_route_naming_its_provider_kind_is_read() -> None:
    """oaf-engines#74: M04 now names the provider's kind on a route. The route model refuses a
    field it does not know, so a broker on an older kernel would refuse every route M04 sends and
    no model call would go out. This is the broker reading M04's answer as it arrives."""
    wire = (
        '{"provider_id": "prv_1", "base_url": "https://api.openai.com/v1", '
        '"protocol": "openai_chat", "kind": "openai", '
        '"injection": {"kind": "header", "header": "Authorization", "scheme": "Bearer"}}'
    )
    assert ProviderRoute.model_validate_json(wire).kind == "openai"


async def test_usage_records_forward_the_run_credential_keyed_on_the_call_id() -> None:
    """oaf-kernel#150: ``record_usage`` under the run's own credential, with the record's
    ``call_id`` as the idempotency key -- so a retry of one record carries one key, and two calls
    never share one."""
    ctx = run_context()
    m04 = Recording({"record_usage": object()})
    usage = RemoteUsageRecorder(m04)  # type: ignore[arg-type]

    def record(call_id: str) -> UsageRecordIn:
        return UsageRecordIn(
            call_id=call_id,
            run_id="run_1",
            version_ref="agv_1",
            provider_id="prv_1",
            requested_model="m",
            answered_model="m",
            input_tokens=1,
            output_tokens=2,
            cached_tokens=None,
            latency_ms=3,
            status="ok",
        )

    await usage.record_usage(ctx, record("call_a"))
    await usage.record_usage(ctx, record("call_a"))  # the broker's retry of the same record
    await usage.record_usage(ctx, record("call_b"))

    assert all(c[0] == "record_usage" and c[2] is ctx for c in m04.calls)
    keys = [c[3] for c in m04.calls]
    assert keys[0] == keys[1] == "m10-record-usage-call_a"
    assert keys[2] == "m10-record-usage-call_b"
    assert current_tenant_context.get() is None


async def test_injection_asks_m03_under_the_run_credential_for_a_local_box() -> None:
    ctx = run_context()
    secret = SecretValue(kind="key_value", fields={"token": "ghp-PLANTED-inject"})
    m03 = Recording({"injection_for_run": secret})
    injections = RemoteInjections(m03)  # type: ignore[arg-type]

    found = await injections.injection_for_run(ctx, "con_1", on_remote_runner=False)

    assert found == secret
    ((name, request, bound, key),) = m03.calls
    assert (name, request.connection_id, request.on_remote_runner, bound, key) == (
        "injection_for_run",
        "con_1",
        False,
        ctx,
        None,  # not mutating: never deduplicated (it returns a secret)
    )


def _spec(connection_id: str, template: str) -> RouteSpec:
    (spec,) = [
        s
        for s in route_specs_for(
            ConnectionInfo(
                connection_id=connection_id,
                name="planted",
                kind="github_token",
                status="ok",
                repository="acme/demo",
                secret_id="sec_planted",
            ),
            GITHUB_TOKEN,
        )
        if s.template == template
    ]
    return spec


async def test_connection_routes_forward_the_run_credential_and_pick_the_template() -> None:
    """M05's ``route_specs`` under the grant's run credential (R3); the asked template's
    ``upstream_route()``, exact entries and no prefixes; nothing for a template M5 does not
    give, or for a spec naming a connection other than the one asked for."""
    ctx = run_context()
    specs = RouteSpecs(routes=[_spec("con_1", "github_api"), _spec("con_1", "github_git")])
    m05 = Recording({"route_specs": specs})
    routes = RemoteConnectionRoutes(m05)  # type: ignore[arg-type]

    git = await routes.connection_route(ctx, "con_1", "github_git")
    assert git == _spec("con_1", "github_git").upstream_route()
    assert (git.kind, git.inject_encoding, git.paths) == (
        "connection",
        "basic_x_access_token",
        None,
    )
    ((name, request, bound, _key),) = m05.calls
    assert (name, request.connection_ids, bound) == ("route_specs", ["con_1"], ctx)

    with pytest.raises(ApiError) as missing:
        await routes.connection_route(ctx, "con_1", "github_admin")
    assert missing.value.code == "connection.not_found"
    elsewhere = RemoteConnectionRoutes(
        Recording({"route_specs": RouteSpecs(routes=[_spec("con_2", "github_git")])})  # type: ignore[arg-type]
    )
    with pytest.raises(ApiError):
        await elsewhere.connection_route(ctx, "con_1", "github_git")


class _Live:
    live = True


# --- the internal listener (G5) ------------------------------------------------------------------


def _service() -> BoxService:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    backend = DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
    )
    return BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
    )


@contextmanager
def _bound(ctx: TenantContext) -> Any:
    token = current_tenant_context.set(ctx)
    try:
        yield
    finally:
        current_tenant_context.reset(token)


async def test_start_and_stop_box_run_under_the_adapters_bound_credential() -> None:
    from oaf_kernel.contracts.m10_runner import StopBoxRequest

    service = _service()
    internal = RunnerInternal(proxy=object(), boxes=service)  # type: ignore[arg-type]
    ctx = run_context()

    with _bound(ctx):
        box = await internal.start_box(spec(run_id=str(ctx.actor.id)))
        await internal.stop_box(StopBoxRequest(box_id=box.id, reason="run_ended"))
        assert (await service.get_box(ctx, box.id)).status == "gone"
    with pytest.raises(RuntimeError):
        await internal.start_box(spec(run_id=str(ctx.actor.id)))  # nothing bound: refused


async def test_snapshot_workspace_reaches_the_service_and_fails_closed_without_m18() -> None:
    """oaf-runner#67: the listener hands ``snapshot_workspace`` to ``BoxService`` under the bound
    credential. Production builds the service with no M18 (no internal contract for it exists),
    so a snapshot of a live box answers ``box.snapshot_failed`` and the box is never paused: M9
    keeps the run and its box."""
    from oaf_kernel.contracts.m10_runner import SnapshotWorkspaceRequest

    service = _service()
    internal = RunnerInternal(proxy=object(), boxes=service)  # type: ignore[arg-type]
    ctx = run_context()
    with _bound(ctx):
        box = await internal.start_box(spec(run_id=str(ctx.actor.id)))
        with pytest.raises(ApiError) as refused:
            await internal.snapshot_workspace(
                SnapshotWorkspaceRequest(box_id=box.id, fencing=box.fencing)
            )
    assert refused.value.code == "box.snapshot_failed"
    (record,) = service.store.all()
    assert await service.backend.box_quiesced(record.backend.ref) is False
    # Control: another run's box is ``box.not_found`` before M18 is even considered.
    with _bound(run_context(tenant_id=ctx.tenant_id)), pytest.raises(ApiError) as other:
        await internal.snapshot_workspace(SnapshotWorkspaceRequest(box_id=box.id, fencing=1))
    assert other.value.code == "box.not_found"


def test_the_internal_listener_mounts_start_box_and_stop_box() -> None:
    from oaf_kernel.db import create_engine

    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/x")
    app = create_internal_app(
        _settings(),
        engine=engine,
        proxy=object(),
        boxes=RunnerBoxes(_service()),  # type: ignore[arg-type]
    )

    paths = {getattr(r, "path", "") for r in app.routes}
    for name in ("proxy_fetch", "start_box", "stop_box"):
        assert operation_path("m10", 1, name) in paths
    # Mounted with no idempotency schema: nothing on this listener stores a row (oaf-kernel
    # v0.5.1 declares stop_box deduplicated=False).
    ops = {op.name: op.spec for op in declared_operations(RunnerInternalV1)}
    assert ops["start_box"].returns_secret and not ops["stop_box"].deduplicated


def test_the_production_boxes_need_the_service_token(tmp_path: Path) -> None:
    with pytest.raises(SettingError):
        runner_boxes(_settings())
    token_file = tmp_path / "runner.token"
    token_file.write_text(TOKEN.get_secret_value())

    built = runner_boxes(_settings(service_token_file=token_file))

    assert isinstance(built.service, BoxService) and built.local is not None
    assert built.service.observer is built.local.watcher
    assert isinstance(built.service.broker, HttpBrokerControl)
    # oaf-kernel#181: the workspace snapshot stores and restores through M18, closed with the
    # listener. Without it every pause would answer box.snapshot_failed.
    from oaf_runner.files import M18SnapshotFiles

    assert isinstance(built.service.files, M18SnapshotFiles)
    assert built.service.files in built.closers
    # oaf-kernel#185: minted connections and package mounts are wired, not refused. Without these
    # a spec naming either is box.start_failed / box.package_unavailable in production.
    from oaf_runner.clients import RemoteMinter, RemotePackages, RemoteTrust

    assert isinstance(built.service.minter, RemoteMinter)
    assert isinstance(built.service.package_source, RemotePackages)
    assert isinstance(built.service.trust, RemoteTrust)
    assert built.service.run_pins is not None


def test_the_production_listener_mounts_oauth_exchange_with_an_audit(tmp_path: Path) -> None:
    """With the service token, ``oauth_exchange`` is mounted over an ``OAuthExchange`` that audits
    through M13; without one it is still mounted (``mount_internal`` needs every operation) and
    answers ``egress.unreachable`` (``tests/egress/test_oauth_exchange_suite.py``)."""
    from oaf_kernel.db import create_engine

    from oaf_runner.egress.allowlist import AllowlistStore
    from oaf_runner.egress.oauth_exchange import M13ExchangeAudit, OAuthExchange
    from oaf_runner.egress.proxy import EgressProxy

    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/x")
    token_file = tmp_path / "runner.token"
    token_file.write_text(TOKEN.get_secret_value())
    proxy = EgressProxy(store=AllowlistStore(), platform_networks=[])
    for settings, audited in (
        (_settings(service_token_file=token_file), True),
        (_settings(), False),
    ):
        app = create_internal_app(
            settings,
            engine=engine,
            proxy=proxy,
            boxes=RunnerBoxes(_service()),  # type: ignore[arg-type]
        )
        paths = {getattr(r, "path", "") for r in app.routes}
        assert operation_path("m10", 1, "oauth_exchange") in paths
        oauth = app.state.oauth
        if audited:
            assert isinstance(oauth, OAuthExchange)
            assert isinstance(oauth._audit, M13ExchangeAudit)
        else:
            assert oauth is None


def test_the_production_boxes_refuse_a_files_content_url_that_is_not_an_origin(
    tmp_path: Path,
) -> None:
    token_file = tmp_path / "runner.token"
    token_file.write_text(TOKEN.get_secret_value())
    for wrong in ("api:8000", "ftp://api:8000", "http://api:8000/v1", "http://u@api:8000"):
        with pytest.raises(ValueError):
            runner_boxes(_settings(service_token_file=token_file, files_content_url=wrong))


# --- finding compose's broker (G11) --------------------------------------------------------------


def _backend(daemon: FakeDaemon, **over: Any) -> DockerBackend:
    values: dict[str, Any] = {
        "subnet_pool": "172.30.0.0/16",
        "subnet_prefix": 28,
        "broker_container": "broker",
        "box_broker_url": "http://broker:8080",
        "box_api_url": "http://broker:8081",
        "box_user": "10001:10001",
        "pids_limit": 256,
    }
    values.update(over)
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    return DockerBackend(api, **values)


LABELS = ["com.docker.compose.project=oaf-e2e-7", "com.docker.compose.service=broker"]


async def test_the_broker_is_found_by_its_compose_labels_and_given_the_box_aliases() -> None:
    daemon = FakeDaemon(external=set())
    broker_id = daemon.plant_container(
        "oaf-e2e-7-broker-1",
        {"com.docker.compose.project": "oaf-e2e-7", "com.docker.compose.service": "broker"},
    )
    daemon.plant_container(  # another project's broker: same service name, other project
        "other-broker-1",
        {"com.docker.compose.project": "other", "com.docker.compose.service": "broker"},
    )
    backend = _backend(daemon, broker_container_labels=LABELS, broker_aliases=["broker"])

    network = await backend.create_network("run_1")

    endpoint = daemon.networks[network.network_id]["Containers"][broker_id]
    assert endpoint["Aliases"] == ["broker"]
    assert await backend.broker_address(network) == endpoint["IPv4Address"].partition("/")[0]


@pytest.mark.parametrize("running", [0, 2])
async def test_labels_matching_no_running_broker_or_two_refuse_the_start(running: int) -> None:
    daemon = FakeDaemon(external=set())
    labels = {"com.docker.compose.project": "oaf-e2e-7", "com.docker.compose.service": "broker"}
    for index in range(running):
        daemon.plant_container(f"b{index}", labels)
    daemon.plant_container("stopped", labels, running=False)
    backend = _backend(daemon, broker_container_labels=LABELS)

    with pytest.raises(DockerError):
        await backend.create_network("run_1")

    assert daemon.networks == {}, "a network whose box could reach no broker is removed"


def test_the_box_aliases_are_the_box_facing_host_names() -> None:
    assert _settings().box_network_aliases() == ["broker"]
    assert _settings(
        box_broker_url="http://broker:8080", box_api_url="http://relay:8081"
    ).box_network_aliases() == ["broker", "relay"]
    assert _settings(box_broker_url="http://172.30.0.3:8080").box_network_aliases() == ["broker"]
    with pytest.raises(ValueError):
        _settings(broker_container_labels=["no-equals-sign"])


# --- the broker process (G6) ---------------------------------------------------------------------


def test_the_broker_process_refuses_to_build_without_its_settings(tmp_path: Path) -> None:
    password = tmp_path / "db.password"
    password.write_text("planted")
    token_file = tmp_path / "runner.token"
    token_file.write_text(TOKEN.get_secret_value())
    base = {"database_password_file": password, "public_api_url": "http://api:8000"}

    with pytest.raises(SettingError, match="OAF_SERVICE_TOKEN_FILE"):
        build_broker(_settings(**base, relay_gateway_networks=["172.28.0.0/16"]))
    with pytest.raises(SettingError, match="OAF_RELAY_GATEWAY_NETWORKS"):
        build_broker(_settings(**base, service_token_file=token_file))

    process = build_broker(
        _settings(**base, service_token_file=token_file, relay_gateway_networks=["172.28.0.0/16"])
    )

    assert process.listeners.box_subnet_pool == ipaddress.ip_network("172.30.0.0/16")
    assert (process.listeners.broker_port, process.listeners.relay_port) == (8080, 8081)
    assert process.relay.gateway_host == "api:8000"
    assert len(process.clients) == 5  # M01, M03, M04, M05 and M09 (OpenAgenticFramework#55)


def test_the_digest_is_what_the_relay_scan_keeps() -> None:
    length, digest = token_digest_of("Brk_Mixed_Case")
    assert length == 14 and len(digest) == 64
    assert token_digest_of("brk_mixed_case") == (length, digest)


# --- who a forwarded run credential is ------------------------------------------------------------


class _Conn:
    def __init__(self, subject: object) -> None:
        self.subject = subject

    async def execute(self, _statement: object) -> Any:
        subject = self.subject

        class _Result:
            def scalar_one(self) -> object:
                return subject

        return _Result()


async def test_a_run_credentials_actor_is_its_run_read_from_the_database() -> None:
    import uuid

    from oaf_kernel.internal import ForwardedCall

    from oaf_runner.app import forwarded_context

    run = uuid.uuid4()
    forwarded = ForwardedCall(
        SecretStr("h" * 64), "ten_" + "1" * 32, "run", "orchestrator", "system"
    )

    ctx = await forwarded_context(_Conn(run), forwarded)  # type: ignore[arg-type]

    assert (ctx.actor.kind, ctx.credential) == ("run", "run")
    assert ctx.actor.id.startswith("run_") and ctx.actor.id.endswith(run.hex)
    with pytest.raises(ApiError):
        await forwarded_context(_Conn(None), forwarded)  # type: ignore[arg-type]


def test_the_defaults_are_the_compose_names_the_other_services_use() -> None:
    """oaf-orchestrator builds each box's routes from the same two box URLs, and compose serves
    oaf-api's internal listener as ``api-internal``."""
    found = _settings()
    assert found.api_internal_url == "http://api-internal:9000"
    assert (found.box_broker_url, found.box_api_url) == ("http://broker:8080", "http://broker:8081")


def test_the_internal_listener_mounts_the_health_operations_for_oaf_api() -> None:
    from oaf_kernel.db import create_engine

    from oaf_runner.health_internal import RunnerHealthInternalV1

    class Health:
        async def runner_check(self) -> Any: ...
        async def capacity(self) -> Any: ...
        async def running_images(self, query: Any) -> Any: ...

    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/x")
    app = create_internal_app(
        _settings(),
        engine=engine,
        proxy=object(),  # type: ignore[arg-type]
        boxes=RunnerBoxes(_service()),
        health=Health(),  # type: ignore[arg-type]
    )

    paths = {getattr(r, "path", "") for r in app.routes}
    assert operation_path("m10", 1, "runner_check") in paths
    assert operation_path("m10", 1, "capacity") in paths
    assert operation_path("m10", 1, "running_images") in paths
    ops = {op.name: op.spec for op in declared_operations(RunnerHealthInternalV1)}
    assert set(ops) == {"runner_check", "capacity", "running_images"}
    for spec_ in ops.values():
        assert spec_.callers == frozenset({"api"}) and spec_.kinds is None
        assert not spec_.mutating
