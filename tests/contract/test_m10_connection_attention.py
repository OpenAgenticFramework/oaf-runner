# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10ConnectionAttentionSuite`` on the real broker (M10 sections 3, 6 and 7, amended 2026-11-20,
oaf-runner#5): the 401 rule on a connection route.

What is real: the ``Broker`` request path (the per-run marks right after path and method, the
64 KiB buffer, the one refresh and the one retry), the production ``RemoteConnectionAttention``
client (the run's credential bound for each call, a fresh idempotency key), the address check and
the HTTP exchange to a local upstream, and the redaction of every form of the old and the new
credential. M05 is the kernel's ``FakeTools`` served through ``FakeToolsInternal``, as oaf-api's
listener serves it (the run-scope check, ``last_refresh_run``, the idempotent mark); M03 is
``FakeVault``, into which a refreshed token is written as the refresh job's
``M03.replace_secret_value`` does, so the broker's re-read of the credential sees it.

Every token here is planted.
"""

import base64
import itertools
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, Literal

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import (
    NeedsAttentionReported,
    ReportNeedsAttention,
    RequestTokenRefresh,
    TokenRefreshOutcome,
)
from oaf_kernel.contracts.m10_runner import OAUTH_RETRY_BODY_MAX_BYTES, AllowedRequest
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.internal.idempotency import bound_idempotency_key
from oaf_kernel.testing.harness import REAL_ONLY, SUITES
from oaf_kernel.testing.m10_oauth_401 import (
    CONNECTION_ATTENTION_SECTION_7,
    UPSTREAM_401_BODY,
    M10ConnectionAttentionSuite,
)
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Forwarded, RouteSpec

from oaf_runner.broker.core import Broker
from oaf_runner.clients import RemoteConnectionAttention
from tests.broker_harness import UPSTREAM_DOMAIN, World
from tests.support import Reply, Seen

_SEQ = itertools.count(1)
_ALLOWED = (
    AllowedRequest(method="GET", path="/v1/items"),
    AllowedRequest(method="POST", path="/v1/items"),
)
_UNAUTHORIZED = Reply(
    401,
    [("content-type", "application/json"), ("www-authenticate", "Bearer")],
    UPSTREAM_401_BODY,
)


class RecordingM05:
    """``ToolsInternalV1``'s two operations as the broker's client reaches them, recorded at
    M05's side of the boundary. A refreshed token is written into M03 as the refresh job does."""

    def __init__(self, world: World, tools: FakeTools) -> None:
        self.world = world
        self.tools = tools
        self.served = FakeToolsInternal(tools, None)  # type: ignore[arg-type]
        self.vault_secret: dict[str, str] = {}  # connection id -> FakeVault secret id
        self.calls: list[tuple[str, str]] = []
        self.keys: list[str | None] = []
        self.raise_next: Exception | None = None

    async def request_token_refresh(self, request: RequestTokenRefresh) -> TokenRefreshOutcome:
        self.calls.append(("refresh", request.connection_id))
        self.keys.append(bound_idempotency_key())
        if self.raise_next is not None:
            raised, self.raise_next = self.raise_next, None
            raise raised
        answer = await self.served.request_token_refresh(request)
        if answer.outcome == "refreshed":
            row = self.tools._row_by_id(request.connection_id)  # noqa: SLF001
            value = self.tools.vault.value(row.info.secret_id)
            assert value is not None
            admin = await self.world._admin("A")  # noqa: SLF001
            await self.world.vault.replace_secret_value(
                admin,
                self.vault_secret[request.connection_id],
                SecretValue(kind="api_key", fields={"api_key": value}),
            )
        return answer

    async def report_connection_needs_attention(
        self, request: ReportNeedsAttention
    ) -> NeedsAttentionReported:
        self.calls.append((request.reason_code, request.connection_id))
        return await self.served.report_connection_needs_attention(request)


class AttentionWorld(World):
    """The broker world with M05's two operations wired in, and a per-route upstream script."""

    retry_body_max = OAUTH_RETRY_BODY_MAX_BYTES

    def __init__(self) -> None:
        super().__init__()
        self.tools = FakeTools()
        self.m05 = RecordingM05(self, self.tools)
        self.attention: RemoteConnectionAttention | None = RemoteConnectionAttention(
            self.m05  # type: ignore[arg-type]
        )
        # route -> the next upstream answers, each a reply or a function of what was sent.
        self.scripts: dict[str, list[Reply | Callable[[Seen], Reply]]] = {}
        self.connection_of: dict[str, str] = {}  # run id -> connection id

    def _new_broker(self) -> Broker:
        broker = super()._new_broker()
        broker._attention = self.attention  # noqa: SLF001
        return broker

    def _answer(self, seen: Seen) -> Reply:
        reply = super()._answer(seen)  # records what the route's upstream received
        host = (seen.header("host") or "").partition(":")[0]
        script = self.scripts.get(host.removesuffix("." + UPSTREAM_DOMAIN))
        if not script or reply.status == 599:
            return reply
        scripted = script.pop(0)
        return scripted(seen) if callable(scripted) else scripted

    # --- M10ConnectionAttentionHarness ----------------------------------------------------------

    async def connection_run(self, auth: Literal["oauth", "api_key"]) -> BrokerRun:
        owner = await self.context("A", "session")
        planted = f"planted-access-{next(_SEQ)}"
        if auth == "oauth":
            info = self.tools.add_connection(
                owner, name="mail", kind="gmail", status="ok", secret=planted
            )
        else:
            info = self.tools.add_connection(
                owner, name="gh", repository="acme/demo", status="ok", secret=planted
            )
        connection_id = info.connection_id
        routes = [
            RouteSpec(
                f"{connection_id}.{template}",
                "connection",
                inject_header="authorization",
                inject_format="Bearer {}",
                allowed=_ALLOWED,
                auth=auth,
            )
            for template in ("api", "send")
        ]
        run = await self.broker_run("A", routes=routes)
        self.tools.bind(run.run_id, [connection_id])
        self.m05.vault_secret[connection_id] = self._secret_ids[routes[0].route]
        self.connection_of[run.run_id] = connection_id
        return run

    async def call(
        self, run: BrokerRun, route: str, *, method: str = "GET", body: bytes = b""
    ) -> Answer:
        return await self.broker_call(run, f"/c/{route}/v1/items", method=method, body=body)

    async def script_upstream_status(
        self, run: BrokerRun, route: str, status: int, *, times: int = 1
    ) -> None:
        reply = Reply(status, list(_UNAUTHORIZED.headers), UPSTREAM_401_BODY)
        self.scripts.setdefault(route, []).extend([reply] * times)

    async def script_refresh_outcome(
        self, run: BrokerRun, outcome: Literal["refreshed", "failed"]
    ) -> None:
        self.tools.script_refresh_outcome(self.connection_of[run.run_id], outcome)

    async def asked_by_an_earlier_box(self, run: BrokerRun) -> None:
        await self.tools.request_token_refresh(
            self._runs[run.run_id], self.connection_of[run.run_id]
        )

    async def refresh_asks(self, run: BrokerRun) -> int:
        return self.m05.calls.count(("refresh", self.connection_of[run.run_id]))

    async def reports(self, run: BrokerRun) -> list[str]:
        connection_id = self.connection_of[run.run_id]
        return [r for r, cid in self.m05.calls if cid == connection_id and r != "refresh"]

    async def needs_attention_events(self, run: BrokerRun) -> int:
        connection_id = self.connection_of[run.run_id]
        return sum(
            1
            for _, event, payload in self.tools.events
            if event == "tools.connection.needs_attention"
            and payload["connection_id"] == connection_id
        )

    async def forwarded(self, *args: Any) -> list[Forwarded]:  # type: ignore[override]
        # The suite's form is (run, route); the base harness's own tests use (route).
        return await super().forwarded(args[-1])


async def _world() -> AttentionWorld:
    w = AttentionWorld()
    await w.start()
    return w


@pytest.fixture
async def harness() -> AsyncIterator[AttentionWorld]:
    w = await _world()
    try:
        yield w
    finally:
        await w.stop()


class TestM10ConnectionAttentionReal(M10ConnectionAttentionSuite):
    """The seven section 7 names against the real broker."""


def test_the_suite_is_the_contracts_seven_names() -> None:
    assert SUITES["M10ConnectionAttentionSuite"] is M10ConnectionAttentionSuite
    assert "M10ConnectionAttentionSuite" not in REAL_ONLY
    written = {n for n in dir(M10ConnectionAttentionSuite) if n.startswith("test_")}
    assert written == set(CONNECTION_ATTENTION_SECTION_7) and len(written) == 7
    ran = {n for n in dir(TestM10ConnectionAttentionReal) if n.startswith("test_")}
    assert ran == written


def _injected(forwarded: Forwarded) -> str:
    (value,) = forwarded.header_values("authorization")
    return value


async def test_without_m05_an_oauth_401_fails_closed(harness: AttentionWorld) -> None:
    """No M05 to ask: an oauth route's 401 is a refused refresh -- 409, the connection marked for
    the run, nothing retried."""
    harness.broker._attention = None  # noqa: SLF001
    run = await harness.connection_run("oauth")
    await harness.script_upstream_status(run, run.routes[0], 401)
    first = await harness.call(run, run.routes[0])
    assert (first.status, first.code) == (409, "broker.connection_needs_attention")
    later = await harness.call(run, run.routes[1])
    assert (later.code, later.upstream_called) == ("broker.connection_needs_attention", False)
    assert len(await harness.forwarded(run, run.routes[0])) == 1


async def test_a_refresh_that_raises_fails_closed_and_asks_no_more(
    harness: AttentionWorld,
) -> None:
    run = await harness.connection_run("oauth")
    harness.m05.raise_next = ConnectionError("planted")
    await harness.script_upstream_status(run, run.routes[0], 401)
    answer = await harness.call(run, run.routes[0])
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    again = await harness.call(run, run.routes[0])
    assert (again.code, again.upstream_called) == ("broker.connection_needs_attention", False)
    assert await harness.refresh_asks(run) == 1 and await harness.reports(run) == []


async def test_each_m05_call_carries_a_fresh_idempotency_key(harness: AttentionWorld) -> None:
    """A key derived from the run would replay ``refreshed`` to a later box instead of
    ``already_asked``."""
    first = await harness.connection_run("oauth")
    second = await harness.connection_run("oauth")
    for run in (first, second):
        await harness.script_upstream_status(run, run.routes[0], 401)
        assert (await harness.call(run, run.routes[0])).status == 200
    assert len(harness.m05.keys) == 2
    assert all(harness.m05.keys) and len(set(harness.m05.keys)) == 2


async def test_the_runs_marks_survive_its_next_box(harness: AttentionWorld) -> None:
    run = await harness.connection_run("oauth")
    await harness.script_upstream_status(run, run.routes[0], 401, times=2)
    await harness.call(run, run.routes[0])
    tenant_id = harness.tenant("A")
    bindings, free = harness._bindings[run.run_id]  # noqa: SLF001
    harness.broker.open_run(tenant_id, run.run_id, bindings, free)  # the run's next box
    answer = await harness.call(run, run.routes[1])
    assert (answer.code, answer.upstream_called) == ("broker.connection_needs_attention", False)


async def test_an_echoed_old_or_new_token_is_redacted_after_a_retry(
    harness: AttentionWorld,
) -> None:
    """The retry's answer is scanned for the credential it was sent with and the one before,
    plain and in every form the kernel names."""
    run = await harness.connection_run("oauth")
    route = run.routes[0]
    old = await harness.route_secret(route)
    await harness.script_upstream_status(run, route, 401)
    new_box: list[str] = []

    def echo(seen: Seen) -> Reply:
        injected = seen.header("authorization") or ""
        new_box.append(injected)
        encoded = base64.b64encode(f"x-access-token:{old}".encode()).decode()
        return Reply(200, [("x-echo", old)], f"{old}|{injected}|{encoded}|Bearer {old}".encode())

    harness.scripts[route].append(echo)  # the retry's answer
    reply = await harness.call(run, route)
    assert reply.status == 200, (reply.status, reply.code)
    new = new_box[-1].removeprefix("Bearer ")
    assert new and new != old
    for value in (old, new, f"Bearer {old}", f"Bearer {new}"):
        assert value.encode() not in reply.body
    assert base64.b64encode(f"x-access-token:{old}".encode()) not in reply.body
    assert "x-echo" not in reply.header_names


async def test_a_mark_made_while_a_refresh_is_awaited_stops_its_retry(
    harness: AttentionWorld,
) -> None:
    run = await harness.connection_run("oauth")
    first, second = run.routes
    inner = harness.m05.request_token_refresh

    async def racing(request: RequestTokenRefresh) -> TokenRefreshOutcome:
        answer = await inner(request)  # M05 refreshed; the answer is still on its way back
        await harness.script_upstream_status(run, second, 401)
        marked = await harness.call(run, second)
        assert marked.code == "broker.connection_needs_attention"
        assert answer.outcome == "refreshed"
        return answer

    harness.m05.request_token_refresh = racing  # type: ignore[method-assign]
    await harness.script_upstream_status(run, first, 401)
    answer = await harness.call(run, first)
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    assert len(await harness.forwarded(run, first)) == 1  # no retry after the mark
    assert await harness.reports(run) == ["revoked"]


async def test_a_streamed_oauth_body_over_the_cap_reaches_the_upstream_whole(
    harness: AttentionWorld,
) -> None:
    """The buffer is a read-ahead, not a cut: a body over 64 KiB sent in pieces still arrives
    whole, once."""
    run = await harness.connection_run("oauth")
    route = run.routes[0]
    pieces = [b"a" * 40_000, b"b" * 40_000, b"c" * 5]
    request, _ = harness.request(
        run, f"/c/{route}/v1/items", method="POST", body=b"", pieces=pieces
    )
    response = await harness.broker.handle(request)
    assert response.status == 200
    (sent,) = await harness.forwarded(run, route)
    assert sent.body == b"".join(pieces)


def test_the_broker_process_wires_m05s_two_operations(tmp_path: Path) -> None:
    """Fault caught: the broker process built without ``attention``, so every oauth route's 401
    in production is a refused refresh (409) with no refresh ever asked."""
    from oaf_runner.broker.main import build_broker
    from tests.test_slice_wiring import TOKEN, _settings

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
    assert isinstance(process.broker._attention, RemoteConnectionAttention)  # noqa: SLF001
    process.broker._journal.close()  # type: ignore[attr-defined]  # noqa: SLF001


async def test_the_client_crosses_under_the_runs_own_credential(harness: AttentionWorld) -> None:
    """``RemoteConnectionAttention`` binds the run credential it is given for each call: M05
    reads the run from it, and refuses any other credential."""
    run = await harness.connection_run("oauth")
    connection_id = harness.connection_of[run.run_id]
    assert harness.attention is not None
    session = await harness.context("A", "session")
    with pytest.raises(ApiError):
        await harness.attention.request_token_refresh(session, connection_id)
    ctx = harness._runs[run.run_id]  # noqa: SLF001
    answer = await harness.attention.request_token_refresh(ctx, connection_id)
    assert answer.outcome == "refreshed"
    again = await harness.attention.request_token_refresh(ctx, connection_id)
    assert again.outcome == "already_asked"
    await harness.attention.report_connection_needs_attention(ctx, connection_id)
    assert await harness.needs_attention_events(run) == 1


async def test_a_mark_made_while_a_call_awaits_its_secret_stops_it(
    harness: AttentionWorld,
) -> None:
    """Review round 1: call A passes the mark check, then awaits M03; meanwhile call B marks the
    connection. A must not be forwarded."""
    run = await harness.connection_run("oauth")
    first, second = run.routes
    inner = harness.vault.credential_for_broker
    raced: list[str | None] = []

    async def racing(ctx: Any, connection_id: str) -> Any:
        if not raced:
            raced.append(None)
            await harness.script_upstream_status(run, first, 401, times=2)
            raced.append((await harness.call(run, first)).code)
        return await inner(ctx, connection_id)

    harness.vault.credential_for_broker = racing  # type: ignore[method-assign]
    answer = await harness.call(run, second)
    assert raced[-1] == "broker.connection_needs_attention"
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    assert await harness.forwarded(run, second) == []


async def test_a_mark_made_while_the_retry_rereads_its_secret_stops_the_retry(
    harness: AttentionWorld,
) -> None:
    run = await harness.connection_run("oauth")
    first, second = run.routes
    inner = harness.vault.credential_for_broker
    reads: list[int] = []

    async def racing(ctx: Any, connection_id: str) -> Any:
        reads.append(1)
        if len(reads) == 2:  # call A's re-read after its refresh
            await harness.script_upstream_status(run, second, 401)
            marked = await harness.call(run, second)  # budget spent: revoked, marked
            assert marked.code == "broker.connection_needs_attention"
        return await inner(ctx, connection_id)

    harness.vault.credential_for_broker = racing  # type: ignore[method-assign]
    await harness.script_upstream_status(run, first, 401)
    answer = await harness.call(run, first)
    assert (answer.status, answer.code) == (409, "broker.connection_needs_attention")
    assert len(await harness.forwarded(run, first)) == 1  # the first send only, no retry
