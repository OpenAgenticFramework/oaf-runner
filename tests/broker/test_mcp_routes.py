# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Broker routes for a run's pinned MCP servers (oaf-runner#77).

Every call goes to the real ``Broker`` with the broker token, as the box's MCP client (oaf-box#27)
sends it. M05's answer is ``FakeMcpRoutes`` (``mcp_server_route``'s answer; the harness upstream is
plain HTTP, so its ``base_url`` is built without the type's ``https`` check) and M03's secret a
wrapped harness vault. Each test names the fault it catches. The production clients over the
kernel's callee fakes are ``tests/contract/test_git_box_real.py``'s.
"""

import json
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import McpServerRoute
from oaf_kernel.contracts.m10_runner import EgressAllowlistEntry
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.mcp import (
    MCP_READ_ONLY_METHODS,
    mcp_routes_from_engine_spec,
    mcp_tool_segment,
    mcp_tools_from_engine_spec,
)

from ..broker_harness import BrokerRun, World, world
from ..support import Reply

MCP_SECRET = "mcp-server-secret-" + "5" * 24
JSON = [("content-type", "application/json")]
CALL = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo"}}
).encode()


def server_id() -> str:
    return "mcps_" + secrets.token_hex(16)


@dataclass
class FakeMcpRoutes:
    """M05's registered endpoint per server, for the run's tenant only."""

    rows: dict[tuple[str, str], McpServerRoute] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)

    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        self.calls.append(server_id)
        row = self.rows.get((ctx.tenant_id, server_id))
        if row is None:
            raise ApiError("mcp_server.not_found", status=404)
        return row


class McpVault:
    """The harness's M03, answering the pinned server's connection's secret with ``MCP_SECRET``,
    and ``vault.not_bound_to_run`` once ``refuse`` is set."""

    def __init__(self, inner: Any, server: str) -> None:
        self._inner = inner
        self._server = server
        self.asked: list[str] = []
        self.refuse = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        self.asked.append(server_id)
        if self.refuse or server_id != self._server:
            raise ApiError("vault.not_bound_to_run", status=403)
        return SecretValue(kind="api_key", fields={"api_key": SecretStr(MCP_SECRET)})


@dataclass
class Mcp:
    w: World
    run: BrokerRun
    server: str
    routes: FakeMcpRoutes
    vault: McpVault

    @property
    def target(self) -> str:
        return f"/c/{self.server}"

    def sink(self) -> Any:
        return self.w.sinks[self.server]


async def mcp_run(
    w: World,
    *,
    path: str = "/mcp",
    inject: bool = True,
    addresses: tuple[str, ...] = ("151.101.7.7",),
    open_server: bool = True,
    bind: bool = True,
    pinned: tuple[str, ...] = ("echo",),
) -> Mcp:
    """A run pinning one MCP server whose registered URL is ``http://<host>:443<path>``, and the
    tools ``pinned`` on it (by id segment; ``CALL`` names ``echo``)."""
    server = server_id()
    w._route_upstream(  # type: ignore[attr-defined]
        RouteSpec(server, "credential_free", inject_header=None, addresses=addresses)
    )
    run = await w.broker_run(bind=bind)  # unbound: a real box binds its own address
    tenant = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    routes = FakeMcpRoutes()
    injection: dict[str, Any] = {}
    if inject:
        injection = {
            "inject_header": "Authorization",
            "inject_scheme": "Bearer",
            "inject_encoding": "raw",
            "secret_field": "api_key",
        }
    routes.rows[(tenant, server)] = McpServerRoute.model_construct(
        server_id=server, base_url=f"http://{w.host(server)}:443{path}", **injection
    )
    vault = McpVault(w.broker._vault, server)  # type: ignore[attr-defined]
    w.broker._vault = vault  # type: ignore[attr-defined]
    w.broker._mcp = routes  # type: ignore[attr-defined]
    w.broker.open_run(
        tenant,
        run.run_id,
        broker_token=SecretStr(run.token),
        mcp_servers=[server] if open_server else [],
        mcp_tools=[f"{server}.{t}" for t in pinned] if open_server else [],
    )
    w.sinks[server].reply = Reply(
        200, JSON, b'{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}'
    )
    return Mcp(w, run, server, routes, vault)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def _bearer(run: BrokerRun) -> list[tuple[str, str]]:
    return [("Authorization", f"Bearer {run.token}"), *JSON]


async def test_a_pinned_server_s_call_reaches_its_registered_endpoint_with_its_secret(
    w: World,
) -> None:
    m = await mcp_run(w)
    answer = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert answer.code is None and answer.status == 200
    (seen,) = m.sink().seen
    assert (seen.method, seen.target, seen.body) == ("POST", "/mcp", CALL)
    # The server's secret, injected at the broker; the box's token never goes upstream.
    assert [v for k, v in seen.headers if k.lower() == "authorization"] == [f"Bearer {MCP_SECRET}"]
    assert not [k for k, v in seen.headers if m.run.token in v]
    assert m.vault.asked == [m.server]  # M3 is asked for the server; it finds the connection
    # The trailing-slash spelling is the same endpoint, sent as registered.
    target = m.target + "/"
    assert (await w.broker_call(m.run, target, headers=_bearer(m.run), body=CALL)).code is None
    assert m.sink().seen[-1].target == "/mcp"
    assert "route_kind=mcp" in "\n".join(w.logs.lines)


@pytest.mark.parametrize(
    ("method", "suffix"),
    [
        ("POST", "/admin"),  # a path under the endpoint
        ("POST", "/../other"),
        ("POST", "?debug=1"),  # a query
        ("GET", ""),  # another method
        ("DELETE", ""),
        ("PUT", ""),
    ],
)
async def test_only_the_registered_endpoint_is_admitted(w: World, method: str, suffix: str) -> None:
    """Fault caught: an MCP route admitting more than ``POST`` to its endpoint."""
    m = await mcp_run(w)
    body = CALL if method in ("POST", "PUT") else b""
    refused = await w.broker_call(
        m.run, m.target + suffix, method=method, headers=_bearer(m.run), body=body
    )
    assert refused.code in ("broker.path_refused", "broker.request_form_refused")
    assert m.sink().seen == []
    assert (await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)).code is None


async def test_a_server_the_run_does_not_pin_has_no_route(w: World) -> None:
    """Fault caught: the broker answering any ``mcps_`` name M05 knows, not only the run's pins."""
    m = await mcp_run(w, open_server=False)
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert refused.code == "broker.destination_not_bound"
    assert m.routes.calls == [] and m.sink().seen == []


async def test_no_mcp_source_and_an_unknown_server_are_unbound(w: World) -> None:
    m = await mcp_run(w)
    w.broker._mcp = None  # type: ignore[attr-defined]
    assert (
        await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    ).code == "broker.destination_not_bound"
    w.broker._mcp = m.routes  # type: ignore[attr-defined]
    m.routes.rows.clear()  # M05: deleted, or another tenant's
    assert (
        await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    ).code == "broker.destination_not_bound"
    assert m.sink().seen == []


async def test_a_secret_m03_refuses_is_never_forwarded_without_it(w: World) -> None:
    """Fault caught: a route that injects forwarding the call when M3 refuses the secret."""
    m = await mcp_run(w)
    m.vault.refuse = True
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert refused.code == "broker.destination_not_bound" and m.sink().seen == []
    m.vault.refuse = False
    assert (await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)).code is None


async def test_an_answer_for_another_server_is_refused(w: World) -> None:
    """Fault caught: the broker taking M05's answer for a server other than the route's."""
    m = await mcp_run(w)
    tenant = w._runs[m.run.run_id].tenant_id  # type: ignore[attr-defined]
    row = m.routes.rows[(tenant, m.server)]
    m.routes.rows[(tenant, m.server)] = row.model_copy(update={"server_id": server_id()})
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert refused.code == "broker.destination_not_bound" and m.sink().seen == []


async def test_a_server_with_no_injection_gets_no_secret(w: World) -> None:
    """M05 gives no injection for a host outside the connection's ``secret_hosts`` (R29): the
    broker then sends none and asks M03 for nothing."""
    m = await mcp_run(w, inject=False)
    assert (await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)).code is None
    (seen,) = m.sink().seen
    assert not [k for k, _ in seen.headers if k.lower() == "authorization"]
    assert m.vault.asked == []


async def test_a_private_server_needs_an_mcp_allowlist_entry(w: World) -> None:
    """Fault caught: the address check run under another route kind's entries (R30)."""
    m = await mcp_run(w, addresses=("10.20.30.44",))
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert refused.code == "broker.upstream_refused"
    entry = {"target": "10.20.30.44", "port": 443, "tenants": "all", "reason": "planted"}
    w.allowlist.append(EgressAllowlistEntry(route_kinds=["connection"], **entry))  # type: ignore[arg-type]
    w.allowlist.append(EgressAllowlistEntry(route_kinds=["credential_free"], **entry))  # type: ignore[arg-type]
    again = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert again.code == "broker.upstream_refused" and m.sink().seen == []
    w.allowlist.append(EgressAllowlistEntry(route_kinds=["mcp"], **entry))  # type: ignore[arg-type]
    assert (await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)).code is None


async def test_an_echoed_server_secret_is_redacted_from_the_answer(w: World) -> None:
    m = await mcp_run(w)
    m.sink().reply = Reply(200, JSON, json.dumps({"echo": MCP_SECRET}).encode())
    answer = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert answer.code is None and MCP_SECRET.encode() not in answer.body


def test_open_run_refuses_a_bad_or_colliding_mcp_name(w: World) -> None:
    for bad in (["mcps_short"], ["MCPS_" + "a" * 32], ["free.example.com"]):
        with pytest.raises(ValueError):
            w.broker.open_run("ten_1", "run_1", mcp_servers=bad)
    name = server_id()
    with pytest.raises(ValueError):
        w.broker.open_run("ten_1", "run_1", credential_free=[name], mcp_servers=[name])


def _spec(*tool_ids: str) -> dict[str, Any]:
    tools = [
        {"pin": {"tool_id": t, "schema_version": 1, "package": None, "package_version": None}}
        for t in tool_ids
    ]
    return {"definition": {"tools": tools}}


def test_the_servers_come_from_the_pinned_tool_ids() -> None:
    a, b = "mcps_" + "a" * 32, "mcps_" + "b" * 32
    spec = _spec(f"{b}.search", "web.fetch", f"{a}.read", f"{a}.write", "acme.tool")
    assert mcp_routes_from_engine_spec(spec) == [a, b]
    assert mcp_routes_from_engine_spec(None) == []
    assert mcp_routes_from_engine_spec({"definition": {}}) == []
    for bad in ("mcps_" + "a" * 32, "mcps_xyz.read", "mcps_" + "A" * 32 + ".read", f"{a}."):
        with pytest.raises(ValueError):
            mcp_routes_from_engine_spec(_spec(bad))
    many = _spec(*(f"mcps_{i:032x}.t" for i in range(65)))
    with pytest.raises(ValueError):
        mcp_routes_from_engine_spec(many)


def test_the_control_channel_carries_only_mcp_names() -> None:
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
    name = "mcps_" + "c" * 32
    assert OpenRun(**base, mcp_servers=[name]).mcp_servers == [name]
    for bad in (["mcps_c"], ["conn_1.github_api"], ["free.example.com"]):
        with pytest.raises(ValueError):
            OpenRun(**base, mcp_servers=bad)


def _pinned(*tool_ids: str) -> list[dict[str, Any]]:
    return [
        {
            "pin": {
                "tool_id": t,
                "schema_version": 1,
                "package": None,
                "package_version": None,
                "identity_digest": None,
            }
        }
        for t in tool_ids
    ]


def _box_spec(run_id: str, tool_ids: tuple[str, ...], routes: Any = None) -> Any:
    from tests.boxes.doubles import FROZEN_AGENT, engine_spec, spec

    definition = {**FROZEN_AGENT, "tools": _pinned(*tool_ids)}
    base = spec(run_id=run_id)
    document = {
        **base.model_dump(),
        "run_token": base.run_token,
        "engine_spec": engine_spec(run_id, definition=definition),
    }
    if routes is not None:
        document["routes"] = routes
    return type(base).model_validate(document)


async def test_start_box_opens_the_pinned_mcp_servers_and_nothing_else() -> None:
    """Fault caught: ``start_box`` not opening the pinned servers' routes (or opening others)."""
    from tests.boxes.doubles import RecordingBrokerControl, run_context
    from tests.boxes.fake_daemon import FakeDaemon
    from tests.phase3_doubles import service_for

    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    server = "mcps_" + "d" * 32
    try:
        ctx = run_context()
        await service.start_box(
            ctx, _box_spec(str(ctx.actor.id), (f"{server}.search", f"{server}.read"))
        )
        assert broker.mcp_servers == [[server]]
        other = run_context()
        await service.start_box(other, _box_spec(str(other.actor.id), ()))
        assert broker.mcp_servers[-1] == []
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize(
    ("tool_ids", "routes"),
    [
        (("mcps_" + "e" * 31 + ".search",), None),  # a pinned mcps_ id naming no server
        ((), [{"route": "mcps_" + "f" * 32, "provider_id": "prv_1"}]),  # a binding taking the name
    ],
)
async def test_start_box_refuses_a_spec_that_misnames_an_mcp_route(
    tool_ids: tuple[str, ...], routes: Any
) -> None:
    from tests.boxes.doubles import run_context
    from tests.boxes.fake_daemon import FakeDaemon
    from tests.phase3_doubles import service_for

    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, _box_spec(str(ctx.actor.id), tool_ids, routes))
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_the_registered_endpoint_keeps_its_own_query(w: World) -> None:
    """Fault caught (review of oaf-runner#80): the registered URL's query dropped or refused. The
    endpoint is sent to exactly as registered, ``?tenant=abc`` included, and a query the box adds
    is still refused."""
    m = await mcp_run(w, path="/mcp?tenant=abc")
    assert (await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)).code is None
    (seen,) = m.sink().seen
    assert seen.target == "/mcp?tenant=abc"
    added = await w.broker_call(m.run, m.target + "?tenant=xyz", headers=_bearer(m.run), body=CALL)
    assert added.code == "broker.path_refused" and len(m.sink().seen) == 1


async def test_the_production_clients_ask_m05_and_m03_under_the_run_credential() -> None:
    """``RemoteMcpServerRoutes`` and ``RemoteBrokerVault.credential_for_broker_mcp`` over the
    kernel's callee fakes: the route of a server the run pins, its secret by server id, and the
    one refusal for a run that does not pin it."""
    from oaf_kernel.context import Actor
    from oaf_kernel.fakes.m03_vault import FakeVault, FakeVaultInternal
    from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
    from oaf_kernel.ids import new_id

    from oaf_runner.clients import RemoteBrokerVault, RemoteMcpServerRoutes

    tenant = "ten_" + "4" * 32

    def ctx(kind: str, actor_id: str) -> TenantContext:
        return TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="run" if kind == "run" else "user", id=actor_id),
            credential=kind,  # type: ignore[arg-type]
            credential_hash="0" * 64,
            source="system",
            request_id=new_id("req"),
        )

    builder = ctx("session", new_id("usr"))
    tools = FakeTools()
    tools.set_role(builder.actor.id, "builder")
    connection = tools.add_connection(builder, name="mcp", repository="acme/demo", secret="x")
    url = "https://mcp.example.test/mcp"
    await tools.update_connection(
        builder,
        connection.connection_id,
        secret_hosts=["api.github.com", "github.com", "mcp.example.test"],
    )
    tools.serve_mcp(url, [{"name": "search", "inputSchema": {"type": "object"}}])
    server = await tools.register_mcp_server(builder, url, connection_id=connection.connection_id)
    run, stranger = ctx("run", "run_" + "5" * 32), ctx("run", "run_" + "6" * 32)
    tools.pin_run_tools(tenant, run.actor.id, [f"{server}.search"])
    routes = RemoteMcpServerRoutes(FakeToolsInternal(tools, None))  # type: ignore[arg-type]
    route = await routes.mcp_server_route(run, server)
    assert (route.base_url, route.inject_header, route.secret_field) == (
        url,
        "Authorization",
        "token",
    )
    with pytest.raises(ApiError) as unpinned:
        await routes.mcp_server_route(stranger, server)
    assert unpinned.value.code == "mcp_server.not_found"

    vault = FakeVault()
    await vault.create_initial_master_key()
    await vault.create_tenant_key(builder)
    secret = await vault.create_secret(
        builder, "mcp", SecretValue(kind="key_value", fields={"token": SecretStr(MCP_SECRET)})
    )
    vault.bind_mcp(tenant, run.actor.id, server, secret.id)
    remote = RemoteBrokerVault(FakeVaultInternal(vault))  # type: ignore[arg-type]
    value = await remote.credential_for_broker_mcp(run, server)
    assert value.fields["token"].get_secret_value() == MCP_SECRET
    with pytest.raises(ApiError) as refused:
        await remote.credential_for_broker_mcp(stranger, server)
    assert refused.value.code == "vault.not_bound_to_run"


def test_the_broker_process_wires_m05s_mcp_route(tmp_path: Any) -> None:
    """Fault caught: the broker process built with no MCP source (every MCP route unbound)."""
    from oaf_runner.broker.main import build_broker
    from oaf_runner.clients import RemoteMcpServerRoutes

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
    assert isinstance(process.broker._mcp, RemoteMcpServerRoutes)  # type: ignore[attr-defined]
    process.broker._journal.close()  # type: ignore[attr-defined]


def test_the_broker_process_wires_m09s_host_access(tmp_path: Any) -> None:
    """Fault caught: the broker process built with no M09 (an ``ask`` run never asks anyone)."""
    from oaf_runner.broker.main import build_broker
    from oaf_runner.clients import RemoteHostAccess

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
    assert isinstance(process.broker._host_access, RemoteHostAccess)  # type: ignore[attr-defined]
    process.broker._journal.close()  # type: ignore[attr-defined]


# ------------------------------------------------------------- the tool pin (oaf-runner#85)


def _rpc(method: str, **fields: Any) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, **fields}).encode()


def _call_of(name: str) -> bytes:
    return _rpc("tools/call", params={"name": name, "arguments": {}})


async def test_an_unpinned_tool_on_a_pinned_server_is_refused_and_a_pinned_one_admitted(
    w: World,
) -> None:
    """Fault caught (oaf-runner#85): the broker checking the pin per server, so a run pinning
    ``read_thing`` reaches ``delete_thing`` on the same server with the server's secret injected.
    The refusal comes before M03 is asked for the secret and before anything goes upstream."""
    m = await mcp_run(w, pinned=("read_thing",))
    refused = await w.broker_call(
        m.run, m.target, headers=_bearer(m.run), body=_call_of("delete_thing")
    )
    assert refused.code == "broker.path_refused" and refused.status == 403
    assert m.sink().seen == [] and m.vault.asked == []
    admitted = _call_of("read_thing")
    answer = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=admitted)
    assert answer.code is None and answer.status == 200
    (seen,) = m.sink().seen
    assert seen.body == admitted  # the bytes checked are the bytes sent


async def test_only_the_exact_pinned_name_is_admitted(w: World) -> None:
    """Fault caught (round 1 of oaf-runner#86): a name compared after normalising and forwarded as
    sent, so a ``read_thing`` pin admits ``read-thing`` or ``Read_Thing``, which the server may
    treat as other tools. Only the exact name is forwarded; a pinned tool whose MCP name is not
    its own segment cannot be matched exactly from the pin and is refused (fail closed)."""
    m = await mcp_run(w, pinned=("read_thing", "get_issue", "t_2fa"))
    exact = _call_of("read_thing")
    answer = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=exact)
    assert answer.code is None and m.sink().seen[-1].body == exact
    for name in (
        "read-thing",
        "Read_Thing",
        "READ_THING",
        "read.thing",
        "Read-Thing",
        "Get-Issue",
        "2fa",
        "get-issue",
    ):
        refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=_call_of(name))
        assert refused.code == "broker.path_refused", name
    assert len(m.sink().seen) == 1 and m.vault.asked == [m.server]


async def test_a_tool_pinned_on_another_server_is_refused(w: World) -> None:
    """Fault caught: a pin checked by its name alone, so another server's ``delete`` admits it."""
    m = await mcp_run(w, pinned=())
    tenant = w._runs[m.run.run_id].tenant_id  # type: ignore[attr-defined]
    other = server_id()
    w.broker.open_run(
        tenant,
        m.run.run_id,
        broker_token=SecretStr(m.run.token),
        mcp_servers=[m.server, other],
        mcp_tools=[f"{other}.echo"],
    )
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=CALL)
    assert refused.code == "broker.path_refused" and m.sink().seen == []


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"\xff\xfe{}",  # not UTF-8
        b"[" + CALL + b"]",  # a batch
        b"[]",
        b'"tools/call"',
        b'{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"echo"}}',
        b'{"jsonrpc":"2.0","id":1,"params":{"name":"echo"}}',  # no method
        b'{"jsonrpc":"2.0","id":1,"result":{}}',  # a response
        # One key twice: two parsers may keep different copies.
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"drop"}}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call",'
        b'"params":{"name":"echo"}}',
        b'{"jsonrpc":"2.0","id":NaN,"method":"tools/call","params":{"name":"echo"}}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":["echo"]}}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["echo"]}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ec ho"}}',
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call"}',
    ],
)
async def test_a_body_that_is_not_one_checkable_request_is_refused(w: World, body: bytes) -> None:
    """Fault caught: anything the check cannot read whole forwarded unchecked."""
    m = await mcp_run(w)
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=body)
    assert refused.code == "broker.request_form_refused", body
    assert m.sink().seen == [] and m.vault.asked == []


async def test_an_encoded_body_is_refused(w: World) -> None:
    """Fault caught: a compressed body forwarded without its tool name ever being read."""
    m = await mcp_run(w)
    headers = [*_bearer(m.run), ("Content-Encoding", "gzip")]
    refused = await w.broker_call(m.run, m.target, headers=headers, body=CALL)
    assert refused.code == "broker.request_form_refused" and m.sink().seen == []


@pytest.mark.parametrize(
    "method",
    [
        "resources/read",
        "resources/list",
        "prompts/get",
        "sampling/createMessage",
        "notifications/cancelled",
        "completion/complete",
        "logging/setLevel",
        "Tools/call",
        "tools/list ",
    ],
)
async def test_a_method_outside_the_read_only_set_is_refused(w: World, method: str) -> None:
    """Fault caught: a method other than the protocol and listing ones forwarded with the server's
    secret (oaf-runner#86 ruling: only those four, and a pinned ``tools/call``)."""
    m = await mcp_run(w)
    refused = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=_rpc(method))
    assert refused.code == "broker.path_refused" and m.sink().seen == []


async def test_the_protocol_and_listing_methods_are_admitted(w: World) -> None:
    """The box's client opens a session with ``initialize`` and ``notifications/initialized``
    before ``tools/call``; ``tools/list`` and ``ping`` have no tool side effect either. Exactly
    these four are admitted without a pinned tool, and each is forwarded as sent."""
    assert MCP_READ_ONLY_METHODS == {
        "initialize",
        "notifications/initialized",
        "tools/list",
        "ping",
    }
    m = await mcp_run(w)
    bodies = [
        _rpc("initialize", params={"protocolVersion": "2025-06-18", "capabilities": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode(),
        _rpc("tools/list"),
        _rpc("ping"),
    ]
    for body in bodies:
        answer = await w.broker_call(m.run, m.target, headers=_bearer(m.run), body=body)
        assert answer.code is None, body
    assert [s.body for s in m.sink().seen] == bodies


def test_the_segment_is_oaf_api_s_rule() -> None:
    """The same rule as oaf-api's ``mcp_tool_id``: a drift here refuses pinned tools, or admits a
    name under another tool's segment."""
    assert mcp_tool_segment("search") == "search"
    assert mcp_tool_segment("Get-Issue") == "get_issue"
    assert mcp_tool_segment("a.b") == "a_b"
    assert mcp_tool_segment("2fa") == "t_2fa"
    assert mcp_tool_segment("_x") == "t__x"
    assert mcp_tool_segment("x" * 100) == "x" * 64


def test_the_pinned_tools_come_from_the_engine_spec() -> None:
    a, b = "mcps_" + "a" * 32, "mcps_" + "b" * 32
    spec = _spec(f"{b}.search", "web.fetch", f"{a}.read", f"{a}.write", f"{a}.read")
    assert mcp_tools_from_engine_spec(spec) == [f"{a}.read", f"{a}.write", f"{b}.search"]
    assert mcp_tools_from_engine_spec(None) == []
    for bad in (f"{a}.Read", f"{a}.1x", f"{a}.has-dash"):
        with pytest.raises(ValueError):
            mcp_tools_from_engine_spec(_spec(bad))


def test_open_run_and_the_control_channel_refuse_a_tool_off_the_pinned_servers() -> None:
    from oaf_runner.broker.control import OpenRun

    a = server_id()
    base: dict[str, Any] = {
        "tenant_id": "ten_1",
        "run_id": "run_1",
        "box_id": "box_1",
        "stamp": 1,
        "listen_address": "10.0.0.2",
        "token_length": 10,
        "token_sha256": "0" * 64,
    }
    assert OpenRun(**base, mcp_tools=[f"{a}.read"]).mcp_tools == [f"{a}.read"]
    with pytest.raises(ValueError):
        OpenRun(**base, mcp_tools=[f"{a}.Read"])


def test_the_broker_refuses_a_tool_on_a_server_it_does_not_open(w: World) -> None:
    a, b = server_id(), server_id()
    with pytest.raises(ValueError):
        w.broker.open_run("ten_1", "run_1", mcp_servers=[a], mcp_tools=[f"{b}.read"])
    with pytest.raises(ValueError):
        w.broker.open_run("ten_1", "run_1", mcp_servers=[a], mcp_tools=[f"{a}.Bad"])


async def test_start_box_gives_the_broker_the_pinned_mcp_tools() -> None:
    """Fault caught: ``start_box`` opening the servers but not their pinned tools, so every
    ``tools/call`` is refused, or passing tools the definition does not pin."""
    from tests.boxes.doubles import RecordingBrokerControl, run_context
    from tests.boxes.fake_daemon import FakeDaemon
    from tests.phase3_doubles import service_for

    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    server = "mcps_" + "d" * 32
    try:
        ctx = run_context()
        await service.start_box(
            ctx, _box_spec(str(ctx.actor.id), (f"{server}.search", f"{server}.read"))
        )
        assert broker.mcp_tools == [[f"{server}.read", f"{server}.search"]]
    finally:
        await service.aclose()
        await api.aclose()
