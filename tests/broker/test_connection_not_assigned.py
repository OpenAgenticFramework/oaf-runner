# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A connection not assigned to the run's agent or workflow (OpenAgenticFramework#671 slice 1b;
contract M10, amendment of 2026-11-29).

Every call goes to the real ``Broker``, through the production clients (``RemoteConnectionRoutes``,
``RemoteMcpServerRoutes``, ``RemoteBrokerVault``) over the kernel's own M05 and M03 fakes, M03 given
M05 so both decide. Two things are planted: the fake's routes are ``https`` and the harness upstream
is plain HTTP, so ``M05`` below answers the fake's route with the harness's base URL; and a hook
between M05's answer and M03's, where an assignment can be removed under a request.

The expected codes, messages, headers and bytes are written out, never read from the code.
"""

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    ConnectionInfo,
    McpServerRoute,
    McpServerRouteRequest,
    RouteSpecs,
    RouteSpecsRequest,
)
from oaf_kernel.contracts.m10_runner import RouteBinding
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVaultInternal
from oaf_kernel.fakes.m05_tools import FakeTools
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import BrokerRun, RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.ratelimit import BURST
from oaf_runner.clients import RemoteBrokerVault, RemoteConnectionRoutes, RemoteMcpServerRoutes

from ..broker_harness import Answer, World, world
from ..support import Reply

ITEMS = "/v1/items"
SECRET = "sk-PLANTED-assigned-" + "7" * 16
NAME = "planted-shop-key"
MCP_URL = "https://api.example.test/mcp"
EN = "oaf-broker: this secret is not assigned to this agent or workflow."
ES = "oaf-broker: este secreto no está asignado a este agente o flujo de trabajo."
MCP_CALL = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search"}}
).encode()

#: The four answers the refusal may come from: the way the box calls, and who refuses it.
SOURCES = [
    ("http", "route_specs"),
    ("http", "credential_for_broker"),
    ("mcp", "mcp_server_route"),
    ("mcp", "credential_for_broker_mcp"),
]


@dataclass
class M05:
    """``ToolsInternalV1``'s two route reads over ``FakeTools``, with the harness's base URL."""

    tools: FakeTools
    hosts: dict[str, str] = field(default_factory=dict)  # connection or server id -> host
    asked: list[str] = field(default_factory=list)
    after: Callable[[], Awaitable[None]] | None = None
    raises: Exception | None = None

    async def _answered(self) -> None:
        if self.after is not None:
            await self.after()

    async def route_specs(self, request: RouteSpecsRequest) -> RouteSpecs:
        self.asked.append("route_specs")
        if self.raises is not None:
            raise self.raises
        ctx = current_tenant_context.get()
        assert ctx is not None
        specs = await self.tools.route_specs(ctx, request.connection_ids)
        await self._answered()
        return RouteSpecs.model_construct(
            routes=[
                s.model_copy(update={"base_url": f"http://{self.hosts[s.connection_id]}:443"})
                for s in specs
            ]
        )

    async def mcp_server_route(self, request: McpServerRouteRequest) -> McpServerRoute:
        self.asked.append("mcp_server_route")
        if self.raises is not None:
            raise self.raises
        ctx = current_tenant_context.get()
        assert ctx is not None
        answer = await self.tools.mcp_server_route(ctx, request.server_id)
        await self._answered()
        return answer.model_copy(
            update={"base_url": f"http://{self.hosts[request.server_id]}:443/mcp"}
        )


class M03(RemoteBrokerVault):
    """The production vault client, recording what it was asked; ``raises`` in place of M03."""

    def __init__(self, inner: Any) -> None:
        super().__init__(FakeVaultInternal(inner))  # type: ignore[arg-type]
        self.asked: list[str] = []
        self.raises: Exception | None = None

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        self.asked.append("credential_for_broker")
        if self.raises is not None:
            raise self.raises
        return await super().credential_for_broker(ctx, connection_id)

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        self.asked.append("credential_for_broker_mcp")
        if self.raises is not None:
            raise self.raises
        return await super().credential_for_broker_mcp(ctx, server_id)


@dataclass
class Rig:
    w: World
    tools: FakeTools
    m05: M05
    m03: M03
    run: BrokerRun
    tenant: str
    target: AssignmentTarget
    connection: ConnectionInfo
    server: str

    @property
    def route(self) -> str:
        return f"{self.connection.connection_id}.http"

    def assign(self, target: AssignmentTarget | None = None) -> None:
        self.tools.plant_assignment(
            self.tenant, self.connection.connection_id, target or self.target
        )

    def unassign(self) -> None:
        self.tools.remove_assignment(self.tenant, self.connection.connection_id, self.target)

    async def call(self, way: str, language: str = "en", run: BrokerRun | None = None) -> Answer:
        headers = [("Accept-Language", language), ("Content-Type", "application/json")]
        run = run or self.run
        if way == "mcp":
            return await self.w.broker_call(
                run, f"/c/{self.server}", headers=headers, body=MCP_CALL
            )
        return await self.w.broker_call(
            run, f"/c/{self.route}{ITEMS}", method="GET", headers=headers, body=b""
        )

    def sent(self, way: str) -> list[Any]:
        return self.w.sinks[self.server if way == "mcp" else self.route].seen

    def refuse_at(self, source: str) -> None:
        """The connection is not assigned when ``source`` is asked, and was when M05 answered the
        route, if ``source`` is M03."""
        if source in ("route_specs", "mcp_server_route"):
            self.unassign()
            return
        self.assign()

        async def remove() -> None:
            self.unassign()

        self.m05.after = remove


def admitted(answer: Answer) -> None:
    assert (answer.status, answer.code, answer.upstream_called) == (200, None, True), answer


def refused(answer: Answer, code: str, message: str | None = None, status: int = 403) -> None:
    assert (answer.status, answer.code) == (status, code), answer
    assert answer.upstream_called is False
    body = json.loads(answer.body)
    assert body["error"]["code"] == code
    if message is not None:
        assert set(body) == {"error"}
        request_id = body["error"].pop("request_id")
        assert request_id.startswith("req_")
        assert body["error"] == {
            "code": code,
            "message": message,
            "message_key": f"errors.{code}",
            "details": {},
        }


@pytest.fixture
async def rig() -> AsyncIterator[Rig]:
    async with world() as w:
        run = await w.broker_run()
        run_ctx = w._runs[run.run_id]
        tenant = run_ctx.tenant_id
        builder = TenantContext(
            tenant_id=tenant,
            actor=Actor(kind="user", id=new_id("usr")),
            credential="session",
            credential_hash="0" * 64,
            source="ui",
            request_id=new_id("req"),
        )
        tools = FakeTools()
        tools.set_role(builder.actor.id, "builder")
        target = AssignmentTarget(target_kind="workflow", target_id=new_id("wf"))
        tools.plant_run_version(tenant, run.run_id, f"workflow:{target.target_id}:3")
        connection = tools.add_connection(builder, name=NAME, kind="http_bearer")
        cid = connection.connection_id
        # M03's record of the secret the connection names.
        secret = await w.vault.create_secret(
            builder, NAME, SecretValue(kind="api_key", fields={"api_key": SecretStr(SECRET)})
        )
        tools._row_by_id(cid).info = connection.model_copy(update={"secret_id": secret.id})
        tools.restrict(cid)
        tools.bind(run.run_id, [cid])
        w.vault.bind(run.run_id, cid, secret.id)
        w.vault._connections = tools
        tools.serve_mcp(MCP_URL, [{"name": "search", "inputSchema": {"type": "object"}}])
        server = await tools.register_mcp_server(builder, MCP_URL, connection_id=cid)
        tools.pin_run_tools(tenant, run.run_id, [f"{server}.search"])

        m05, m03 = M05(tools), M03(w.vault)
        for name, key, address in (
            (f"{cid}.http", cid, "151.101.6.21"),
            (server, server, "151.101.6.22"),
        ):
            w._route_upstream(
                RouteSpec(name, "credential_free", inject_header=None, addresses=(address,))
            )
            m05.hosts[key] = w.host(name)
            w.sinks[name].reply = Reply(
                200, [("content-type", "application/json")], b'{"jsonrpc":"2.0","id":1}'
            )
        w.broker._connections = RemoteConnectionRoutes(m05)  # type: ignore[arg-type]
        w.broker._mcp = RemoteMcpServerRoutes(m05)  # type: ignore[arg-type]
        w.broker._vault = m03  # type: ignore[assignment]
        w.tokens.scopes[run.run_id]["connections"].add(cid)
        w.broker.open_run(
            tenant,
            run.run_id,
            [RouteBinding(route=f"{cid}.http", connection_id=cid)],
            broker_token=SecretStr(run.token),
            mcp_servers=[server],
            mcp_tools=[f"{server}.search"],
        )
        yield Rig(w, tools, m05, m03, run, tenant, target, connection, server)


# --- the refusal ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("way", "source"), SOURCES)
async def test_broker_refuses_a_connection_not_assigned_and_contacts_nothing(
    rig: Rig, way: str, source: str
) -> None:
    """The contract's name. 403 with the code and its message in the box's language, nothing sent
    upstream, and nothing of the connection in the answer or the log; the same call, assigned, is
    admitted before and after."""
    rig.assign()
    admitted(await rig.call(way))
    asked = len(rig.m03.asked)

    for language, message in (("en", EN), ("es", ES)):
        rig.refuse_at(source)
        before = len(rig.sent(way))
        answer = await rig.call(way, language)
        refused(answer, "broker.connection_not_assigned", message)
        assert len(rig.sent(way)) == before, "the service received a request"
        for private in (
            rig.connection.connection_id,
            NAME,
            rig.target.target_id,
            rig.server,
            SECRET,
        ):
            assert private.encode() not in answer.body
            assert not [v for _, v in answer.headers if private in v]
            assert not [line for line in rig.w.logs.lines if private in line]
        if source in ("route_specs", "mcp_server_route"):
            # Refused at the destination step: M03 is never asked and the body never read.
            assert len(rig.m03.asked) == asked
            assert answer.body_read is False
        rig.m05.after = None

    rig.assign()
    admitted(await rig.call(way))
    assert len(rig.sent(way)) == 2


@pytest.mark.parametrize(("way", "source"), SOURCES)
async def test_an_assignment_to_another_target_is_not_one(rig: Rig, way: str, source: str) -> None:
    """The run's own target decides: another workflow's assignment, or an agent's of the same id,
    changes nothing."""
    rig.refuse_at(source)
    rig.assign(AssignmentTarget(target_kind="workflow", target_id=new_id("wf")))
    rig.assign(AssignmentTarget(target_kind="agent", target_id=rig.target.target_id))
    refused(await rig.call(way), "broker.connection_not_assigned", EN)
    assert rig.sent(way) == []


@pytest.mark.parametrize("way", ["http", "mcp"])
async def test_unassigning_is_refused_on_the_next_request_of_a_running_box(
    rig: Rig, way: str
) -> None:
    """The contract's name. One box, one token: admitted, removed, refused, assigned, admitted --
    twice over, so neither an admitted nor a refused answer is kept; M05 and M03 are asked afresh
    by every request."""
    rig.assign()
    for _ in range(2):
        admitted(await rig.call(way))
        rig.unassign()
        refused(await rig.call(way), "broker.connection_not_assigned", EN)
        refused(await rig.call(way), "broker.connection_not_assigned", EN)
        rig.assign()
        admitted(await rig.call(way))
    asked = "mcp_server_route" if way == "mcp" else "route_specs"
    read = "credential_for_broker_mcp" if way == "mcp" else "credential_for_broker"
    assert rig.m05.asked == [asked] * 8
    assert rig.m03.asked == [read] * 4
    assert len(rig.sent(way)) == 4


@pytest.mark.parametrize("way", ["http", "mcp"])
async def test_an_assignment_removed_while_m03_reads_the_value_sends_nothing(
    rig: Rig, way: str
) -> None:
    """M03's second check: the value was read and is dropped."""
    rig.assign()
    admitted(await rig.call(way))

    async def remove() -> None:
        rig.unassign()

    rig.w.vault.after_read = remove
    refused(await rig.call(way), "broker.connection_not_assigned", EN)
    rig.w.vault.after_read = None
    assert len(rig.sent(way)) == 1
    rig.assign()
    admitted(await rig.call(way))


# --- the order -----------------------------------------------------------------------------------


async def test_an_unbound_destination_is_not_bound_before_its_assignment_is_asked(
    rig: Rig,
) -> None:
    """Unassigned in M05 throughout: a run whose route table or grant does not hold the connection
    is told so, and M05 is never asked; the run that holds both is told it is not assigned."""
    cid = rig.connection.connection_id
    stranger = await rig.w.broker_run()
    refused(await rig.call("http", run=stranger), "broker.destination_not_bound")
    refused(await rig.call("mcp", run=stranger), "broker.destination_not_bound")
    # In the route table, not in the grant.
    rig.w.broker.open_run(
        rig.tenant, stranger.run_id, [RouteBinding(route=rig.route, connection_id=cid)]
    )
    refused(await rig.call("http", run=stranger), "broker.destination_not_bound")
    # In both, and not in M05's scope of that run: M05 answers ``auth.forbidden`` first.
    rig.w.tokens.scopes[stranger.run_id]["connections"].add(cid)
    rig.w.broker.token_cache.clear()
    assert rig.m05.asked == []
    refused(await rig.call("http", run=stranger), "broker.destination_not_bound")
    assert rig.m05.asked == ["route_specs"]
    refused(await rig.call("http"), "broker.connection_not_assigned", EN)
    assert rig.m03.asked == []


async def test_not_assigned_comes_before_the_path_and_after_the_request_form(rig: Rig) -> None:
    wrong_path = f"/c/{rig.route}/v1/admin"
    refused(
        await rig.w.broker_call(rig.run, wrong_path, method="GET", body=b""),
        "broker.connection_not_assigned",
    )
    refused(
        await rig.w.broker_call(rig.run, f"/c/{rig.route}/v1/../items", method="GET", body=b""),
        "broker.request_form_refused",
    )
    rig.assign()
    refused(
        await rig.w.broker_call(rig.run, wrong_path, method="GET", body=b""), "broker.path_refused"
    )
    assert rig.sent("http") == []


async def test_it_spends_the_boxs_refusal_budget(rig: Rig) -> None:
    for _ in range(int(BURST)):
        refused(await rig.call("http"), "broker.connection_not_assigned")
    refused(await rig.call("http"), "broker.rate_limited", status=429)


# --- everything else as today -------------------------------------------------------------------

#: Codes that are refusals of something else, and near misses of the one that is not.
OTHER_CODES = [
    ("connection.not_found", 404),
    ("connection.use_forbidden", 403),
    ("connection.not_restricted", 409),
    ("connection.assign_forbidden", 403),
    ("connection.needs_attention", 409),
    ("broker.connection_not_assigned", 403),
    ("connection.not_assigned_x", 403),
    ("vault.not_bound_to_run", 403),
    ("vault.secret_not_found", 404),
    ("vault.unavailable", 503),
    ("mcp_server.not_found", 404),
    ("auth.forbidden", 403),
    ("platform.unavailable", 503),
    ("platform.internal", 500),
]


@pytest.mark.parametrize(("code", "status"), OTHER_CODES)
@pytest.mark.parametrize(("way", "source"), SOURCES)
async def test_every_other_refusal_is_a_destination_not_bound_as_before(
    rig: Rig, way: str, source: str, code: str, status: int
) -> None:
    """A 503 included, which the ticket leaves as it is."""
    rig.assign()
    asked = rig.m05 if source in ("route_specs", "mcp_server_route") else rig.m03
    asked.raises = ApiError(code, status=status)  # type: ignore[attr-defined]
    refused(
        await rig.call(way),
        "broker.destination_not_bound",
        "oaf-broker: this destination is not bound to the run.",
    )
    asked.raises = None  # type: ignore[attr-defined]
    admitted(await rig.call(way))


@pytest.mark.parametrize(("way", "source"), SOURCES)
async def test_an_m05_or_m03_that_cannot_be_reached_is_upstream_unreachable_as_before(
    rig: Rig, way: str, source: str
) -> None:
    rig.assign()
    asked = rig.m05 if source in ("route_specs", "mcp_server_route") else rig.m03
    asked.raises = ConnectionError("down")  # type: ignore[attr-defined]
    refused(await rig.call(way), "broker.upstream_unreachable", status=502)
    assert rig.sent(way) == []


# --- a connection that is not restricted ---------------------------------------------------------


HEADERS = (("content-type", "application/json"),)
# Read from the broker of main at 513fb12, which knows nothing of assignments.
SENT = {
    "http": [
        ("Host", "<host>:443"),
        ("Accept-Language", "en"),
        ("Content-Type", "application/json"),
        ("Accept-Encoding", "identity"),
        ("Authorization", "Bearer sk-PLANTED-assigned-7777777777777777"),
    ],
    "mcp": [
        ("Host", "<host>:443"),
        ("Accept-Language", "en"),
        ("Content-Type", "application/json"),
        ("Accept-Encoding", "identity"),
        ("Authorization", "Bearer sk-PLANTED-assigned-7777777777777777"),
        ("Content-Length", "81"),
    ],
}


@pytest.mark.parametrize("way", ["http", "mcp"])
async def test_an_unrestricted_connection_is_answered_byte_for_byte_as_before(
    rig: Rig, way: str
) -> None:
    """The request the service receives and the answer the box receives, written out. This test
    also passes on the broker as it was before this code (pull request body)."""
    rig.tools._assignment_required.clear()  # not restricted, and nothing is assigned
    answer = await rig.call(way)
    assert (answer.status, answer.code) == (200, None)
    assert answer.headers == HEADERS
    assert answer.body == b'{"jsonrpc":"2.0","id":1}'
    (sent,) = rig.sent(way)
    host = rig.w.host(rig.server if way == "mcp" else rig.route)
    assert (sent.method, sent.target) == (("POST", "/mcp") if way == "mcp" else ("GET", ITEMS))
    assert sent.body == (MCP_CALL if way == "mcp" else b"")
    assert sent.headers == [(n, v.replace("<host>", host)) for n, v in SENT[way]]
    assert len(rig.m05.asked) == len(rig.m03.asked) == 1
