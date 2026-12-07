# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Broker routes for a run's pinned MCP servers (oaf-runner#77; ADR 0002 rule 10; oaf-box#27).

The box's MCP client (oaf-box#27) sends ``tools/call`` only to the server's broker route, named
after the server: ``mcps_<32 hex>``, the part of a pinned tool id (``mcps_<hex>.<name>``,
oaf-api#473) before its first dot, reached as ``OAF_ROUTE_MCPS_<ID>``. This module is that route
on the broker.

* **Which servers.** ``start_box`` reads them from ``BoxSpec.engine_spec`` -- the frozen definition
  M9 built, never anything the box sends: every pinned tool whose id starts ``mcps_`` names its
  server. A pinned id that starts ``mcps_`` but is not ``mcps_<32 hex>.<name>`` refuses the spec
  (``box.start_failed``). The broker opens only the names ``start_box`` gave it.
* **Where they go.** The server's registered URL and, when R29 admits it, how its connection's
  secret is injected, both from M05's ``mcp_server_route`` (oaf-kernel#192), never from the run or
  the box (ruling R3: M10 owns the route table). The secret itself comes from M03's
  ``credential_for_broker`` with ``mcp_server_id`` -- M3 finds the connection, the broker never
  names it -- and is injected at the broker; the box holds only its broker token.
* **What is admitted.** Only the registered endpoint itself: ``POST`` to the route's base URL, no
  further path and no query (``broker.path_refused`` for anything else). The broker follows no
  redirect (rule 4), so the server's ``Location`` reaches nothing.
* **Which tools** (oaf-runner#85). The body of every POST is read whole and parsed before the
  server's secret is fetched or anything is forwarded: one JSON-RPC 2.0 request object, strict
  UTF-8 JSON, no duplicate key at any depth, no ``NaN`` or ``Infinity``. A batch (an array), any
  ``Content-Encoding`` or anything else that does not parse is ``broker.request_form_refused``.
  ``tools/call`` is admitted only when ``params.name`` is, byte for byte, the segment of a tool
  the run pins on this server (``mcps_<hex>.<segment>`` among the frozen definition's pins). A pin
  carries oaf-api's segment and not the snapshot's MCP name, so a tool whose MCP name is not its
  own segment (``Get-Issue`` for ``get_issue``) is refused until the contract gives the broker that
  name (:func:`mcp_tool_segment` is oaf-api's ``mcp_tool_id`` rule). Every other method is
  ``broker.path_refused`` unless it is in :data:`MCP_READ_ONLY_METHODS` (``initialize``,
  ``notifications/initialized``, ``tools/list`` and ``ping``).
* **The address check** is the broker's own, on every connection, with route kind ``mcp`` (R30: an
  allowlist entry of another route kind never admits an MCP server).

Without an M05 client (a broker built in a test) every MCP route answers
``broker.destination_not_bound`` (fail closed).
"""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import McpServerRoute

__all__ = [
    "MAX_MCP_ROUTES",
    "MAX_MCP_TOOLS",
    "MCP_METHODS",
    "MCP_READ_ONLY_METHODS",
    "MCP_ROUTE_PREFIX",
    "McpCallRefused",
    "McpServerRoutes",
    "check_mcp_call",
    "is_mcp_route",
    "is_mcp_tool",
    "mcp_routes_from_engine_spec",
    "mcp_tool_segment",
    "mcp_tools_from_engine_spec",
]

#: A pinned MCP tool's id starts with its server's id (oaf-api#473), and the route is that id.
MCP_ROUTE_PREFIX = "mcps_"
#: The broker opens at most this many per run (the control channel's bound).
MAX_MCP_ROUTES = 64
#: Streamable HTTP's one request the box's client sends: ``initialize``, the notification and
#: ``tools/call`` are each a POST to the endpoint.
MCP_METHODS = frozenset({"POST"})

#: The broker admits at most this many pinned MCP tools per run (the control channel's bound).
MAX_MCP_TOOLS = 1024
#: JSON-RPC methods a run may send to a pinned server without naming a pinned tool: the protocol
#: and listing methods, none with a tool side effect (ruled on oaf-runner#86, recorded for M10/M05
#: in the glue). Every other method but a pinned ``tools/call`` is refused.
MCP_READ_ONLY_METHODS: frozenset[str] = frozenset(
    {"initialize", "notifications/initialized", "tools/list", "ping"}
)

_SERVER = re.compile(r"mcps_[0-9a-f]{32}")
#: A pinned MCP tool id: the server, a dot, and oaf-api's segment (``mcp_tool_id``).
_TOOL = re.compile(r"(mcps_[0-9a-f]{32})\.([a-z][a-z0-9_]{0,63})")
#: The MCP names the box's client sends (oaf-box ``_MCP_NAME``).
_MCP_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SEGMENT_MAX = 64


def is_mcp_route(name: str) -> bool:
    return _SERVER.fullmatch(name) is not None


def is_mcp_tool(tool_id: str) -> bool:
    return _TOOL.fullmatch(tool_id) is not None


def mcp_tool_segment(name: str) -> str:
    """The id segment oaf-api gives the MCP tool ``name`` (``m05_tools.mcp.mcp_tool_id``): lower
    case, every character outside ``[a-z0-9_]`` written ``_``, ``t_`` in front when it does not
    start with a letter, cut to 64. oaf-api refuses a listing in which two names share a segment,
    so within the snapshot a run pinned, the segment names one tool."""
    segment = re.sub(r"[^a-z0-9_]", "_", name.lower())
    if not segment[:1].isalpha():
        segment = "t_" + segment
    return segment[:_SEGMENT_MAX]


class McpCallRefused(Exception):
    """A POST to a pinned MCP server that the broker does not forward. ``code`` is the broker
    error it answers; ``detail`` a fixed word for the log, never a value from the body."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        # Two parsers may keep different copies of a repeated key: the server could then call a
        # tool other than the one checked here.
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(_: str) -> Any:
    raise ValueError("not JSON")


def check_mcp_call(body: bytes, server: str, pinned: frozenset[str]) -> None:
    """Admit one JSON-RPC request to the pinned MCP server ``server`` (oaf-runner#85), or raise
    :class:`McpCallRefused`. ``pinned`` holds the run's pinned tool ids
    (``mcps_<hex>.<segment>``)."""
    try:
        message = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise McpCallRefused("broker.request_form_refused", "mcp-unparseable") from None
    if isinstance(message, list):
        raise McpCallRefused("broker.request_form_refused", "mcp-batch")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise McpCallRefused("broker.request_form_refused", "mcp-not-jsonrpc")
    method = message.get("method")
    if not isinstance(method, str):
        # A response or anything else with no method: the box's client sends only requests.
        raise McpCallRefused("broker.request_form_refused", "mcp-no-method")
    if method == "tools/call":
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or _MCP_NAME.fullmatch(name) is None:
            raise McpCallRefused("broker.request_form_refused", "mcp-tool-name")
        if name != mcp_tool_segment(name) or f"{server}.{name}" not in pinned:
            # Exact match only: the name forwarded is the name checked, byte for byte. A pin holds
            # oaf-api's segment and not the snapshot's MCP name, so only a name that is its own
            # segment can be matched exactly; ``read-thing`` or ``Read_Thing`` never ride on a
            # ``read_thing`` pin (round 1 of oaf-runner#86).
            raise McpCallRefused("broker.path_refused", "mcp-tool-not-pinned")
        return
    if method not in MCP_READ_ONLY_METHODS:
        raise McpCallRefused("broker.path_refused", "mcp-method")


class McpServerRoutes(Protocol):
    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        """M05 ``mcp_server_route`` (oaf-kernel#192) under the run's own credential: the
        registered endpoint of a server the run pins, and the injection R29 admits;
        ``mcp_server.not_found`` for anything else."""
        ...


def mcp_routes_from_engine_spec(engine_spec: Mapping[str, Any] | None) -> list[str]:
    """The ``mcps_<hex>`` route names of the frozen definition's pinned MCP tools, sorted and
    unique; empty for a box that runs no agent. ``ValueError`` for a pinned id that starts
    ``mcps_`` and names no server, or for more servers than the broker opens."""
    if engine_spec is None:
        return []
    definition = engine_spec.get("definition")
    if not isinstance(definition, Mapping):
        return []
    tools = definition.get("tools", ())
    if isinstance(tools, str | bytes) or not isinstance(tools, Sequence):
        raise ValueError("tools is a list")
    names: set[str] = set()
    for tool in tools:
        pin = tool.get("pin") if isinstance(tool, Mapping) else None
        tool_id = pin.get("tool_id") if isinstance(pin, Mapping) else None
        if not isinstance(tool_id, str):
            raise ValueError("a pinned tool names its id")
        if not tool_id.startswith(MCP_ROUTE_PREFIX):
            continue
        server, dot, name = tool_id.partition(".")
        if not dot or not name or not is_mcp_route(server):
            raise ValueError("an MCP tool id is mcps_<32 hex>.<name>")
        names.add(server)
    if len(names) > MAX_MCP_ROUTES:
        raise ValueError("too many MCP servers")
    return sorted(names)


def mcp_tools_from_engine_spec(engine_spec: Mapping[str, Any] | None) -> list[str]:
    """The frozen definition's pinned MCP tool ids (``mcps_<hex>.<segment>``), sorted and unique:
    the only tools the broker admits a ``tools/call`` for (oaf-runner#85). ``ValueError`` as
    :func:`mcp_routes_from_engine_spec`, and for a segment oaf-api never makes or too many tools."""
    mcp_routes_from_engine_spec(engine_spec)  # the same refusals, in the same place
    if engine_spec is None or not isinstance(engine_spec.get("definition"), Mapping):
        return []
    tools: set[str] = set()
    for tool in engine_spec["definition"].get("tools", ()):
        tool_id = tool["pin"]["tool_id"]
        if not tool_id.startswith(MCP_ROUTE_PREFIX):
            continue
        if not is_mcp_tool(tool_id):
            raise ValueError("an MCP tool id is mcps_<32 hex>.<segment>")
        tools.add(tool_id)
    if len(tools) > MAX_MCP_TOOLS:
        raise ValueError("too many MCP tools")
    return sorted(tools)
