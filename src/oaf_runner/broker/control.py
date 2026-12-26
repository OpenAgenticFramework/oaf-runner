# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner-to-broker control channel: open, drain and close one run (G7, G11).

``start_box`` and ``stop_box`` run in the ``runner`` process and the broker in its own container, so
what ``Broker.open_run``, ``drain_run`` and ``close_run`` do in process has to cross a process
boundary. This module is both ends of that crossing, and it is private to this repository: no other
service calls it, and nothing here is a kernel contract.

**Where it listens.** On the broker's platform address (``OAF_BIND_ADDRESS``), port
``OAF_BROKER_CONTROL_PORT``, never on a per-run network: a box has the broker as its only peer, so
a control listener reachable from a run network would be a box opening runs.

**Who may call it.** A request carries ``Authorization: Service <token>``, and the token must be the
broker's own service token, which is the runner's (both processes are service ``runner``). It is
compared in constant time; anything else answers 401 before the body is read. The comparison needs
no database and no other service, so the control channel keeps working when M01 is slow -- which is
exactly when ``stop_box`` most needs its drain.

**What crosses it.** Ids, the run's route bindings, the broker's own address on the run's network,
the broker token's **digest** (length and hash, ``core.token_digest_of``), never the token: the
broker learns the value only when the box presents it; and for a run with an engine spec, its
``max_steps`` and pinned ``(provider_id, model_name)`` pairs (``broker.steps``, oaf-runner#64), and
the ``model_calls_used`` its step count starts from (oaf-kernel#179), and its ``max_spend``
(P3-5e).

**The per-run listeners.** ``open`` binds the broker (``:8080``) and the API relay (``:8081``) on
the address the broker has on that run's network, after recording the run's routes, so the box's
first request finds both; ``close`` closes them. ``listen_address`` must lie inside the per-run
subnet pool, so a control call cannot make the broker answer boxes on a platform address.

**Late opens.** Each open and close names the start attempt (``box_id``). ``close`` remembers the
attempt for ``CLOSED_ATTEMPT_TTL_S``, and an ``open`` for a remembered attempt is refused (503
``box.start_failed``) without recording a route, a digest or a listener -- an open delayed past the
close that undid its own start would otherwise reopen a run nobody will close again.

**Attempt order.** Arrival order says nothing about which attempt is newer: the older start's open
can be the one delayed. So each open and close also carries the attempt's ``stamp``, which the
runner takes from its monotonic clock at the start (``BoxService._next_stamp``). The broker keeps
each run's newest stamp (for ``CLOSED_ATTEMPT_TTL_S`` after it last moved, also past a close) and
refuses an open whose stamp is older than it, with no route, digest or listener recorded. Only a
newer stamp replaces the run's current attempt; a close from any other attempt is stale.

**An address another run still holds.** A runner that is replaced has no record of the boxes the
one before it started, so nothing closes their listeners here (oaf-runner#37). Docker gives a
removed network's subnet to the next run, and that run's open names an address a dead run's
listeners are on. A live network's subnet is never given out twice, so the address is the new
run's: its open takes the listeners over, and a run left with none is ended. Only a newer start may
do so: an open delayed past the network it was for is refused.

**Deadlines.** Every client call is bounded as a whole, not only per read: httpx's timeouts limit
inactivity, so a broker that answered a byte at a time would hold ``stop_box`` past its drain
bound.
"""

import asyncio
import hmac
import ipaddress
import logging
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Annotated

import httpx
from fastapi import Depends, FastAPI, Header
from oaf_kernel.contracts.m09_orchestrator import WebAccessMode
from oaf_kernel.contracts.m10_runner import RouteBinding, credential_free_hosts_admitted
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.internal.http import CLIENT_LIMITS
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from oaf_runner.broker.core import (
    DRAIN_TIMEOUT_S,
    USAGE_WRITE_BOUND_S,
    Broker,
    RunState,
    token_digest_of,
)
from oaf_runner.broker.credential_free import FREE_ROUTE_PREFIX, MAX_FREE_ROUTES, free_host
from oaf_runner.broker.mcp import MAX_MCP_ROUTES, MAX_MCP_TOOLS, is_mcp_route, is_mcp_tool
from oaf_runner.broker.relay import ApiRelay
from oaf_runner.broker.server import BrokerListeners, serve_broker
from oaf_runner.broker.steps import ModelLimits

__all__ = [
    "BeginInput",
    "BrokerControlFailed",
    "CLOSE_PATH",
    "DRAIN_PATH",
    "OPEN_PATH",
    "CloseRun",
    "DrainRun",
    "HttpBrokerControl",
    "INPUT_PATH",
    "OpenRun",
    "RunListeners",
    "create_control_app",
]

logger = logging.getLogger("oaf_runner.broker.control")

OPEN_PATH = "/internal/open"
INPUT_PATH = "/internal/input"
DRAIN_PATH = "/internal/drain"
CLOSE_PATH = "/internal/close"

_MODEL = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
_HEX64 = r"^[0-9a-f]{64}$"
# The drain answers in at most DRAIN_TIMEOUT_S plus USAGE_WRITE_BOUND_S (the drained calls' usage
# rows); the caller waits that long plus this, for the answer's way back only, so stop_box's
# teardown starts at most a second past the drain's bound.
_DRAIN_MARGIN_S = 1.0
_CALL_TIMEOUT_S = 10.0
# How long a closed attempt is remembered: far past any open's own deadline (``_CALL_TIMEOUT_S``),
# so the open it guards against has long been given up on by its caller. Bounded in count too.
CLOSED_ATTEMPT_TTL_S = 600.0
_CLOSED_ATTEMPTS_MAX = 100_000


class BrokerControlFailed(Exception):
    """The broker refused a control call or could not be reached. The message is a path and a
    status or an exception type, never a body."""


class OpenRun(BaseModel):
    model_config = _MODEL

    tenant_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    #: The start attempt this open belongs to (the box id ``start_box`` minted).
    box_id: str = Field(min_length=1, max_length=64)
    #: The attempt's order: larger is newer (the runner's monotonic clock at the start).
    stamp: int = Field(ge=0)
    routes: list[RouteBinding] = Field(default_factory=list, max_length=64)
    #: The broker's own address on the run's network: where the run's listeners bind.
    listen_address: str
    token_length: int = Field(ge=1, le=4096)
    token_sha256: str = Field(pattern=_HEX64)
    #: Way 3: digests of each encoded form of every secret ``start_box`` wrote into the box
    #: (``rules.secret_digests``), so the broker keeps them out of usage rows. Never a value.
    injected_digests: list[tuple[int, str]] = Field(default_factory=list, max_length=65536)
    #: oaf-runner#64: the run's step limit and pinned models, from its engine spec, and
    #: (oaf-kernel#179) the model calls its earlier boxes made, where the step count starts. All
    #: three or none; none for a box that runs no frozen definition.
    max_steps: int | None = Field(default=None, ge=1)
    pinned_models: list[tuple[str, str]] | None = Field(default=None, max_length=256)
    any_model: bool = False  # the diagnostic and system boxes only (``ModelLimits``)
    model_calls_used: int | None = Field(default=None, ge=0, strict=True)
    #: P3-5e: ``BoxSpec.max_spend``, the run's spending limit; only with the limits above.
    max_spend: Decimal | None = Field(default=None, ge=0, allow_inf_nan=False)
    #: oaf-runner#94: ``BoxSpec.input_seq``, the long-lived run's current input, which
    #: ``model_calls_used`` counts for; only with the limits above.
    input_seq: int | None = Field(default=None, ge=1, strict=True)
    #: P3-2e: the run's credential-free routes, ``free.<host>`` for each of the frozen agent's
    #: allowed hosts. Only these names are opened; each is checked again here.
    credential_free: list[str] = Field(default_factory=list, max_length=MAX_FREE_ROUTES)
    #: oaf-runner#77: the run's pinned MCP servers, ``mcps_<32 hex>`` each, from the frozen
    #: definition's tool pins. Only these names are opened as MCP routes; checked again here.
    mcp_servers: list[str] = Field(default_factory=list, max_length=MAX_MCP_ROUTES)
    #: oaf-runner#85: the run's pinned MCP tool ids, ``mcps_<32 hex>.<segment>`` each: the only
    #: tools a ``tools/call`` to those servers may name. Checked again here and by ``open_run``.
    mcp_tools: list[str] = Field(default_factory=list, max_length=MAX_MCP_TOOLS)
    #: OpenAgenticFramework#379: a system box's ``BoxSpec.credential_free_hosts``, each opened as
    #: ``free.<host>`` with the caps of a system box's free routes. Checked again here.
    credential_free_hosts: list[str] = Field(default_factory=list, max_length=MAX_FREE_ROUTES)
    #: OpenAgenticFramework#55: ``BoxSpec.web_access``, how the broker decides a ``free.<host>``
    #: the run has not bound, and the fencing it asks M9 with. A mode other than
    #: ``listed_only`` comes with the fencing: without it the broker could neither ask nor report.
    web_access: WebAccessMode = "listed_only"
    fencing: int | None = Field(default=None, ge=1, strict=True)

    @field_validator("credential_free_hosts")
    @classmethod
    def _system_hosts(cls, value: list[str]) -> list[str]:
        if not credential_free_hosts_admitted("system", value):
            raise ValueError("a system box's credential-free host is a plain lowercase DNS name")
        return value

    @field_validator("mcp_servers")
    @classmethod
    def _mcp_names(cls, value: list[str]) -> list[str]:
        if not all(is_mcp_route(name) for name in value):
            raise ValueError("an MCP route is mcps_<32 hex>")
        return value

    @field_validator("mcp_tools")
    @classmethod
    def _mcp_tool_ids(cls, value: list[str]) -> list[str]:
        if not all(is_mcp_tool(tool_id) for tool_id in value):
            raise ValueError("an MCP tool is mcps_<32 hex>.<segment>")
        return value

    @field_validator("credential_free")
    @classmethod
    def _free_names(cls, value: list[str]) -> list[str]:
        for name in value:
            if not name.startswith(FREE_ROUTE_PREFIX):
                raise ValueError("a credential-free route is free.<host>")
            free_host(name.removeprefix(FREE_ROUTE_PREFIX))
        return value

    @model_validator(mode="after")
    def _mode_has_fencing(self) -> "OpenRun":
        if self.web_access != "listed_only" and self.fencing is None:
            raise ValueError("a web access mode other than listed_only comes with the fencing")
        return self

    @model_validator(mode="after")
    def _limits_together(self) -> "OpenRun":
        if not (
            (self.max_steps is None)
            == (self.pinned_models is None)
            == (self.model_calls_used is None)
        ):
            raise ValueError("max_steps, pinned_models and model_calls_used come together")
        if self.any_model and self.max_steps is None:
            raise ValueError("any_model needs max_steps")
        if self.max_spend is not None and self.max_steps is None:
            raise ValueError("max_spend needs max_steps")
        if self.input_seq is not None and self.max_steps is None:
            raise ValueError("input_seq needs max_steps")
        return self

    def model_limits(self) -> ModelLimits | None:
        if self.max_steps is None or self.pinned_models is None or self.model_calls_used is None:
            return None
        return ModelLimits(
            max_steps=self.max_steps,
            models=frozenset(self.pinned_models),
            any_model=self.any_model,
            model_calls_used=self.model_calls_used,
            max_spend=self.max_spend,
            input_seq=self.input_seq or 0,
        )

    @field_validator("injected_digests")
    @classmethod
    def _digests(cls, value: list[tuple[int, str]]) -> list[tuple[int, str]]:
        for length, digest in value:
            if not 1 <= length <= 1_000_000 or not re.fullmatch(_HEX64, digest):
                raise ValueError("a digest is (length, 64 hex)")
        return value

    @field_validator("listen_address")
    @classmethod
    def _address(cls, value: str) -> str:
        ipaddress.ip_address(value)  # a literal, never a name
        return value


class BeginInput(BaseModel):
    """M9's ``begin_input`` for a run, after the runner checked the box and its claim
    (oaf-runner#94). ``box_id`` is the start attempt: a word for any other attempt than the run's
    current one changes nothing."""

    model_config = _MODEL

    tenant_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    box_id: str = Field(min_length=1, max_length=64)
    input_seq: int = Field(ge=1, strict=True)
    model_calls_used: int = Field(ge=0, strict=True)


class DrainRun(BaseModel):
    model_config = _MODEL

    tenant_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)


class CloseRun(DrainRun):
    #: The start attempt being undone or stopped: remembered so its late open is refused.
    box_id: str = Field(min_length=1, max_length=64)
    stamp: int = Field(ge=0)
    #: oaf-runner#110: the close of a start that failed, not of a box that ran. A failed
    #: replacement gives the run back to the attempt it superseded instead of closing the run.
    failed_start: bool = False


class Drained(BaseModel):
    in_flight: int


@dataclass
class RunListeners:
    """The broker's and the relay's listeners for each open run, bound to its network address.

    One object per run (rule 6). A run opened again (a newer fencing generation or a retried
    start has its own network and so its own address) adds that address's listeners, and that
    attempt becomes the run's **current** one.

    ``close`` from the current attempt ends every listener the run holds and forgets its routes and
    token digests. A close from any other attempt is **stale** -- a delayed close of a start the
    retry already replaced -- and touches nothing of the current attempt's: it ends only the
    listeners that attempt itself opened (on its own, already removed, network), and is logged.

    **A failed replacement gives the run back** (oaf-runner#110). When an attempt opens while
    another is current, the run's broker state as that attempt left it is kept. If the newer
    attempt's start then fails, its close (``failed_start``) ends only its own listeners and puts
    the earlier attempt back as current with its routes, limits and token digests -- provided that
    attempt still holds a listener here. A close of a box that ran is unchanged: the current
    attempt's ends the run.
    """

    broker: Broker
    relay: ApiRelay
    box_subnet_pool: ipaddress.IPv4Network | ipaddress.IPv6Network
    broker_port: int
    relay_port: int
    _runs: dict[tuple[str, str], dict[str, BrokerListeners]] = field(default_factory=dict)
    # Which attempt (box id) opened each listening address, and each run's current attempt.
    _owners: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    _current: dict[tuple[str, str], str] = field(default_factory=dict)
    # The stamp of the attempt that last opened each address (oaf-runner#37). One entry per
    # address of the per-run pool at most; read only for an address a run holds.
    _stamps: dict[str, int] = field(default_factory=dict)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    # Closed start attempts, by (tenant, run, box id), with when they were closed (monotonic).
    _closed: dict[tuple[str, str, str], float] = field(default_factory=dict)
    # Each run's newest attempt seen: (stamp, box id, when it last moved). Kept past a close.
    _newest: dict[tuple[str, str], tuple[int, str, float]] = field(default_factory=dict)
    # oaf-runner#110: for an attempt that opened while another was current, by (tenant, run, box
    # id): that earlier attempt and the run's broker state as it left it. Dropped when either
    # attempt closes, and with the run.
    # The third item is the attempt's own token digest, which a rollback removes.
    _prior: dict[tuple[str, str, str], tuple[str, RunState | None, tuple[int, str]]] = field(
        default_factory=dict
    )
    clock: Callable[[], float] = time.monotonic

    def __repr__(self) -> str:
        return f"RunListeners(runs={len(self._runs)})"

    async def open(self, request: OpenRun) -> None:
        address = ipaddress.ip_address(request.listen_address)
        if address.version != self.box_subnet_pool.version or address not in self.box_subnet_pool:
            # Not a per-run address: binding it could put a box-facing listener on a platform
            # network, which is the one thing these listeners must never be on.
            raise ApiError("request.validation", status=422)
        key = (request.tenant_id, request.run_id)
        async with self._lock:
            self._forget_old_closes()
            if (request.tenant_id, request.run_id, request.box_id) in self._closed:
                # Its start was already undone: reopening would leave listeners and a token digest
                # that nothing will ever close.
                logger.warning("late open refused for a closed start")
                raise ApiError("box.start_failed", status=503)
            newest = self._newest.get(key)
            if newest is not None and (
                request.stamp < newest[0]
                or (request.stamp == newest[0] and request.box_id != newest[1])
            ):
                # An older attempt than one the run already has: made current, its close would
                # tear down the newer attempt's listeners and digest.
                logger.warning("late open refused: the run has a newer attempt")
                raise ApiError("box.start_failed", status=503)
            # oaf-runner#110: bind first, commit after. Until the new address is listening this
            # attempt changes nothing -- not the run's current attempt, not its newest stamp, not
            # the broker's routes, limits or token digests -- so a bind that fails beside a
            # healthy attempt leaves that attempt exactly as it was, and one that fails alone
            # leaves nothing to undo. No box can call before the open returns (``start_box``
            # starts the box after it), so a listener bound a moment before its routes are
            # recorded serves nobody in that moment. The lock is held throughout.
            held = self._runs.get(key, {})
            fresh = self._take_over(key, request)
            if fresh is None and request.listen_address not in held:
                try:
                    fresh = await serve_broker(
                        self.broker,
                        self.relay,
                        request.listen_address,
                        broker_port=self.broker_port,
                        relay_port=self.relay_port,
                    )
                except OSError as exc:
                    # The cause's type only: an OSError's text names the address.
                    logger.warning("run listeners failed to bind: %s", type(exc).__name__)
                    raise ApiError("platform.unavailable", status=503) from None
            prior = self._current.get(key)
            if prior is not None and prior != request.box_id:
                attempt = (request.tenant_id, request.run_id, request.box_id)
                self._prior[attempt] = (
                    prior,
                    self.broker.run_state(request.tenant_id, request.run_id),
                    (request.token_length, request.token_sha256),
                )
            try:
                self.broker.open_run(
                    request.tenant_id,
                    request.run_id,
                    request.routes,
                    request.credential_free,
                    token_digest=(request.token_length, request.token_sha256),
                    injected_digests=[
                        (length, digest) for length, digest in request.injected_digests
                    ],
                    model_limits=request.model_limits(),
                    mcp_servers=request.mcp_servers,
                    mcp_tools=request.mcp_tools,
                    credential_free_hosts=request.credential_free_hosts,
                    web_access=request.web_access,
                    fencing=request.fencing,
                )
            except BaseException:
                # The broker refused the run's state before changing any of it: the listener this
                # attempt bound goes again, and nothing of the attempt is left.
                self._prior.pop((request.tenant_id, request.run_id, request.box_id), None)
                if fresh is not None:
                    await _close(fresh)
                raise
            self._note_newest(key, request.stamp, request.box_id)
            self._current[key] = request.box_id
            # A retried open, or a new attempt given the address again, finds it already
            # listening: the listener there is now this attempt's.
            if fresh is not None:
                self._runs.setdefault(key, {})[request.listen_address] = fresh
            self._owners.setdefault(key, {})[request.listen_address] = request.box_id
            self._stamps[request.listen_address] = request.stamp

    def _take_over(self, key: tuple[str, str], request: OpenRun) -> BrokerListeners | None:
        """The listeners another run left on ``request.listen_address``, now this open's
        (oaf-runner#37); ``None`` when no other run holds it. They serve any run (the token says
        which), so they are kept rather than closed and bound again. The run that held them loses
        the address, and is ended here when it was its last one: no box can reach it any more."""
        address = request.listen_address
        holder = next((k for k, held in self._runs.items() if k != key and address in held), None)
        if holder is None:
            return None
        if request.stamp <= self._stamps[address]:
            logger.warning("late open refused: its address is a newer run's")
            raise ApiError("box.start_failed", status=503)
        logger.warning("run listeners taken over: their run's network is gone")
        listeners = self._runs[holder].pop(address)
        self._owners[holder].pop(address, None)
        if not self._runs[holder]:
            self._end(holder)
        return listeners

    def _end(self, key: tuple[str, str]) -> list[BrokerListeners]:
        """Forget the run here and on the broker; the listeners it still had, for the caller to
        close."""
        ended = list(self._runs.pop(key, {}).values())
        self._owners.pop(key, None)
        self._current.pop(key, None)
        for attempt in [a for a in self._prior if a[:2] == key]:
            del self._prior[attempt]
        self.broker.close_run(*key)
        return ended

    async def begin_input(self, request: BeginInput) -> bool:
        """oaf-runner#94: M9's word that the run started its next input, for the run's current
        attempt only (a stale attempt's word changes nothing). ``True`` when applied."""
        async with self._lock:
            if self._current.get((request.tenant_id, request.run_id)) != request.box_id:
                logger.warning("begin_input for an attempt that is not the run's current one")
                return False
            return self.broker.begin_input(
                request.tenant_id, request.run_id, request.input_seq, request.model_calls_used
            )

    async def close(
        self,
        tenant_id: str,
        run_id: str,
        box_id: str,
        stamp: int = 0,
        *,
        failed_start: bool = False,
    ) -> None:
        async with self._lock:
            self._forget_old_closes()
            self._remember_closed(tenant_id, run_id, box_id)
            key = (tenant_id, run_id)
            newest = self._newest.get(key)
            if newest is None or stamp > newest[0]:
                # A close from an attempt newer than any open seen (its open never landed): older
                # opens arriving after it are refused as well.
                self._note_newest(key, stamp, box_id)
            current = self._current.get(key)
            prior = self._prior.pop((tenant_id, run_id, box_id), None)
            # An attempt closing is nobody's earlier attempt any more: one that superseded it now
            # falls back to what it had superseded (A live, B opens, C opens, B closes: C's earlier
            # attempt is A again, with A's state), or to nothing if it had superseded nothing.
            for attempt in [
                a for a, entry in self._prior.items() if a[:2] == key and entry[0] == box_id
            ]:
                if prior is not None and prior[0] != attempt[2]:
                    # The earlier attempt and its state; the digest stays the superseding one's.
                    self._prior[attempt] = (prior[0], prior[1], self._prior[attempt][2])
                else:
                    del self._prior[attempt]
            owners = self._owners.get(key, {})
            if (
                failed_start
                and current == box_id
                and prior is not None
                and prior[0] in owners.values()
            ):
                # oaf-runner#110: a replacement that failed to start. The attempt it superseded
                # still listens here, so the run is given back to it, exactly as it left it.
                logger.warning("failed replacement closed: the run goes back to its live attempt")
                mine = [a for a, owner in owners.items() if owner == box_id]
                ended = [self._runs[key].pop(a) for a in mine]
                for address in mine:
                    del owners[address]
                self._current[key] = prior[0]
                if prior[1] is not None:
                    self.broker.restore_run_state(
                        tenant_id, run_id, prior[1], drop_tokens=[prior[2]]
                    )
            elif current is not None and current != box_id:
                # Stale: a newer attempt holds the run. End only what this attempt opened.
                logger.warning("stale close: the run has a newer attempt")
                owners = self._owners.get(key, {})
                mine = [a for a, owner in owners.items() if owner == box_id]
                ended = [self._runs[key].pop(a) for a in mine]
                for address in mine:
                    del owners[address]
            else:
                ended = self._end(key)
        for listeners in ended:
            await _close(listeners)

    def _remember_closed(self, tenant_id: str, run_id: str, box_id: str) -> None:
        """A closed or replaced attempt: an open from it is refused from now on (for the TTL)."""
        self._closed.pop((tenant_id, run_id, box_id), None)  # re-inserted at the newest end
        self._closed[(tenant_id, run_id, box_id)] = self.clock()
        while len(self._closed) > _CLOSED_ATTEMPTS_MAX:
            del self._closed[next(iter(self._closed))]

    def _note_newest(self, key: tuple[str, str], stamp: int, box_id: str) -> None:
        self._newest.pop(key, None)  # re-inserted at the newest end
        self._newest[key] = (stamp, box_id, self.clock())
        while len(self._newest) > _CLOSED_ATTEMPTS_MAX:
            del self._newest[next(iter(self._newest))]

    def _forget_old_closes(self) -> None:
        # Insertion order is the order of the last change, so the oldest are at the front. A run
        # still open keeps its newest stamp whatever its age: its current attempt needs it.
        cutoff = self.clock() - CLOSED_ATTEMPT_TTL_S
        while self._closed:
            oldest = next(iter(self._closed))
            if self._closed[oldest] >= cutoff:
                break
            del self._closed[oldest]
        for key in [k for k, (_, _, at) in self._newest.items() if at < cutoff]:
            if key not in self._current:
                del self._newest[key]

    async def aclose(self) -> None:
        async with self._lock:
            runs, self._runs = self._runs, {}
            self._owners, self._current = {}, {}
        for held in runs.values():
            for listeners in held.values():
                await _close(listeners)

    def addresses(self) -> list[str]:
        """Every address a run's listeners are bound to; for tests and counts, no tenant data."""
        return sorted(a for held in self._runs.values() for a in held)


async def _close(listeners: BrokerListeners) -> None:
    for server in (listeners.broker, listeners.relay):
        server.close()
    for server in (listeners.broker, listeners.relay):
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=_CALL_TIMEOUT_S)
        except TimeoutError:
            # A connection still open past the bound: the listening socket is closed either way,
            # so no new request reaches the run; the straggler ends with its box.
            logger.warning("run listener close timed out")


def create_control_app(listeners: RunListeners, token: SecretStr) -> FastAPI:
    """The control listener: ``uvicorn`` serves it on the broker's platform address."""
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    install_error_handler(app)
    expected = f"Service {token.get_secret_value()}".encode()

    async def authenticated(
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        presented = (authorization or "").encode()
        if not hmac.compare_digest(presented, expected):
            raise ApiError("auth.unauthenticated", status=401)

    guard = [Depends(authenticated)]

    @app.post(OPEN_PATH, dependencies=guard)
    async def open_run(request: OpenRun) -> dict[str, str]:
        await listeners.open(request)
        return {}

    @app.post(INPUT_PATH, dependencies=guard)
    async def begin_input(request: BeginInput) -> dict[str, bool]:
        return {"applied": await listeners.begin_input(request)}

    @app.post(DRAIN_PATH, dependencies=guard)
    async def drain_run(request: DrainRun) -> Drained:
        count = await listeners.broker.drain_run(request.tenant_id, request.run_id)
        return Drained(in_flight=count)

    @app.post(CLOSE_PATH, dependencies=guard)
    async def close_run(request: CloseRun) -> dict[str, str]:
        await listeners.close(
            request.tenant_id,
            request.run_id,
            request.box_id,
            request.stamp,
            failed_start=request.failed_start,
        )
        return {}

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


class HttpBrokerControl:
    """The runner's end: ``BoxService``'s ``BrokerControl`` over the control listener.

    Each call is bounded. A refusal or an unreachable broker raises, so ``start_box`` fails rather
    than starting a box the broker does not know -- a box whose every request would be refused
    ``broker.destination_not_bound`` and whose run would look like a bad credential.
    """

    requires_address = True

    def __init__(
        self,
        control_url: str,
        token: SecretStr,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        # The kernel client's limits: the broker's uvicorn closes a connection idle for 5 s, and at
        # httpx's own 5 s a call could be sent as it did and fail the box's start or stop
        # (oaf-kernel#329).
        # ``trust_env=False``: no proxy setting and no ``.netrc`` is read from the environment.
        # Every ``_post`` carries the service token in an ``Authorization`` header, so an ambient
        # ``HTTP_PROXY`` would route that credential through a host nobody chose (oaf-runner#108).
        # An injected ``transport`` already takes precedence over the environment's proxy mounts,
        # so the defect only ever existed on the ``transport=None`` path -- the one production
        # uses, and the one the suite does not exercise.
        self._http = httpx.AsyncClient(
            base_url=control_url.rstrip("/"),
            transport=transport,
            timeout=_CALL_TIMEOUT_S,
            limits=CLIENT_LIMITS,
            trust_env=False,
        )
        self._token = token

    def __repr__(self) -> str:
        return "HttpBrokerControl()"

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _post(self, path: str, body: BaseModel, timeout: float) -> httpx.Response:
        try:
            # ``timeout`` is the whole call's deadline. httpx's own timeout bounds each read, so
            # an answer trickling in a byte at a time would never trip it on its own.
            async with asyncio.timeout(timeout):
                response = await self._http.post(
                    path,
                    content=body.model_dump_json(),
                    headers={
                        "Authorization": f"Service {self._token.get_secret_value()}",
                        "Content-Type": "application/json",
                    },
                    timeout=timeout,
                )
        except TimeoutError:
            raise BrokerControlFailed(f"{path}: deadline") from None
        except httpx.HTTPError as exc:
            raise BrokerControlFailed(f"{path}: {type(exc).__name__}") from None
        if response.status_code >= 400:
            # The status only: the body is the broker's.
            raise BrokerControlFailed(f"{path}: {response.status_code}")
        return response

    async def open_run(
        self,
        tenant_id: str,
        run_id: str,
        routes: Sequence[RouteBinding],
        listen_address: str,
        broker_token: SecretStr,
        *,
        box_id: str,
        stamp: int,
        injected_digests: Sequence[tuple[int, str]] = (),
        model_limits: ModelLimits | None = None,
        credential_free: Sequence[str] = (),
        mcp_servers: Sequence[str] = (),
        mcp_tools: Sequence[str] = (),
        credential_free_hosts: Sequence[str] = (),
        web_access: WebAccessMode = "listed_only",
        fencing: int | None = None,
    ) -> None:
        length, digest = token_digest_of(broker_token.get_secret_value())
        try:
            await self._post(
                OPEN_PATH,
                OpenRun(
                    tenant_id=tenant_id,
                    run_id=run_id,
                    box_id=box_id,
                    stamp=stamp,
                    routes=list(routes),
                    listen_address=listen_address,
                    token_length=length,
                    token_sha256=digest,
                    injected_digests=list(injected_digests),
                    max_steps=model_limits.max_steps if model_limits else None,
                    pinned_models=sorted(model_limits.models) if model_limits else None,
                    any_model=model_limits.any_model if model_limits else False,
                    model_calls_used=model_limits.model_calls_used if model_limits else None,
                    max_spend=model_limits.max_spend if model_limits else None,
                    input_seq=(model_limits.input_seq or None) if model_limits else None,
                    credential_free=list(credential_free),
                    mcp_servers=list(mcp_servers),
                    mcp_tools=list(mcp_tools),
                    credential_free_hosts=list(credential_free_hosts),
                    web_access=web_access,
                    fencing=fencing,
                ),
                _CALL_TIMEOUT_S,
            )
        except BrokerControlFailed as failed:
            logger.warning("broker control failed: %s", failed)
            raise ApiError("box.start_failed", status=503) from None

    async def begin_input(
        self, tenant_id: str, run_id: str, *, box_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        """oaf-runner#94: tell the broker the run started ``input_seq``. Raises
        ``BrokerControlFailed`` when the broker refused, could not be reached, or did not apply it
        (another attempt is current, or it holds no such run): M9 then hears a failure, logs it and
        retries once, rather than believing the broker holds a count it does not."""
        response = await self._post(
            INPUT_PATH,
            BeginInput(
                tenant_id=tenant_id,
                run_id=run_id,
                box_id=box_id,
                input_seq=input_seq,
                model_calls_used=model_calls_used,
            ),
            _CALL_TIMEOUT_S,
        )
        try:
            applied = response.json().get("applied") is True
        except ValueError:
            applied = False
        if not applied:
            raise BrokerControlFailed(f"{INPUT_PATH}: not applied")

    async def drain(self, tenant_id: str, run_id: str) -> None:
        await self._post(
            DRAIN_PATH,
            DrainRun(tenant_id=tenant_id, run_id=run_id),
            DRAIN_TIMEOUT_S + USAGE_WRITE_BOUND_S + _DRAIN_MARGIN_S,
        )

    async def close_run(
        self, tenant_id: str, run_id: str, *, box_id: str, stamp: int, failed_start: bool = False
    ) -> None:
        await self._post(
            CLOSE_PATH,
            CloseRun(
                tenant_id=tenant_id,
                run_id=run_id,
                box_id=box_id,
                stamp=stamp,
                failed_start=failed_start,
            ),
            _CALL_TIMEOUT_S,
        )
