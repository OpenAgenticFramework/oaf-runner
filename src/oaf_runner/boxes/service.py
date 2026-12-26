# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 section 2 on a local backend: start, stop, attach and get a box, and the runner labels.

The order in ``start_box`` is the whole of ruling R1 and it is not interchangeable:

1. refuse everything refusable **before** anything exists -- credential kind, the credential's own
   run, kind, image, limits, fencing -- so a refused start leaves no network, no container and no
   token;
2. create the per-run network, with the broker attached;
3. ask M1 for the run's broker token;
4. **open the run on the broker** (G7): its route bindings and the token's digest, and the
   broker's listeners on its address on this network -- before any box exists that could call;
5. start the box, which is the first moment the box has an address;
6. **bind** the token to that address through M1, and record the box, so a death from here on is
   heard;
7. write the box's files (run token, fencing, ``spec.json``) -- last, because the engine in the
   box waits for them before it does anything (G9), so it cannot reach the broker before the
   binding exists.

The token is issued before the box because the box needs it in its environment, and bound after
because the address does not exist until then. Between 3 and 6 the token is live and unbound, which
is exactly the state ADR 0019 rule 2 makes useless: the broker refuses a token with no recorded
binding, so a box that calls in that window is refused rather than served -- and the box does not
call in that window, because its files are not there yet. If anything from 2 to 7 fails,
everything made so far is destroyed, the run closed on the broker and the token revoked, and the
caller gets ``box.start_failed`` -- never a half-started run. That includes a start that is
**cancelled** (M9's call timed out, the process is shutting down): ``asyncio.CancelledError`` is not
an ``Exception``, so the cleanup catches ``BaseException`` and runs shielded, and a second cancel
cannot cut it short. The revoke is M1's, by run: beside another start or a live box of the same run
it would take that box's token too, so there it is skipped, and the failed attempt's own token --
unbound, or bound to the box just destroyed -- goes with the surviving box's ``stop_box`` or the
run's end (oaf-runner#110).

**An issue whose answer was lost** may still mint a token at M1 after the cleanup revoked the run's
tokens. The cleanup revokes once at once and once more after ``LATE_REVOKE_SECONDS``, unless by
then the run has a start in progress or a live box -- whose own token that second revoke would
take. A token minted that late is one nobody received; the run's next ``stop_box`` revokes it too.
At shutdown a waiting late revoke runs at once (``aclose``), never dropped. After a **crash** it is
lost with the process, and no credential is left to revoke it with (``oaf_runner.sweeper`` says
why the restart reconciliation cannot revoke it either): such a token is still unusable -- M1
resolves only a *bound* token, and no box ever held its value -- and M1 revokes it with the run's
next claim (A13 revokes the run's earlier credentials and broker tokens before it mints) or at run
end (M9's ``revoke_broker_tokens``), and otherwise it expires with the run credential.

``stop_box`` is M9's order (rule 5): drain the broker's in-flight calls first (at most 10 s, then
cut), then destroy the box and its network, then revoke the token, then close the run on the
broker. M9 revokes the run credential after this returns, so the drain cannot be left until
afterwards. A close the broker does not answer fails the stop and keeps the record ``stopping``,
so M9's retry closes it; a broker left uninformed would keep the run's listeners open until it
restarted.

**Every broker open and close names the start attempt** (the box id ``start_box`` minted): the
broker remembers closed attempts, so an open that was delayed past the close that undid its start
is refused instead of reopening the run's listeners and token digest.

**A run credential reaches only its own run's boxes.** The credential *kind* is not enough: two runs
of one tenant both hold ``run`` credentials, and a check on the kind alone lets run A start, stop or
read run B's box. ``start_box`` refuses a spec whose ``run_id`` is not the credential's run
(``auth.forbidden``, as M1 answers for the same mismatch), and ``stop_box`` and ``get_box`` answer
``box.not_found`` for another run's box -- the same answer as another tenant's, so neither becomes
an oracle for which box ids exist.

**Injected connections** (way 3, "enters the box"; oaf-runner#4, oaf-kernel#150). For each
connection in ``BoxSpec.injected`` the service asks ``M03.injection_for_run`` under the run's own
credential, **before anything exists**, with ``on_remote_runner`` false: this service runs local
backends only, and a spec naming a runner group or labels was already refused
(``box.injection_refused_remote``). M3 refuses a connection a tenant admin did not mark "enters
the box" (``vault.not_injectable``), one outside the run's bound connections
(``vault.not_bound_to_run``) and any remote runner (``vault.no_injection_on_remote_runner``).
start_box answers those codes unchanged and leaves no network, container or token. The secrets go
to the backend with the broker token, are written only to the box's ``/run/oaf`` tmpfs
(``injected.<connection_id>.json``, ``0400``, before ``spec.json``), are dropped in the same call
that started the box, and are never logged or put in an environment variable, a label or a
``boxes`` row. Only connections in ``injected`` are asked for: a route's connection is brokered and
never enters the box.

**The workspace snapshot** (contract M10 *Workspace*, oaf-kernel#175, oaf-runner#67).
``snapshot_workspace`` checks the caller, the box and the claim, then **quiesces the box before
anything is captured** (the backend stops every process of the box: Docker ``pause``), captures
``/w`` as a canonical archive (``oaf_runner.workspace``) and stores it with ``M18.store_file``
under the caller's run credential, owner the run. M10 gives the file no expiry: M18 takes it from
the owning run (null while the run lives, then its ``retain_until``). If the capture or the store
fails, the call that quiesced the box resumes it before answering ``box.snapshot_failed``; a box an
earlier successful snapshot quiesced stays quiesced, because M9 may already hold that snapshot. A
quiesced box takes no write (an exec into it is refused by the daemon, and its own processes are
frozen), ``attach_box`` never returns it, and its row stays ``running`` until M9's ``stop_box``.
Snapshots of one box run one at a time, so two calls cannot disagree about who quiesced it.

**A restore reads M18 every time**, never a copy of this process's: ``start_box`` with
``workspace_snapshot`` asks ``M18.get_file`` under the new claim's run credential for a ``stored``
file owned by this run (another tenant's is "not found" there) and not past its ``expires_at``,
then the bytes through ``issue_download_link``, checks the digest and the archive's shape, and only
then makes anything. Any failure is ``box.start_failed`` with nothing left behind. Both halves need
an M18 the runner can reach (``files``); without one, a snapshot is ``box.snapshot_failed`` before
the box is touched and a restore is ``box.start_failed`` before anything exists.

**A workflow box** (P4-4d, ADR 0004) takes the agent box's path and every one of its refusals: its
packages are the ones its frozen version pins and its routes the connections those tools bind, as
for an agent (oaf-box#31, ruling 6). The backend starts it as two containers
(``oaf_runner.backends.docker_workflow``). It has no ``/w`` workspace and cannot be snapshot -- a
workflow run that waits ends its box (oaf-box#31, ruling 4) -- so a workflow spec naming a workspace
or a snapshot is refused, and so is one whose limits are too small to split between its two
containers.

**A system box** (M9's knowledge ingestion run, oaf-orchestrator#6 item 5) runs no engine, no
package and holds no connection's secret, so a system spec carrying an ``engine_spec``, a package,
a minted or an injected connection is refused. It is the only kind that may name
``BoxSpec.credential_free_hosts`` (OpenAgenticFramework#379): the kernel's
``credential_free_hosts_admitted`` refuses a non-empty list on any other kind, a host that is not a
plain lowercase DNS name and a host given twice, before anything exists; the broker opens each as
``free.<host>`` with the caps of a system box's free routes (``oaf_runner.broker.core``).

**What this slice does not build, it refuses** rather than starting a box that is quietly missing
something: a kind other than ``agent``, ``diagnostic``, ``workflow`` or ``system``, and injected
connections on a service built without M3's ``injection_for_run``. A ``diagnostic`` box (M9 *The
diagnostic task*, oaf-runner#58) takes the agent box's path and every one of its refusals; it runs
no engine, so a diagnostic spec that carries an ``engine_spec`` or an injected connection is
refused too. A box started without what its spec asked for would look healthy and fail at the
first call, and the run would have no way to tell that from a bad credential.
"""

import asyncio
import inspect
import json
import logging
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol, cast

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import ReleaseGeneration
from oaf_kernel.contracts.m07_engines import get_engine_in
from oaf_kernel.contracts.m09_orchestrator import RunPins, WebAccessMode
from oaf_kernel.contracts.m10_runner import (
    ERROR_CODES,
    BackendBox,
    Box,
    BoxSpec,
    ClaimCheck,
    Limits,
    NetworkHandle,
    ResolvedBoxSpec,
    RouteBinding,
    WorkspaceSnapshot,
    credential_free_hosts_admitted,
)
from oaf_kernel.contracts.m10_runner import BoxBackend as KernelBoxBackend
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.time import utcnow
from pydantic import SecretStr

from oaf_runner.backends.docker_api import ImageUnavailable
from oaf_runner.boxes.rows import BoxRow, BoxRows
from oaf_runner.boxes.store import BoxRecord, BoxStore
from oaf_runner.broker.credential_free import FREE_ROUTE_PREFIX, free_routes_from_engine_spec
from oaf_runner.broker.mcp import (
    MCP_ROUTE_PREFIX,
    mcp_routes_from_engine_spec,
    mcp_tools_from_engine_spec,
)
from oaf_runner.broker.minted import (
    Minted,
    Minter,
    mint_for_start,
    revoke_minted_quietly,
    valid_connection_id,
)
from oaf_runner.broker.rules import secret_digests
from oaf_runner.broker.steps import ModelLimits
from oaf_runner.packages.mounts import (
    MAX_PACKAGE_BYTES,
    BoxPackages,
    PackageSource,
    RunPinsReader,
    TrustSource,
    archive_identity,
    resolve_packages,
)
from oaf_runner.workspace import (
    ARCHIVE_CONTENT_TYPE,
    ARCHIVE_NAME,
    SnapshotFiles,
    check_archive,
    digest_of,
)

__all__ = [
    "BoxObserver",
    "BoxService",
    "BrokerControl",
    "BrokerTokens",
    "Injections",
    "LocalBackend",
    "NullBrokerControl",
    "OnStarted",
]

logger = logging.getLogger("oaf_runner.boxes")

_RUN: frozenset[CredentialKind] = frozenset({"run"})
# The box kinds this service starts (oaf-runner#58): an agent's, and M9's diagnostic task's, which
# is an agent box's path with the diagnostic image, no engine spec and no injected connection.
# A workflow box (P4-4d) is an agent box's path with two containers on the backend.
_ADMITTED_KINDS = frozenset({"agent", "diagnostic", "workflow", "system"})
# ``check_runner_labels``' kinds (M10 section 2): the people and keys that build profiles and
# bindings. Never a run, a job or no credential.
_LABEL_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key", "delegation"})
_LIMIT_FIELDS = ("cpu", "memory_mb", "disk_mb", "run_time_s")
# A workspace archive's bound, from the installation's largest workspace: twice it, for the tar
# headers of many small files, plus a fixed allowance. A box with no workspace stores an empty one.
_ARCHIVE_SLACK = 16 * 1024 * 1024
# Section 2: the drain is bounded, then the call is cut and its usage written either way.
DRAIN_SECONDS = 10.0
# Ruling (oaf-runner#33): the second revoke after an issue whose answer was lost. The internal
# client gives up on a call after 30 s (the kernel's ``internal_client`` timeout); an M1 handler
# still minting at twice that is past anything this process can wait for.
LATE_REVOKE_SECONDS = 60.0
# How long shutdown waits for the late revokes it runs early and for cleanups still running.
SHUTDOWN_SECONDS = 15.0


# A connection id as it may name a file in the box's tmpfs: the kernel's ``<prefix>_<hex>`` ids
# and nothing that could leave the directory.
_INJECTABLE_ID = re.compile(r"[a-z]{2,5}_[0-9a-f]{32}")
# M3's refusals of an injection, answered unchanged (see the module docstring).
_INJECTION_REFUSALS = frozenset(
    {"vault.not_injectable", "vault.no_injection_on_remote_runner", "vault.not_bound_to_run"}
)


class Injections(Protocol):
    """M3's ``injection_for_run`` (way 3): :class:`oaf_runner.clients.RemoteInjections`."""

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue: ...


class BrokerTokens(Protocol):
    """The three M1 operations a box's life needs (``Credentials``, ruling R1).

    ``M01.Credentials``' shape, with ``ctx``: :class:`oaf_runner.clients.RemoteBrokerTokens` is
    the production one, over ``IdentityInternalV1``. The kernel's ``FakeIdentity`` raises
    ``NotImplementedError("phase 2")`` for all three, so a test supplies its own double.
    """

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr: ...

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None: ...

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None: ...


class BrokerControl(Protocol):
    """The broker's side of a run's life (G7): open it before the box exists, drain its in-flight
    calls before the box goes, close it after. :class:`oaf_runner.broker.control.HttpBrokerControl`
    is the production one.

    ``requires_address``: whether ``open_run`` needs the broker's address on the run's network,
    which is where the broker's listeners for the run bind (G11).

    ``box_id`` names the start attempt and ``stamp`` orders it (:meth:`BoxService._next_stamp`).
    The broker refuses an open older than the run's newest attempt, refuses an open of an attempt
    it already closed, and treats a close from anything but the run's current attempt as stale.
    """

    requires_address: bool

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
    ) -> None: ...

    async def drain(self, tenant_id: str, run_id: str) -> None: ...

    async def close_run(
        self, tenant_id: str, run_id: str, *, box_id: str, stamp: int, failed_start: bool = False
    ) -> None:
        """``failed_start``: the close undoes a start that failed (oaf-runner#110), so a run whose
        earlier attempt still listens goes back to it rather than closing."""
        ...

    async def begin_input(
        self, tenant_id: str, run_id: str, *, box_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        """oaf-runner#94: M9's word that the run started its next input."""
        ...


class NullBrokerControl:
    """A broker that is not there, for a box with no broker to reach (the runner check's test box
    and the isolation suite's) -- never a run's.

    It is a class and not a default of ``None`` because "there is no broker to ask" and "we forgot
    to ask the broker" have to be different things in the code that reads it. ``requires_address``
    is false, so ``start_box`` does not ask the backend where the broker is.
    """

    requires_address = False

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
        return None

    async def drain(self, tenant_id: str, run_id: str) -> None:
        return None

    async def close_run(
        self, tenant_id: str, run_id: str, *, box_id: str, stamp: int, failed_start: bool = False
    ) -> None:
        return None

    async def begin_input(
        self, tenant_id: str, run_id: str, *, box_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        return None


# What the backend calls once the box is running and has an address, before the box's files are
# written: the service binds the token and records the box there (steps 6 and 7 above).
OnStarted = Callable[[str, str | None], Awaitable[None]]


class BoxObserver(Protocol):
    """Told about every box ``start_box`` returns, so a box that died before its death could be
    heard is still reported (``BoxEventWatcher.observe``)."""

    async def observe(self, record: BoxRecord) -> None: ...


class LocalBackend(Protocol):
    """What ``BoxService`` needs of a ``RunnerBackend``, plus the per-run staging the contract's
    ``create_box(spec, network)`` has no parameter for (the broker token M1 issues between the
    network and the box)."""

    backend_name: KernelBoxBackend

    # The kernel contract's signature (``RunnerBackend.create_network(run_id)``). A backend that
    # also takes a keyword-only ``box_id`` gets the start attempt (``_create_network``).
    async def create_network(self, run_id: str) -> NetworkHandle: ...
    async def create_box(self, spec: ResolvedBoxSpec, network: NetworkHandle) -> BackendBox: ...
    async def destroy_box(self, box: BackendBox) -> None: ...
    async def list_boxes(self) -> list[BackendBox]: ...

    def stage_run(
        self,
        run_id: str,
        broker_token: SecretStr,
        *,
        provider_base_url: str | None = None,
        box_id: str | None = None,
        on_started: OnStarted | None = None,
        injected: dict[str, SecretValue] | None = None,
        workspace: bytes | None = None,
        minted: Sequence[Minted] = (),
        packages: BoxPackages | None = None,
    ) -> None: ...

    def drop_run(self, run_id: str) -> None: ...

    async def broker_address(self, network: NetworkHandle) -> str | None: ...

    async def abandon_run(self, run_id: str, box_id: str | None = None) -> None: ...

    async def box_running(self, ref: str) -> bool: ...

    # The workspace snapshot (oaf-runner#67). ``stage_run`` also takes ``workspace``: the archive
    # a restore unpacks into the new box before its files.
    async def box_quiesced(self, ref: str) -> bool: ...

    async def quiesce_box(self, ref: str) -> None: ...

    async def resume_box(self, ref: str) -> None: ...

    async def capture_workspace(self, box: BackendBox, limit: int) -> bytes: ...


def _error(code: str, **details: object) -> ApiError:
    return ApiError(code, status=ERROR_CODES[code], details=dict(details))


def _require(ctx: TenantContext, kinds: frozenset[CredentialKind]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _own_run(ctx: TenantContext) -> str | None:
    """The run a run credential is for, or None for any other credential.

    A run credential's actor is the run (M01: ``Actor(kind="run", id=<run id>)``); a credential
    of kind ``run`` whose actor is anything else names no run and so reaches none.
    """
    if ctx.credential != "run":
        return None
    if ctx.actor.kind != "run":
        return ""
    return ctx.actor.id


def _require_own_run(ctx: TenantContext, run_id: str) -> None:
    if _own_run(ctx) != run_id:
        raise ApiError("auth.forbidden", status=403)


def provider_base_url(broker_url: str, routes: list[RouteBinding]) -> str | None:
    """The base URL of the run's provider route under the broker, or None if it has none.

    The **first** provider route, because the box is given one provider base URL and a run in this
    slice has one model route. A run with two would need the box to be told both, which is a shape
    question for the box's own contract and not something to guess here.
    """
    for binding in routes:
        if binding.provider_id is not None:
            return f"{broker_url.rstrip('/')}/c/{binding.route}"
    return None


#: The box kinds that run an engine, whose image comes from a release generation's descriptors.
#: Only these: a generation's ``engine_descriptors`` list engines (today ``minimal`` and
#: ``engine_a.*``, which oaf-orchestrator starts as ``agent`` boxes), and nothing else. The
#: workflow and diagnostic images and the ``system`` box (box-ingestion, though it shares the
#: engines version) are release pieces named by the release list, in no generation's descriptors
#: (M09 *Amendments (2026-12-09, OpenAgenticFramework#33)* point 3), so they keep that list.
ENGINE_BOX_KINDS = frozenset({"agent", "engine_a"})


class _OnceRunPins:
    """A run's pins read at most once, for one ``start_box``."""

    def __init__(self, reader: RunPinsReader) -> None:
        self._reader = reader
        self._pins: RunPins | None = None

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        if self._pins is None:
            self._pins = await self._reader.get_run_pins(ctx, run_id)
        return self._pins


class GenerationReader(Protocol):
    """M05's ``get_release_generation`` under the run's credential (``ToolsInternalV1``)."""

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration: ...


class BoxService:
    """M10's boxes on one local backend."""

    def __init__(
        self,
        backend: LocalBackend,
        *,
        tokens: BrokerTokens,
        allowed_images: frozenset[str] | set[str],
        maximum_limits: Limits,
        box_broker_url: str,
        store: BoxStore | None = None,
        broker: BrokerControl | None = None,
        observer: BoxObserver | None = None,
        late_revoke_s: float = LATE_REVOKE_SECONDS,
        rows: BoxRows | None = None,
        runner_labels: frozenset[str] = frozenset(),
        injections: Injections | None = None,
        files: SnapshotFiles | None = None,
        claim_check: ClaimCheck | None = None,
        minter: Minter | None = None,
        run_pins: RunPinsReader | None = None,
        package_source: PackageSource | None = None,
        trust: TrustSource | None = None,
        max_package_bytes: int = MAX_PACKAGE_BYTES,
        generations: GenerationReader | None = None,
    ) -> None:
        self.backend = backend
        self.tokens = tokens
        self.allowed_images = frozenset(allowed_images)
        self.maximum_limits = maximum_limits
        self.box_broker_url = box_broker_url
        self.store = store if store is not None else BoxStore()
        self.broker: BrokerControl = broker if broker is not None else NullBrokerControl()
        self.observer = observer
        self.late_revoke_s = late_revoke_s
        # ``m10_runner.boxes`` (``0003_boxes``), on the call's own scoped transaction. None only
        # where there is no database (unit tests of the start order); then the store and the
        # daemon are the whole record, as before the table existed.
        self.rows = rows
        # Box ids whose container ``stop_box`` removed and whose row may not say so: the sweeper
        # writes each under its own login and drops it from here (``BoxSweeper.unwritten``).
        self.unwritten: set[str] = set()
        # The labels this runner carries (``check_runner_labels``): the platform runner's.
        self.runner_labels = frozenset(runner_labels)
        # M3's ``injection_for_run``; None refuses every spec that names injected connections.
        self.injections = injections
        # M18 for the workspace snapshot; None answers every snapshot ``box.snapshot_failed`` and
        # refuses every restore (see the module docstring).
        self.files = files
        # M9's ``claim_is_current``: a snapshot under a claim M9 has moved past is refused.
        self.claim_check = claim_check
        # P3-2e. M3's ``mint_for_run`` and ``revoke_minted``; None refuses every spec naming a
        # minted connection (``box.start_failed``), as the kernel fake does.
        self.minter = minter
        # M9's ``get_run_pins``, M5's package mounts with M18's objects, and M5's trust policy;
        # without all three every spec naming packages is ``box.package_unavailable``.
        self.run_pins = run_pins
        self.package_source = package_source
        self.trust = trust
        # The archive identity check before mounting (oaf-kernel#185 review): the kernel's digest
        # over the extracted tree. Replaced only by tests whose archives are not real packages.
        self.package_identity = archive_identity
        self.max_package_bytes = max_package_bytes
        # M5's ``get_release_generation`` (M10 *Amendments (2026-12-09, OpenAgenticFramework#34)*):
        # an engine box of a run with a generation is admitted by that generation alone. Without
        # it such a box is refused, never admitted by the release list instead.
        self.generations = generations
        # One snapshot of a box at a time (see the module docstring), by box id, for the box's
        # life: dropped when the box is gone, never while a call may be waiting on it.
        self._snapshotting: dict[str, asyncio.Lock] = {}
        # Starts in progress, by (tenant, run): the late revoke must not take a retry's token.
        self._starting: dict[tuple[str, str], set[str]] = {}
        # Start attempts that failed and are being undone, by (tenant, run, box id): still in
        # ``_starting`` until their cleanup ends, but never going to use their token.
        self._unwinding: set[tuple[str, str, str]] = set()
        # Each run's broker-token lock and how many hold or wait for it (``_token_lock``).
        self._token_locks: dict[tuple[str, str], list[Any]] = {}
        # Cleanup and late revokes running past their caller; held so none is collected mid-way.
        self._background: set[asyncio.Task[None]] = set()
        # Set at shutdown: every late revoke still waiting runs now instead of being dropped.
        self._flush = asyncio.Event()
        self._last_stamp = 0
        # No reporter here on purpose: nothing in this class reports a box fact to M9. A box's
        # death is a Docker event, and ``BoxEventWatcher`` is what hears it and reports it, so a
        # reporter held here would be a field nobody calls -- which reads as "M9 is told" to the
        # next person to open the file.

    # --- Boxes ------------------------------------------------------------------------------

    async def start_box(self, ctx: TenantContext, spec: BoxSpec) -> Box:
        _require(ctx, _RUN)
        _require_own_run(ctx, spec.run_id)
        # The run's pins are read once per start: the image check and the package mounts both
        # answer from the same read, so they cannot see two different answers.
        pins = _OnceRunPins(self.run_pins) if self.run_pins is not None else None
        await self._refuse_before_anything_exists(ctx, spec, pins)
        await self._ensure_image(spec)
        free = _free_routes(spec)
        servers = _mcp_routes(spec)
        mcp_tools = _mcp_tools(spec)
        packages = await resolve_packages(
            ctx,
            spec.run_id,
            spec.packages,
            run_pins=pins,
            source=self.package_source,
            trust=self.trust,
            max_bytes=self.max_package_bytes,
            identity=self.package_identity,
        )
        workspace = await self._restorable(ctx, spec)
        injected = await self._injected_secrets(ctx, spec)
        resolved = ResolvedBoxSpec.resolve(spec, self.maximum_limits)
        # Last before anything exists, so the fewest refusals can come after a token is minted;
        # ``mint_for_start`` revokes its own tokens when a later mint of the same start fails.
        minted = await self._mint(ctx, spec)
        box_id = new_id("box")
        stamp = self._next_stamp()
        key = (ctx.tenant_id, spec.run_id)
        self._starting.setdefault(key, set()).add(box_id)
        extras = _Extras(injected, workspace, minted, packages, free, servers, mcp_tools)
        try:
            return await self._start(ctx, spec, resolved, box_id, stamp, extras)
        except BaseException:
            # oaf-kernel#168: a failed start revokes exactly the tokens it minted, never another
            # start's -- the run's live box keeps its own. Shielded, as the rest of the cleanup.
            await self._shielded(revoke_minted_quietly(ctx, self.minter, minted))
            raise
        finally:
            injected.clear()  # the secrets leave this process's hands with the start
            minted.clear()
            attempts = self._starting[key]
            attempts.discard(box_id)
            if not attempts:
                del self._starting[key]
            self._unwinding.discard((ctx.tenant_id, spec.run_id, box_id))

    async def _create_network(self, run_id: str, box_id: str) -> NetworkHandle:
        """The backend's ``create_network``, given the start attempt when it takes one.

        The kernel's ``RunnerBackend`` contract declares ``create_network(run_id)`` only, and a
        backend written to it must keep working: the attempt goes as a keyword-only ``box_id``,
        and only to a backend whose ``create_network`` names that keyword (the Docker backend
        does, and labels the network with it). Without it, the network carries the run label
        alone, and teardown falls back to its endpoint check (oaf-runner#110).
        """
        create = self.backend.create_network
        if _takes_keyword(create, "box_id"):
            return cast(NetworkHandle, await cast(Any, create)(run_id, box_id=box_id))
        return await create(run_id)

    def _next_stamp(self) -> int:
        """The start attempt's order: strictly increasing, from ``time.monotonic_ns``.

        Only this process makes stamps and the broker only compares them with each other, so the
        clock need not be shared -- it must only never run backwards. The monotonic clock is the
        one that does not: the wall clock steps back under NTP. It also keeps counting across a
        runner restart within one boot of the host; a reboot restarts the broker too, which then
        holds no stamps to compare against.
        """
        self._last_stamp = max(time.monotonic_ns(), self._last_stamp + 1)
        return self._last_stamp

    async def _start(
        self,
        ctx: TenantContext,
        spec: BoxSpec,
        resolved: ResolvedBoxSpec,
        box_id: str,
        stamp: int,
        extras: "_Extras | None" = None,
    ) -> Box:
        extras = extras if extras is not None else _Extras()
        network: NetworkHandle | None = None
        token: SecretStr | None = None
        opened = False
        backend_box: BackendBox | None = None
        started: list[BoxRecord] = []

        async def on_started(ref: str, address: str | None) -> None:
            """Steps 6: the box is running and its files are not yet written."""
            if not address:
                # Without an address there is nothing to bind the token to, and an unbound token
                # is a box that can never call the broker. Refuse rather than return it.
                raise _error("box.start_failed")
            assert token is not None and network is not None
            await self.tokens.bind_broker_token(
                ctx, spec.run_id, BrokerBinding(box_address=address)
            )
            # Recorded before the files go in, so the watcher hears a death from here on.
            record = BoxRecord(
                box=Box(
                    id=box_id,
                    run_id=spec.run_id,
                    fencing=spec.fencing,
                    backend=self.backend.backend_name,
                    runner_id=None,  # local backend
                    status="running",
                    created_at=utcnow(),
                ),
                tenant_id=ctx.tenant_id,
                backend=BackendBox(
                    ref=ref, run_id=spec.run_id, fencing=spec.fencing, address=address
                ),
                network_id=network.network_id,
                ctx=ctx,
                attempt_stamp=stamp,
            )
            self.store.add(record)
            started.append(record)
            if self.rows is not None:
                # In the call's transaction: committed with the start, rolled back with a start
                # that fails after this point, so a row never outlives a box that never ran.
                await self.rows.insert(
                    ctx.tenant_id,
                    record.box,
                    record.backend,
                    network_id=network.network_id,
                    image=spec.image,
                    limits=resolved.limits,
                )

        issue_unknown = False
        try:
            # Inside the cleanup: a create whose answer is lost to a cancel may still have made the
            # network, and ``abandon_run`` finds it by its run label.
            # Labelled with this attempt, so its teardown takes this network and no other
            # attempt's (oaf-runner#110).
            network = await self._create_network(spec.run_id, box_id)
            try:
                # Under the run's token lock: never while another attempt's run-wide revoke is in
                # flight, which would take this token the moment M1 applied it (review round 1).
                async with self._token_lock(ctx.tenant_id, spec.run_id):
                    token = await self.tokens.issue_broker_token(ctx, spec.run_id)
            except ApiError as refused:
                # A 5xx is an answer that may have come after M1 minted the token; a 4xx is a
                # refusal, and no token exists.
                issue_unknown = refused.status >= 500
                raise
            except Exception:
                # Lost on the way back (a timeout, a dropped connection): M1 may have minted it.
                issue_unknown = True
                raise
            # Marked before the call, not after: a lost answer from a broker that did open the run
            # must still be closed, and closing a run the broker never opened changes nothing.
            opened = True
            await self._open_on_broker(ctx, spec, network, token, box_id, stamp, extras)
            self.backend.stage_run(
                spec.run_id,
                token,
                provider_base_url=provider_base_url(self.box_broker_url, list(spec.routes)),
                box_id=box_id,
                on_started=on_started,
                **extras.staged(),
            )
            backend_box = await self.backend.create_box(resolved, network)
            if not started:
                # A backend that never called back has bound nothing: the box can never call the
                # broker, so it is not returned as started.
                raise _error("box.start_failed")
        except BaseException:
            # BaseException, not Exception: a cancelled start (``asyncio.CancelledError``) must
            # still destroy the box, revoke the token and close the run. Shielded, so a second
            # cancel while the cleanup runs cannot cut it short either.
            for record in started:
                # Torn down by us, not dead: the watcher must not report this box to M9.
                record.with_status("gone")
            # From here this attempt will never use its token: another failing start of the run
            # must not count it as a reason to skip the run-wide revoke (``_run_busy``).
            self._unwinding.add((ctx.tenant_id, spec.run_id, box_id))
            await self._shielded(
                self._unwind(
                    ctx,
                    spec.run_id,
                    backend_box,
                    token is not None or issue_unknown,
                    opened,
                    box_id=box_id,
                    stamp=stamp,
                    issue_unknown=issue_unknown,
                )
            )
            raise
        finally:
            # The token leaves this process either way: it is in the box's environment now, and
            # nothing here needs it again.
            self.backend.drop_run(spec.run_id)

        (record,) = started
        record.backend = backend_box
        if self.observer is not None:
            await self._quietly("observe", self.observer.observe(record))
        return record.box

    async def _open_on_broker(
        self,
        ctx: TenantContext,
        spec: BoxSpec,
        network: NetworkHandle,
        token: SecretStr,
        box_id: str,
        stamp: int,
        extras: "_Extras",
    ) -> None:
        """Step 4: the run's routes and token digest, and the broker listening on this network.
        With them, digests of every injected secret (way 3) and every minted token (way 2), never
        the values, so the broker keeps a box from carrying one into a usage row; and the run's
        credential-free routes (P3-2e)."""
        digests: set[tuple[int, str]] = set()
        for value in extras.injected.values():
            for secret in value.fields.values():
                digests.update(secret_digests(secret.get_secret_value()))
        for minted in extras.minted:
            digests.update(secret_digests(minted.value.get_secret_value()))
        address = ""
        if self.broker.requires_address:
            found = await self.backend.broker_address(network)
            if not found:
                # The broker is not on the network it was attached to: a box started now would
                # have no peer to call.
                raise _error("box.start_failed")
            address = found
        # oaf-runner#64: the run's pinned models and max_steps, from the engine spec M9 built
        # (never from the box), so the broker holds them whatever runs in the box.
        limits = _model_limits(spec)
        await self.broker.open_run(
            ctx.tenant_id,
            spec.run_id,
            list(spec.routes),
            address,
            token,
            box_id=box_id,
            stamp=stamp,
            injected_digests=sorted(digests),
            model_limits=limits,
            credential_free=list(extras.free),
            mcp_servers=list(extras.mcp),
            mcp_tools=list(extras.mcp_tools),
            # OpenAgenticFramework#379: a system box's hosts, admitted before anything existed.
            credential_free_hosts=list(spec.credential_free_hosts),
            # OpenAgenticFramework#55: the run's mode as M9 froze it (absent: today's), and the
            # fencing the broker asks M9 about a new site with.
            web_access=spec.web_access or "listed_only",
            fencing=spec.fencing,
        )

    async def _image_admitted(
        self, ctx: TenantContext, spec: BoxSpec, run_pins: RunPinsReader | None
    ) -> bool:
        """Whether ``spec.image`` may start (M10 *Amendments (2026-12-09,
        OpenAgenticFramework#34)*).

        An engine box of a run that records a release generation is admitted exactly when that
        generation's descriptors give the box's engine that digest. The box's engine is the
        ``<engine_id>@<version>`` key the run's pins record for the image. The release list
        does not admit such a box on its own, and another generation naming the image does not
        either: a run starts only an image its pins were resolved against.

        Everything else keeps the release list: the workflow, diagnostic and system images (in no
        generation), and an engine box of a run with no generation, which is every run an
        orchestrator from before the generation records. That is the safe path while the api has
        no generation yet: the run's pins carry none, and nothing changes.
        """
        if spec.kind not in ENGINE_BOX_KINDS or run_pins is None:
            return spec.image in self.allowed_images
        pins = await run_pins.get_run_pins(ctx, spec.run_id)
        if pins.release_generation is None:
            return spec.image in self.allowed_images
        if self.generations is None:
            return False
        generation = await self.generations.get_release_generation(ctx, pins.release_generation)
        for box, digest in pins.image_versions.items():
            engine_id, at, version = box.rpartition("@")
            if digest != spec.image or not at or not engine_id:
                continue
            try:
                descriptor = get_engine_in(generation.engine_descriptors, engine_id, version)
            except ApiError:
                continue
            if descriptor.image_digest == spec.image:
                return True
        return False

    async def _ensure_image(self, spec: BoxSpec) -> None:
        """The admitted image on the host, pulled by its digest if the host lost it, before
        anything exists. A backend with no image store of its own (the fakes) has nothing to pull.
        One that cannot fetch it refuses ``box.start_failed`` with ``reason: image_unavailable``
        and the image, so the run's end names what the host could not fetch."""
        ensure = getattr(self.backend, "ensure_image", None)
        if ensure is None:
            return
        try:
            await ensure(spec.image)
        except ImageUnavailable as exc:
            raise _error("box.start_failed", reason="image_unavailable", image=exc.image) from None

    async def _refuse_before_anything_exists(
        self, ctx: TenantContext, spec: BoxSpec, run_pins: RunPinsReader | None = None
    ) -> None:
        """Every refusal that needs no network, container or token, in a fixed order.

        The order is the fake's (``FakeRunner.start_box``), so the same spec is refused for the
        same reason on either -- a backend that refused in a different order would answer a
        different code for a spec that is wrong twice, and the contract suite would then pass
        against one implementation and fail against the other.
        """
        if not await self._image_admitted(ctx, spec, run_pins):
            raise _error("box.image_not_allowed")
        for name in _LIMIT_FIELDS:
            if getattr(spec.limits, name) > getattr(self.maximum_limits, name):
                raise _error("box.limit_above_maximum", limit=name)
        # S10-3: a workspace is bounded by the installation's, and an installation that names
        # none admits none -- never an unbounded /w.
        asked, most = spec.limits.workspace_mb, self.maximum_limits.workspace_mb
        if asked is not None and (most is None or asked > most):
            raise _error("box.limit_above_maximum", limit="workspace_mb")
        if spec.injected and (spec.runner_group_id is not None or spec.runner_labels):
            raise _error("box.injection_refused_remote")
        if spec.kind not in _ADMITTED_KINDS:
            # Not built in this slice. Refused, not half-done: see the module docstring.
            raise _error("box.start_failed")
        if spec.kind == "workflow" and (
            spec.limits.workspace_mb is not None
            or spec.workspace_snapshot is not None
            or not _splittable(spec.limits)
        ):
            # P4-4d: no workspace, no snapshot, and limits each container can have a share of.
            raise _error("box.start_failed")
        if spec.kind == "system" and (
            spec.engine_spec is not None
            or spec.minted
            or spec.packages
            or spec.injected
            or any(r.connection_id is not None for r in spec.routes)
        ):
            # M9's system box (a knowledge ingestion run) runs no engine and no package and holds
            # no connection's secret: it reads its input with ``getRun`` on its own run. Its one
            # kind of bound route is a provider's (the embedding model, oaf-runner#87).
            raise _error("box.start_failed")
        if spec.kind == "diagnostic" and (spec.minted or spec.packages):
            # M9's diagnostic box runs no agent: it has no tool to hold a token or run a package.
            raise _error("box.start_failed")
        if not all(valid_connection_id(c.connection_id) for c in spec.minted):
            raise _error("box.start_failed")
        if _delivered_twice(spec):
            # Credential order (design 6.3): one connection, one way -- brokered if it can be,
            # else minted, else injected. A connection named twice is a spec M9 did not build.
            raise _error("box.start_failed")
        if any(b.route.startswith(FREE_ROUTE_PREFIX) for b in spec.routes):
            # ``free.<host>`` names a credential-free route; a binding may not take one.
            raise _error("box.start_failed")
        _free_routes(spec)  # a host that is not a plain DNS name refuses the spec here
        if any(b.route.startswith(MCP_ROUTE_PREFIX) for b in spec.routes):
            # oaf-runner#77: ``mcps_<id>`` names a pinned MCP server's route; a binding may not
            # take one, so no caller can point that name at a provider or a connection.
            raise _error("box.start_failed")
        _mcp_tools(spec)  # a pinned ``mcps_`` tool id that names no server refuses it here
        if spec.engine_spec is None and spec.kind not in ("diagnostic", "system"):
            if any(r.provider_id is not None for r in spec.routes):
                # oaf-runner#64 round 1, fail closed: a provider route needs model limits, and
                # without an engine spec (or the diagnostic or system box's own) there are none.
                raise _error("box.start_failed")
        if spec.kind == "diagnostic" and (spec.engine_spec is not None or spec.injected):
            # M9's diagnostic box runs no engine and reads its script with ``getRun``; one asking
            # for an engine spec or a secret in the box is not the box the contract describes.
            raise _error("box.start_failed")
        if spec.injected and (
            self.injections is None
            or not all(_INJECTABLE_ID.fullmatch(c.connection_id) for c in spec.injected)
        ):
            raise _error("box.start_failed")
        if spec.fencing < await self._highest_fencing(ctx, spec.run_id):
            raise _error("box.stale_fencing")
        if spec.engine_spec is not None and spec.model_calls_used is None:
            # oaf-kernel#179, fail closed: with no count of the run's earlier model calls the
            # broker would start its step count at zero and give a restarted run its steps back.
            # After the fencing check, as the fake orders it.
            raise _error("box.start_failed")
        if spec.input_seq is not None and spec.engine_spec is None:
            # oaf-runner#94: a per-input count is an engine box's; beside the count, as the fake.
            raise _error("box.start_failed")
        if not credential_free_hosts_admitted(spec.kind, spec.credential_free_hosts):
            # OpenAgenticFramework#379: only a system box names credential-free hosts, each a
            # plain lowercase DNS name, none twice. Beside the engine count, as the fake orders it.
            raise _error("box.start_failed")

    def _archive_limit(self) -> int:
        most = self.maximum_limits.workspace_mb or 0
        return 2 * most * 1024 * 1024 + _ARCHIVE_SLACK

    async def _restorable(self, ctx: TenantContext, spec: BoxSpec) -> bytes | None:
        """The archive a resumed run's box starts with, read from M18 now, or None for a fresh
        workspace (see the module docstring). Before anything exists; every refusal is
        ``box.start_failed``, and only the code or the exception type is logged."""
        wanted = spec.workspace_snapshot
        if wanted is None:
            return None
        if self.files is None:
            raise _error("box.start_failed")
        limit = self._archive_limit()
        try:
            meta = await self.files.get_file(ctx, wanted.file_id)
            if (
                meta.owner != OwnerRef(kind="run", id=spec.run_id)
                or meta.state != "stored"
                or (meta.expires_at is not None and meta.expires_at <= utcnow())
                or meta.size > limit
            ):
                logger.info("start_box snapshot refused: not this run's live file")
                raise _error("box.start_failed")
            link = await self.files.issue_download_link(ctx, wanted.file_id)
            data = await self.files.fetch(link, limit)
        except ApiError as refused:
            logger.info("start_box snapshot refused: code=%s", refused.code)
            raise _error("box.start_failed") from None
        except Exception as exc:
            logger.info("start_box snapshot failed: cause=%s", type(exc).__name__)
            raise _error("box.start_failed") from None
        if len(data) > limit or digest_of(data) != wanted.digest:
            logger.info("start_box snapshot refused: digest")
            raise _error("box.start_failed")
        try:
            has_entries = check_archive(data)
        except ValueError:
            logger.info("start_box snapshot refused: archive shape")
            raise _error("box.start_failed") from None
        if not has_entries:
            return None  # nothing to unpack: the box starts on an empty workspace
        if spec.limits.workspace_mb is None:
            # A workspace with files and a box with nowhere to put them.
            raise _error("box.start_failed")
        return data

    async def _injected_secrets(self, ctx: TenantContext, spec: BoxSpec) -> dict[str, SecretValue]:
        """Way 3: each injected connection's secret from M3, before anything exists. Only the
        connections ``injected`` names; never for a remote runner (refused above, and said so to
        M3 as well). A refusal is M3's code; a lookup that fails is ``box.start_failed``. Nothing
        about a secret is logged, only the code."""
        found: dict[str, SecretValue] = {}
        if not spec.injected:
            return found
        assert self.injections is not None  # refused above otherwise
        remote = spec.runner_group_id is not None or bool(spec.runner_labels)
        for ref in spec.injected:
            if ref.connection_id in found:
                continue
            try:
                found[ref.connection_id] = await self.injections.injection_for_run(
                    ctx, ref.connection_id, on_remote_runner=remote
                )
            except ApiError as refused:
                found.clear()
                logger.info("start_box injection refused: code=%s", refused.code)
                if refused.code in _INJECTION_REFUSALS:
                    raise ApiError(refused.code, status=refused.status) from None
                raise _error("box.start_failed") from None
            except Exception as exc:
                found.clear()
                logger.info("start_box injection failed: cause=%s", type(exc).__name__)
                raise _error("box.start_failed") from None
        return found

    async def _mint(self, ctx: TenantContext, spec: BoxSpec) -> list[Minted]:
        """Way 2: a token per minted connection from M3, at most an hour, after every other
        refusal (``oaf_runner.broker.minted``). Without M3's minter such a spec is
        ``box.start_failed``, after the package pins and the restore, as the kernel fake orders
        it."""
        if not spec.minted:
            return []
        if self.minter is None:
            raise _error("box.start_failed")
        return await mint_for_start(ctx, self.minter, spec.minted, utcnow)

    async def _highest_fencing(self, ctx: TenantContext, run_id: str) -> int:
        """The highest generation started for the run, by this process or one before it.

        The store alone forgets every generation at a restart, which would let an older claim
        start a box beside a newer one; the daemon's ``LABEL_FENCING`` on the run's boxes still
        says. Only reached by the run's own credential (``start_box`` checks it first).
        """
        highest = self.store.highest_fencing(ctx.tenant_id, run_id)
        if self.rows is not None:
            highest = max(highest, await self.rows.highest_fencing(run_id))
        for held in await self.backend.list_boxes():
            if held.run_id == run_id:
                highest = max(highest, held.fencing)
        return highest

    async def _unwind(
        self,
        ctx: TenantContext,
        run_id: str,
        backend_box: BackendBox | None,
        token_issued: bool,
        opened: bool,
        *,
        box_id: str,
        stamp: int,
        issue_unknown: bool = False,
    ) -> None:
        """Undo a failed start, in the reverse order, and let nothing stop the next step.

        Each step is tried even if an earlier one failed: the alternative is a container left
        running with a live broker token because removing the network raised first.
        """
        if backend_box is not None:
            await self._quietly("destroy_box", self.backend.destroy_box(backend_box))
        else:
            # No ``BackendBox`` came back, which ``destroy_box`` has no way to express: the
            # contract's teardown takes one. ``abandon_run`` is the backend's own method for that
            # state: it removes this start's container by its box-id label -- one the backend made
            # and could not remove itself, because the start was cancelled or the create's answer
            # was lost -- and the run's network by its run label.
            await self._quietly("abandon_run", self.backend.abandon_run(run_id, box_id))
        if token_issued:
            # M1's revoke takes the run, not the attempt: every broker token the run holds. Beside
            # another start or a live box of the same run it would take that box's token too, so
            # it is skipped there, as ``_revoke_late`` skips its own (oaf-runner#110). The token
            # left live is this attempt's own: never bound, or bound to the address of the box
            # just destroyed above, so M1 resolves it for no caller that exists. The surviving
            # box's ``stop_box``, or M9's revoke at run end, takes it with the rest.
            # The check and the revoke are one step under the run's token lock, which every issue
            # also takes: no other attempt can get its token between "the run is idle" and M1
            # applying the revoke (review round 1).
            async with self._token_lock(ctx.tenant_id, run_id):
                if self._run_busy(ctx, run_id, own=box_id):
                    logger.info("immediate revoke skipped: the run has another start or a live box")
                else:
                    await self._quietly(
                        "revoke_broker_tokens", self.tokens.revoke_broker_tokens(ctx, run_id)
                    )
        if issue_unknown:
            self._spawn(self._revoke_late(ctx, run_id, box_id))
        if opened:
            await self._quietly(
                "close_run",
                self.broker.close_run(
                    ctx.tenant_id, run_id, box_id=box_id, stamp=stamp, failed_start=True
                ),
            )

    async def _revoke_late(self, ctx: TenantContext, run_id: str, own: str) -> None:
        """The second revoke after an issue whose answer was lost: M1 may have minted the token
        after the first. Skipped if the run has a start in progress or a live box by then -- the
        revoke takes every token of the run, and theirs is one of them."""
        try:
            # The delay, or at once if the process is shutting down: never dropped.
            await asyncio.wait_for(self._flush.wait(), self.late_revoke_s)
        except TimeoutError:
            pass
        async with self._token_lock(ctx.tenant_id, run_id):
            if self._run_busy(ctx, run_id, own=own):
                logger.info("late revoke skipped: the run has a newer box")
                return
            await self._quietly(
                "late_revoke_broker_tokens", self.tokens.revoke_broker_tokens(ctx, run_id)
            )

    @asynccontextmanager
    async def _token_lock(self, tenant_id: str, run_id: str) -> AsyncIterator[None]:
        """The run's broker-token lock: an issue, and a failed start's busy check with its revoke,
        never interleave. M1's revoke takes every token of the run, so a check that found the run
        idle is only true until the next issue; holding this across check and revoke keeps it true
        until M1 has applied the revoke. One lock per run while anyone holds or waits for it, then
        dropped, so the map does not grow with every run this process has seen."""
        key = (tenant_id, run_id)
        held = self._token_locks.get(key)
        if held is None:
            held = self._token_locks[key] = [asyncio.Lock(), 0]
        held[1] += 1
        try:
            async with held[0]:
                yield
        finally:
            held[1] -= 1
            if held[1] == 0:
                del self._token_locks[key]

    def _run_busy(self, ctx: TenantContext, run_id: str, *, own: str) -> bool:
        """Whether the run has a start in progress other than ``own``, or a live box: then a
        revoke of the run's broker tokens would take a token that is not ``own``'s to give up.
        ``own`` does not count -- it is the start being undone, still registered while it
        unwinds, and its own records are already ``gone`` -- and neither does another start that
        is itself being undone: two starts failing together would otherwise each wait for the
        other and neither revoke, leaving both tokens live with no box (review round 2)."""
        others = {
            attempt
            for attempt in self._starting.get((ctx.tenant_id, run_id), set()) - {own}
            if (ctx.tenant_id, run_id, attempt) not in self._unwinding
        }
        return bool(others) or any(
            r.tenant_id == ctx.tenant_id and r.box.run_id == run_id for r in self.store.live()
        )

    def _spawn(self, coro: Coroutine[Any, Any, None]) -> asyncio.Task[None]:
        task = asyncio.ensure_future(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task

    async def _shielded(self, coro: Coroutine[Any, Any, None]) -> None:
        """Run ``coro`` to its end even if the caller is cancelled while it runs."""
        await asyncio.shield(self._spawn(coro))

    async def aclose(self) -> None:
        """At shutdown: run every late revoke still waiting **now** rather than drop it, and let a
        running cleanup finish -- bounded by ``SHUTDOWN_SECONDS``, after which what is left is
        cancelled and logged. A crash drops them anyway (the timer lives in memory only); see the
        module docstring for what bounds such a token."""
        self._flush.set()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + SHUTDOWN_SECONDS
        # Until none is left: a cleanup still running can spawn a late revoke while we wait, and a
        # snapshot taken once would miss it.
        while self._background:
            left = deadline - loop.time()
            if left <= 0:
                break
            await asyncio.wait(list(self._background), timeout=left)
        unfinished = list(self._background)
        if unfinished:
            logger.warning("shutdown cut %d box cleanup steps short", len(unfinished))
            for task in unfinished:
                task.cancel()
            await asyncio.gather(*unfinished, return_exceptions=True)

    @staticmethod
    async def _quietly(step: str, awaitable: Awaitable[None]) -> None:
        try:
            await awaitable
        except Exception as exc:  # noqa: BLE001 - the next step must still run
            # The step and the exception type only. No body, no address, no secret (rule 7).
            logger.warning("unwind step %s failed: %s", step, type(exc).__name__)

    async def stop_box(self, ctx: TenantContext, box_id: str, reason: str) -> None:
        """Drain, destroy, revoke -- M9's order (rule 5). Idempotent."""
        _require(ctx, _RUN)
        record = await self._find(ctx, box_id)
        if record.box.status == "gone":
            return
        if record.close_pending:
            # A retry after a close the broker did not answer: everything else is gone already.
            await self._close_for_stop(ctx, record)
            return
        record.with_status("stopping")
        run_id = record.box.run_id
        # Before the box goes: a drained call still needs the box's connection to answer on.
        await self._quietly("drain", self.broker.drain(ctx.tenant_id, run_id))
        destroyed = False
        try:
            try:
                await self.backend.destroy_box(record.backend)
                destroyed = True
            finally:
                # Revoked even when the teardown raised: a box or network the daemon would not
                # remove is a fault to report, and a live broker token for it is a second fault on
                # top. The error still reaches M9, which retries, and the retry finds the record
                # ``stopping``.
                try:
                    await self.tokens.revoke_broker_tokens(ctx, run_id)
                finally:
                    self.backend.drop_run(run_id)
            # Last: the run's listeners and routes go once nothing can use them.
            record.close_pending = True
            await self._close_for_stop(ctx, record)
        finally:
            # The box is gone, and nothing here can tell whether its row will say so: a step above
            # may have failed, the call's transaction may not commit, and a run credential revoked
            # while this ran (the run ended first) makes the row's update match no row, silently.
            # A retry may never come, or finds the record ``gone``. So the sweeper always checks.
            if destroyed and self.rows is not None:
                self.unwritten.add(box_id)
        # ``reason`` is M9's and is not recorded here: M10 writes no run events in this slice
        # (the outbox is the rest of P2-2), and M9 already holds the reason it gave.

    async def _close_for_stop(self, ctx: TenantContext, record: BoxRecord) -> None:
        """Close the run on the broker and only then call the box gone.

        A broker that cannot be told keeps the run's listeners open until it restarts, so a
        failure here is not swallowed: the record stays ``stopping`` with ``close_pending`` set,
        and the stop fails with ``platform.unavailable`` so M9 retries -- and the retry only
        closes, since the box, its network and its token are gone already.
        """
        try:
            await self.broker.close_run(
                ctx.tenant_id,
                record.box.run_id,
                box_id=record.box.id,
                stamp=record.attempt_stamp,
            )
        except Exception as exc:
            logger.warning("close_run failed: %s", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None
        record.close_pending = False
        record.with_status("gone")
        self._snapshotting.pop(record.box.id, None)
        if self.rows is not None:
            await self.rows.set_status(record.box.id, "gone", "stopped")

    async def get_box(self, ctx: TenantContext, box_id: str) -> Box:
        return (await self._find(ctx, box_id)).box

    # --- the workspace snapshot (oaf-runner#67) ---------------------------------------------

    async def snapshot_workspace(
        self, ctx: TenantContext, box_id: str, fencing: int
    ) -> WorkspaceSnapshot:
        """Quiesce, capture, store (see the module docstring). ``box.not_found`` for a box that is
        not the caller's run's or not ``running``; ``box.stale_fencing`` for another generation or
        a claim that is no longer current; ``box.snapshot_failed`` when it could not be saved."""
        _require(ctx, _RUN)
        record = await self._snapshottable(ctx, box_id, fencing)
        if self.files is None:
            raise _error("box.snapshot_failed")
        # One lock per box for the box's life, dropped only when the box is gone (``_forget``):
        # dropping it while a call waits on it would let the next arrival make a second lock and
        # run beside the waiter.
        lock = self._snapshotting.setdefault(box_id, asyncio.Lock())
        async with lock:
            # Asked again under the lock (review round 2): while this call waited, the box may have
            # been stopped or another worker may have claimed the run, and a snapshot then would
            # freeze a box that is no longer this claim's.
            record = await self._snapshottable(ctx, box_id, fencing)
            return await self._snapshot(ctx, record, self.files)

    async def begin_input(
        self, ctx: TenantContext, box_id: str, fencing: int, input_seq: int, model_calls_used: int
    ) -> None:
        """M10 ``begin_input`` (oaf-runner#94): M9 recorded the box's next input as the run's
        current one. Checked as a snapshot is (the caller's run's box, ``running``, this claim's
        generation and still current), then told to the broker over the control channel, which
        applies it only for a greater input or a larger count for the same one. A broker that
        cannot be told answers ``platform.unavailable``: M9 logs it and the earlier input's count
        keeps running (fewer steps, never more)."""
        _require(ctx, _RUN)
        record = await self._snapshottable(ctx, box_id, fencing)
        try:
            await self.broker.begin_input(
                ctx.tenant_id,
                record.box.run_id,
                box_id=record.box.id,
                input_seq=input_seq,
                model_calls_used=model_calls_used,
            )
        except Exception as exc:
            logger.warning("begin_input could not reach the broker: %s", type(exc).__name__)
            raise ApiError("platform.unavailable", status=503) from None

    async def _snapshottable(self, ctx: TenantContext, box_id: str, fencing: int) -> BoxRecord:
        record = await self._find(ctx, box_id)
        if record.box.status != "running":
            raise _error("box.not_found")
        if fencing != record.box.fencing or (
            self.claim_check is not None and not await self.claim_check(record.box.run_id, fencing)
        ):
            raise _error("box.stale_fencing")
        return record

    async def _snapshot(
        self, ctx: TenantContext, record: BoxRecord, files: SnapshotFiles
    ) -> WorkspaceSnapshot:
        ref = record.backend.ref
        try:
            quiesced_here = not await self.backend.box_quiesced(ref)
        except Exception as exc:
            # Nothing was asked of the box yet: there is nothing to undo.
            logger.warning("snapshot quiesce check failed: %s", type(exc).__name__)
            raise _error("box.snapshot_failed") from None
        try:
            # Inside the guarded section: a pause that errors, is cancelled or loses its answer may
            # still have frozen the box, and the resume below asks the daemon and undoes it.
            await self.backend.quiesce_box(ref)
            archive = await self.backend.capture_workspace(record.backend, self._archive_limit())
            meta = await files.store_file(
                ctx,
                OwnerRef(kind="run", id=record.box.run_id),
                ARCHIVE_NAME,
                ARCHIVE_CONTENT_TYPE,
                _one_chunk(archive),
            )
        except BaseException as exc:
            # BaseException: a cancelled snapshot must not leave the box frozen either. Resumed
            # only by the call that froze it; shielded, so a second cancel cannot cut it short.
            if quiesced_here:
                await self._shielded(self._quietly("snapshot_resume", self.backend.resume_box(ref)))
            if not isinstance(exc, Exception):
                raise
            # The step and the type only (rule 7): no path, no body, no file id.
            logger.warning("snapshot failed: %s", type(exc).__name__)
            raise _error("box.snapshot_failed") from None
        return WorkspaceSnapshot(file_id=meta.id, digest=digest_of(archive))

    # --- the sweeper's view (no credential, no tenant data) -----------------------------------

    def starting_runs(self) -> frozenset[str]:
        """The runs with a start in progress in this process: run ids only, no tenant.

        Between ``create_network`` and the box's container a start holds a network with no box
        on it, which is exactly what the sweeper removes as left over; it skips these runs.
        """
        return frozenset(run_id for _tenant, run_id in self._starting)

    async def forget_swept(self, ref: str) -> None:
        """The sweeper removed the box container ``ref``: call its record gone and close its run's
        attempt on the broker, if this process started it.

        Gone **before** anything is awaited, so the event watcher, hearing the container's
        ``destroy``, finds a box torn down on purpose and reports nothing to M9: a box swept for a
        stale claim belongs to a claim M9 has already moved past. The broker close names the
        box's own attempt and stamp, so it never closes a newer attempt of the same run. A box
        this process did not start (one left by a process before a restart) has no record, and
        no tenant to name to the broker; its broker listeners stay until a run is given their
        address (``RunListeners``, oaf-runner#37) or the broker restarts.
        """
        record = self.store.by_ref(ref)
        if record is None or record.box.status == "gone":
            return
        record.with_status("gone")
        record.close_pending = False
        self._snapshotting.pop(record.box.id, None)
        await self._quietly(
            "swept_close_run",
            self.broker.close_run(
                record.tenant_id,
                record.box.run_id,
                box_id=record.box.id,
                stamp=record.attempt_stamp,
            ),
        )

    async def _find(self, ctx: TenantContext, box_id: str) -> BoxRecord:
        """The box, if ``ctx`` may see it; ``box.not_found`` otherwise, whatever the reason.

        Another tenant's box, another run's box (for a run credential) and no box at all are one
        answer, with no details, so this is not an oracle for which ids exist.

        **After a restart** the store is empty and the ``boxes`` row is the record: its tenant wall
        chooses the row, and the run is checked here. A box with no row visible to the caller is
        ``box.not_found`` -- **never** answered from the daemon's labels, which carry no tenant
        (rule 6) and so cannot say whose a box is (oaf-runner#67 review round 1).
        """
        run = _own_run(ctx)
        record = self.store.owned(ctx.tenant_id, box_id)
        if record is not None:
            if run is not None and record.box.run_id != run:
                raise _error("box.not_found")
            return record
        if not run:
            raise _error("box.not_found")
        if self.rows is not None:
            row = await self.rows.get(box_id)
            if row is not None:
                # The wall chose the row (it is this tenant's); the run is checked here.
                if row.box.run_id != run:
                    raise _error("box.not_found")
                return self._record_from_row(ctx, row)
        # No row: never answered from the daemon. Its labels carry no tenant (rule 6), so they
        # cannot say whose a box is, and a run id in a credential is not proof of tenant
        # (oaf-runner#67 review). A box with no row is the sweeper's, not a caller's.
        raise _error("box.not_found")

    def _record_from_row(self, ctx: TenantContext, row: BoxRow) -> BoxRecord:
        """A record for a box this process did not start, from its row: no daemon is asked."""
        record = BoxRecord(
            box=row.box,
            tenant_id=ctx.tenant_id,
            backend=row.backend,
            network_id=row.network_id or "",
            ctx=ctx,
        )
        self.store.add(record)
        return record

    # --- attach (G17) and labels ----------------------------------------------------------------

    async def attach_box(self, ctx: TenantContext, run_id: str, fencing: int) -> Box | None:
        """The run's live box at ``fencing`` for a resumed worker, or None (M10 section 2, G17).

        Returned only when a box of the run was started at exactly this fencing generation, its
        record says ``running`` **and** the backend says it is running now. A box of the run at a
        lower generation is superseded: it is marked ``stopping`` (the sweeper destroys it) and
        never returned. A box at this generation that is not running any more is marked
        ``stopping`` too. A box at a **higher** generation belongs to a newer claim than the
        caller's, which is not the caller's to touch: it is left alone and the answer is None.

        Only the run's own run credential reaches its boxes: another run's, another tenant's and
        no box at all are all None, so this is not an oracle for which runs have boxes.
        """
        _require(ctx, _RUN)
        _require_own_run(ctx, run_id)
        found: dict[str, BoxRecord] = {}
        if self.rows is None:
            found = {
                r.box.id: r
                for r in self.store.live()
                if r.tenant_id == ctx.tenant_id and r.box.run_id == run_id
            }
        else:
            # The row is the state, whatever this process remembers: A86 may have marked the box
            # ``stopping`` (its tenant was suspended) while a cached record still says
            # ``running``. A cached box with no live row is not attachable at all.
            for row in await self.rows.for_run(run_id):
                cached = self.store.owned(ctx.tenant_id, row.box.id)
                if cached is None or cached.box.run_id != run_id:
                    found[row.box.id] = self._record_from_row(ctx, row)
                else:
                    cached.with_status(row.box.status)
                    found[row.box.id] = cached
        attached: BoxRecord | None = None
        for record in sorted(found.values(), key=lambda r: r.box.fencing, reverse=True):
            if record.box.status == "gone" or record.box.fencing > fencing:
                continue
            if record.box.fencing < fencing:
                await self._mark_stopping(record, "superseded")
                continue
            if attached is not None:
                # A second box at one generation (a start retried at the same claim): the one
                # already attached is the run's box, and this one is left for the sweeper.
                await self._mark_stopping(record, "superseded")
                continue
            if record.box.status == "running" and await self.backend.box_quiesced(
                record.backend.ref
            ):
                # A snapshot froze it (oaf-runner#67): never handed to a worker to carry on in,
                # and not marked either -- its row stays ``running`` until M9's ``stop_box``.
                continue
            if record.box.status == "running" and await self.backend.box_running(
                record.backend.ref
            ):
                attached = record
                continue
            await self._mark_stopping(record, "not_running")
        if attached is None:
            return None
        # The resumed worker's credential is the one a later box fact is reported under.
        attached.ctx = ctx
        return attached.box

    async def _mark_stopping(self, record: BoxRecord, reason: str) -> None:
        """Left for the sweeper (A87 leases ``stopping`` rows): no teardown here, under a call that
        is not stopping anything. A box already ``stopping`` keeps the reason it was given."""
        if record.box.status not in ("creating", "running"):
            return
        record.with_status("stopping")
        if self.rows is not None:
            await self.rows.set_status(record.box.id, "stopping", reason)

    async def check_runner_labels(self, ctx: TenantContext, labels: list[str]) -> list[str]:
        """The labels no runner visible to the caller carries; empty when all can be served.

        Phase 2 has one runner, the platform's, whose labels are ``linux``, ``docker`` and its
        architecture (``x64`` or ``arm64``); tenant and installation runners are phase 6. In the
        order asked, each once. Nothing tenant-shaped is read or returned.
        """
        _require(ctx, _LABEL_KINDS)
        return [label for label in dict.fromkeys(labels) if label not in self.runner_labels]


@dataclass
class _Extras:
    """What one start carries besides the spec: the injected secrets (way 3), a restored
    workspace, the minted tokens (way 2), the package mounts and trust root, and the run's
    credential-free route names. Dropped with the start."""

    injected: dict[str, SecretValue] = field(default_factory=dict, repr=False)
    workspace: bytes | None = field(default=None, repr=False)
    minted: list[Minted] = field(default_factory=list, repr=False)
    packages: BoxPackages | None = field(default=None, repr=False)
    free: list[str] = field(default_factory=list)
    mcp: list[str] = field(default_factory=list)
    mcp_tools: list[str] = field(default_factory=list)

    def staged(self) -> dict[str, Any]:
        """``stage_run``'s optional arguments, passed only when there is something to pass, so a
        backend built before one of them existed is called as before."""
        extras: dict[str, Any] = {}
        if self.injected:
            extras["injected"] = self.injected
        if self.workspace is not None:
            extras["workspace"] = self.workspace
        if self.minted:
            extras["minted"] = list(self.minted)
        if self.packages is not None:
            extras["packages"] = self.packages
        return extras


def _free_routes(spec: BoxSpec) -> list[str]:
    """P3-2e: the ``free.<host>`` routes of the frozen agent's allowed hosts (C41), from the engine
    spec M9 built; ``box.start_failed`` for a host that is not a plain DNS name."""
    try:
        return free_routes_from_engine_spec(spec.engine_spec)
    except ValueError:
        raise _error("box.start_failed") from None


def _mcp_routes(spec: BoxSpec) -> list[str]:
    """oaf-runner#77: the ``mcps_<id>`` routes of the frozen definition's pinned MCP tools, from
    the engine spec M9 built; ``box.start_failed`` for a pinned ``mcps_`` id naming no server."""
    try:
        return mcp_routes_from_engine_spec(spec.engine_spec)
    except ValueError:
        raise _error("box.start_failed") from None


def _mcp_tools(spec: BoxSpec) -> list[str]:
    """oaf-runner#85: the frozen definition's pinned MCP tool ids, the only tools the broker
    admits a ``tools/call`` for; ``box.start_failed`` as :func:`_mcp_routes`."""
    try:
        return mcp_tools_from_engine_spec(spec.engine_spec)
    except ValueError:
        raise _error("box.start_failed") from None


def _splittable(limits: Limits) -> bool:
    """Whether a workflow box's limits leave each of its parts a non-zero share (the backend's
    ``WorkflowShares``): two nano-CPUs, two megabytes of memory, four of disk."""
    return int(limits.cpu * 1_000_000_000) >= 2 and limits.memory_mb >= 2 and limits.disk_mb >= 4


def _delivered_twice(spec: BoxSpec) -> bool:
    """Whether one connection is named for two ways of delivery (a route, minted, injected)."""
    routed = {b.connection_id for b in spec.routes if b.connection_id is not None}
    minted = {c.connection_id for c in spec.minted}
    injected = {c.connection_id for c in spec.injected}
    return bool(routed & minted or routed & injected or minted & injected)


async def _one_chunk(data: bytes) -> AsyncIterator[bytes]:
    yield data


def _model_limits(spec: BoxSpec) -> ModelLimits | None:
    """oaf-runner#64: what the broker holds the run's provider calls to. The engine spec's pinned
    models and ``max_steps``, counted from ``BoxSpec.model_calls_used`` (oaf-kernel#179), and
    ``BoxSpec.max_spend`` (P3-5e, the contract's field, not the definition's); the
    diagnostic box's own bound; ``None`` only for a box with no
    provider route, which ``_refuse_before_anything_exists`` has already made sure of."""
    if spec.engine_spec is not None:
        # Refused before this when it is None (oaf-kernel#179); never read as zero here.
        used = spec.model_calls_used
        if used is None:
            raise _error("box.start_failed")
        return ModelLimits.from_engine_spec(
            json.loads(spec.engine_spec_document()), used, spec.max_spend, spec.input_seq
        )
    if spec.kind == "diagnostic":
        return ModelLimits.diagnostic(spec.model_calls_used or 0, spec.max_spend)
    if spec.kind == "system":
        # oaf-runner#87: the ingestion box's embedding calls, bounded by its own backstop.
        return ModelLimits.system(spec.max_spend)
    return None


def _takes_keyword(function: Callable[..., Any], name: str) -> bool:
    """Whether ``function`` accepts the keyword argument ``name`` (or any keyword, ``**kwargs``)."""
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        (p.name == name and p.kind in (p.KEYWORD_ONLY, p.POSITIONAL_OR_KEYWORD))
        or p.kind is p.VAR_KEYWORD
        for p in parameters
    )
