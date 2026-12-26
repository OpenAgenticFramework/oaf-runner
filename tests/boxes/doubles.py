# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Test doubles for what ``BoxService`` calls: M1's broker tokens, M9's report, the broker.

M1's broker-token operations are **not** available from the kernel's fake: ``FakeIdentity`` raises
``NotImplementedError("phase 2")`` for ``issue_broker_token``, ``bind_broker_token`` and
``revoke_broker_tokens`` (oaf-kernel, ``fakes/m01_identity.py``). So these three are the only
module behaviour in this repository's tests that is not the kernel's fake, and they are deliberately
thin: each records what it was given, in order, and enforces the one rule the tests turn on -- a
binding is recorded once, and only for a run that has a token.

M9's ``report_box_state`` has the kernel's ``BoxStateReporter`` shape, so the recorder here is that
callable and nothing more.
"""

import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m09_orchestrator import BoxState
from oaf_kernel.contracts.m10_runner import BoxSpec, Limits, RouteBinding
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.broker.steps import ModelLimits

__all__ = [
    "AGENT_IMAGE",
    "MemoryBoxRows",
    "MemoryFiles",
    "RecordedReport",
    "RecordingBrokerControl",
    "RecordingReporter",
    "FROZEN_AGENT",
    "StubBrokerTokens",
    "engine_spec",
    "run_context",
    "spec",
]

AGENT_IMAGE = "ghcr.io/openagenticframework/oaf-box@sha256:" + "ab" * 32

# The installation id the test backends carry (``LABEL_INSTALL``).
TEST_INSTALL = "oaf-install-test"


def run_context(tenant_id: str | None = None, run_id: str | None = None) -> TenantContext:
    """A run credential's context, as M9 calls ``start_box`` with."""
    run = run_id or new_id("run")
    return TenantContext(
        tenant_id=tenant_id or new_id("ten"),
        actor=Actor(kind="run", id=run),
        credential="run",
        credential_hash=secrets.token_hex(32),
        source="system",
        request_id=new_id("req"),
    )


# A frozen agent as M6 freezes one: the minimal engine, one provider route.
FROZEN_AGENT: dict[str, Any] = {
    "configuration": {"name": "Slice agent", "prompt": "Answer in one sentence."},
    "model": {
        "model": {"provider_id": "prv_1", "model_name": "model-a"},
        "provider_ids": ["prv_1"],
    },
    "engine_id": "minimal",
    "engine_version": "1",
}


def engine_spec(run_id: str, **overrides: Any) -> dict[str, Any]:
    """What M9 builds for ``BoxSpec.engine_spec``: an ``EngineRunSpec`` without its secrets."""
    return {
        "definition": FROZEN_AGENT,
        "run_id": run_id,
        "task_input": {"message": "What is the capital of Chile?"},
        "routes": [
            {
                "route": "provider-prv_1",
                "base_url": "http://broker:8080/c/provider-prv_1",
                "provider_id": "prv_1",
                "protocol": "openai_chat",
            }
        ],
        "api_base_url": "http://broker:8081",
        **overrides,
    }


def spec(
    *,
    run_id: str,
    fencing: int = 1,
    image: str = AGENT_IMAGE,
    limits: Limits | None = None,
    routes: list[RouteBinding] | None = None,
    kind: str = "agent",
    with_engine: bool = True,
    model_calls_used: int | None = 0,
    input_seq: int | None = None,
) -> BoxSpec:
    """A valid agent spec with a planted run token and, unless ``with_engine`` is false, the
    engine's run spec M9 builds with its count of the run's earlier model calls
    (``model_calls_used``, oaf-kernel#179; ``None`` leaves it out)."""
    return BoxSpec(
        run_id=run_id,
        fencing=fencing,
        kind=kind,  # type: ignore[arg-type]
        image=image,
        limits=limits or Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=3600),
        routes=routes if routes is not None else [],
        run_token=SecretStr("planted-run-token-" + "7" * 16),
        engine_spec=engine_spec(run_id) if with_engine else None,
        model_calls_used=model_calls_used if with_engine else None,
        input_seq=input_seq,
    )


@dataclass
class StubBrokerTokens:
    """M1's three broker-token operations, recorded.

    ``calls`` is the whole point: ruling R1 is an **order** -- issue, then bind once the box has an
    address -- and an order is only assertable if every step is recorded in sequence. The token
    values are kept so a test can prove the value handed to the box is the value M1 issued, and
    ``repr`` holds none of them.

    "A binding is set once" is enforced **per token**, not per run, because that is what M1's
    rule says: a second claim of the same run is a second token with its own binding, so a double
    that refused the second bind would fail a legitimate higher fencing generation. Found by
    ``test_an_older_fencing_generation_is_refused_as_stale``, which starts the run again.
    """

    calls: list[tuple[str, str]] = field(default_factory=list)
    issued: dict[str, str] = field(default_factory=dict, repr=False)
    bindings: dict[str, BrokerBinding] = field(default_factory=dict)
    bound_tokens: set[str] = field(default_factory=set, repr=False)
    revoked: list[str] = field(default_factory=list)
    fail_issue: Exception | None = None
    fail_bind: Exception | None = None

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        self.calls.append(("issue", run_id))
        if self.fail_issue is not None:
            raise self.fail_issue
        token = "brk_" + secrets.token_hex(16)
        self.issued[run_id] = token  # the run's current token
        return SecretStr(token)

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        self.calls.append(("bind", run_id))
        if self.fail_bind is not None:
            raise self.fail_bind
        token = self.issued.get(run_id)
        assert token is not None, "bound a token for a run that was never issued one"
        assert token not in self.bound_tokens, "a binding is set once (ADR 0019 rule 2)"
        self.bound_tokens.add(token)
        self.bindings[run_id] = binding

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        self.calls.append(("revoke", run_id))
        self.revoked.append(run_id)


@dataclass(frozen=True)
class RecordedReport:
    run_id: str
    fencing: int
    state: BoxState
    reason: str | None
    tenant_id: str


@dataclass
class RecordingReporter:
    """M9's ``report_box_state``, recorded with the tenant it was called under."""

    reports: list[RecordedReport] = field(default_factory=list)

    async def __call__(
        self,
        ctx: TenantContext,
        run_id: str,
        fencing: int,
        state: BoxState,
        reason: str | None,
    ) -> None:
        self.reports.append(RecordedReport(run_id, fencing, state, reason, ctx.tenant_id))


@dataclass
class RecordingBrokerControl:
    """The broker's control channel, recorded; ``fail`` makes the drain raise, as an absent broker
    does, ``fail_open`` makes the open raise and ``fail_close`` the close.

    ``observe`` is read **at the moment the drain runs** and kept in ``observed``. Without it
    "drain, then destroy, then revoke" is unassertable: every one of the three leaves a record,
    but the records carry no order, so a ``stop_box`` that destroyed the box first and drained
    afterwards passed a test whose name said it checked the order. Measured by moving those two
    lines and watching the suite stay green. ``observe_open`` does the same for the open, which
    must come before the box exists.
    """

    requires_address = True
    opened: list[tuple[str, str, list[RouteBinding], str]] = field(default_factory=list)
    opened_tokens: list[str] = field(default_factory=list, repr=False)
    drained: list[str] = field(default_factory=list)
    closed: list[str] = field(default_factory=list)
    # The start attempt (box id) each open and close named, in order.
    opened_boxes: list[str] = field(default_factory=list)
    closed_boxes: list[str] = field(default_factory=list)
    stamps: list[tuple[str, str, int]] = field(default_factory=list)
    calls: list[tuple[str, str]] = field(default_factory=list)
    injected_digests: list[list[tuple[int, str]]] = field(default_factory=list)
    model_limits: list[ModelLimits | None] = field(default_factory=list)
    # P3-2e: each open's credential-free route names.
    credential_free: list[list[str]] = field(default_factory=list)
    # oaf-runner#77: each open's MCP route names.
    mcp_servers: list[list[str]] = field(default_factory=list)
    # oaf-runner#85: each open's pinned MCP tool ids.
    mcp_tools: list[list[str]] = field(default_factory=list)
    # OpenAgenticFramework#379: each open's system box credential-free hosts.
    credential_free_hosts: list[list[str]] = field(default_factory=list)
    # OpenAgenticFramework#55: each open's web access mode and fencing.
    web_access: list[str] = field(default_factory=list)
    fencing: list[int | None] = field(default_factory=list)
    fail: Exception | None = None
    fail_open: Exception | None = None
    fail_close: Exception | None = None
    observe: Callable[[], object] | None = None
    observed: list[object] = field(default_factory=list)
    observe_open: Callable[[], object] | None = None
    observed_open: list[object] = field(default_factory=list)
    #: oaf-runner#94: every ``begin_input`` told, as ``(run_id, box_id, input_seq, count)``.
    inputs_begun: list[tuple[str, str, int, int]] = field(default_factory=list)
    fail_begin_input: Exception | None = None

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
        web_access: str = "listed_only",
        fencing: int | None = None,
    ) -> None:
        self.calls.append(("open", run_id))
        self.web_access.append(web_access)
        self.fencing.append(fencing)
        self.credential_free_hosts.append(list(credential_free_hosts))
        self.mcp_servers.append(list(mcp_servers))
        self.mcp_tools.append(list(mcp_tools))
        self.injected_digests.append(list(injected_digests))
        self.credential_free.append(list(credential_free))
        self.model_limits.append(model_limits)
        self.stamps.append(("open", box_id, stamp))
        self.opened_boxes.append(box_id)
        if self.observe_open is not None:
            self.observed_open.append(self.observe_open())
        if self.fail_open is not None:
            raise self.fail_open
        self.opened.append((tenant_id, run_id, list(routes), listen_address))
        self.opened_tokens.append(broker_token.get_secret_value())

    async def drain(self, tenant_id: str, run_id: str) -> None:
        self.calls.append(("drain", run_id))
        self.drained.append(run_id)
        if self.observe is not None:
            self.observed.append(self.observe())
        if self.fail is not None:
            raise self.fail

    async def close_run(
        self, tenant_id: str, run_id: str, *, box_id: str, stamp: int, failed_start: bool = False
    ) -> None:
        self.calls.append(("close", run_id))
        self.stamps.append(("close", box_id, stamp))
        if self.fail_close is not None:
            raise self.fail_close
        self.closed.append(run_id)
        self.closed_boxes.append(box_id)

    async def begin_input(
        self, tenant_id: str, run_id: str, *, box_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        self.calls.append(("begin_input", run_id))
        if self.fail_begin_input is not None:
            raise self.fail_begin_input
        self.inputs_begun.append((run_id, box_id, input_seq, model_calls_used))


def idle_boxes() -> Any:
    """The internal listener's box operations on a planted daemon, for a test about the listener's
    other operation (``proxy_fetch``): built, never asked to start a box."""
    from oaf_runner.app import RunnerBoxes
    from oaf_runner.backends.docker import DockerBackend
    from oaf_runner.backends.docker_api import DockerApi
    from oaf_runner.boxes.service import BoxService
    from tests.boxes.fake_daemon import FakeDaemon

    api = DockerApi("unix:///var/run/docker.sock", transport=FakeDaemon().transport())
    backend = DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        install_id=TEST_INSTALL,
    )
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE},
        maximum_limits=Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=3600),
        box_broker_url="http://broker:8080",
    )
    return RunnerBoxes(service, closers=[api])


class MemoryBoxRows:
    """``m10_runner.boxes`` in memory, with the tenant wall the real table has.

    ``tenant`` is the scope of the "current transaction": every read and write sees only that
    tenant's rows, as ``PgBoxRows`` does under ``scoped_transaction``. A test sets it to the
    credential it calls with; ``None`` sees nothing, as a statement outside any scope does.
    The maintenance half (``claim``, ``complete``, ``on_tenant_lifecycle``) is A86-A88: it ignores
    the scope and returns no tenant data. The real definers are tested on Postgres
    (``tests/test_box_rows_db.py``); this double exists so the service and sweeper tests need none.
    """

    def __init__(self) -> None:
        self.tenant: str | None = None
        # box id -> (tenant id, BoxRow, sweep leased)
        self.table: dict[str, tuple[str, Any, bool]] = {}

    def scope(self, ctx: TenantContext) -> "MemoryBoxRows":
        self.tenant = ctx.tenant_id
        return self

    def _visible(self) -> list[Any]:
        return [row for tenant, row, _ in self.table.values() if tenant == self.tenant]

    async def insert(
        self,
        tenant_id: str,
        box: Any,
        backend: Any,
        *,
        network_id: str,
        image: str,
        limits: Limits,
    ) -> None:
        from oaf_runner.boxes.rows import BoxRow

        if tenant_id != self.tenant:
            raise PermissionError("new row violates row-level security policy")
        self.table[box.id] = (tenant_id, BoxRow(box, backend, network_id, None), False)

    async def get(self, box_id: str) -> Any:
        found = self.table.get(box_id)
        return found[1] if found is not None and found[0] == self.tenant else None

    async def for_run(self, run_id: str) -> list[Any]:
        rows = [r for r in self._visible() if r.box.run_id == run_id and r.box.status != "gone"]
        return sorted(rows, key=lambda r: r.box.fencing, reverse=True)

    async def highest_fencing(self, run_id: str) -> int:
        return max((r.box.fencing for r in self._visible() if r.box.run_id == run_id), default=0)

    async def set_status(self, box_id: str, status: Any, reason: str | None = None) -> None:
        found = self.table.get(box_id)
        if found is None or found[0] != self.tenant or found[1].box.status == "gone":
            return
        # As the real UPDATE: a lease the sweeper holds on the row is left as it is.
        self._write(box_id, status, reason, leased=found[2])

    def _write(self, box_id: str, status: Any, reason: str | None, leased: bool = False) -> None:
        tenant, row, _ = self.table[box_id]
        updated = type(row)(
            row.box.model_copy(update={"status": status}),
            row.backend,
            row.network_id,
            reason if reason is not None else row.exit_reason,
        )
        self.table[box_id] = (tenant, updated, leased)

    def status(self, box_id: str) -> str:
        return str(self.table[box_id][1].box.status)

    # --- A86-A88 ---------------------------------------------------------------------------

    async def claim(self, limit: int) -> list[tuple[str, str, str]]:
        out: list[tuple[str, str, str]] = []
        for box_id, (_tenant, row, leased) in list(self.table.items()):
            if row.box.status == "stopping" and not leased and len(out) < limit:
                self.table[box_id] = (_tenant, row, True)
                out.append((box_id, row.backend.ref, row.exit_reason or "stopping"))
        return out

    async def check(self, limit: int) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for box_id, (_tenant, row, leased) in list(self.table.items()):
            live = row.box.status in ("creating", "running")
            if live and not leased and len(out) < limit:
                self.table[box_id] = (_tenant, row, True)
                out.append((box_id, row.backend.ref))
        return out

    async def complete(self, box_id: str) -> None:
        if box_id in self.table and self.table[box_id][1].box.status != "gone":
            if not self.table[box_id][2]:
                raise RuntimeError("the box is not under a live sweep claim")
            self._write(box_id, "gone", self.table[box_id][1].exit_reason or "swept")

    def lapse(self) -> None:
        """Sixty seconds pass: no lease is live any more."""
        for box_id, (tenant, row, _) in list(self.table.items()):
            self.table[box_id] = (tenant, row, False)

    async def suspend(self, tenant_id: str) -> None:
        """A86 for a ``tenancy.tenant.suspended`` row naming ``tenant_id``."""
        for box_id, (tenant, row, _) in list(self.table.items()):
            if tenant == tenant_id and row.box.status in ("creating", "running"):
                self._write(box_id, "stopping", "tenant_suspended")


class MemoryFiles:
    """M18 as a workspace snapshot reaches it (``oaf_runner.workspace.SnapshotFiles``): the
    kernel fake harness's behaviour, in memory.

    ``store_file`` admits a run credential storing for its own run only (M18 *create_file*: "owner
    must be the caller's own run") and sets the expiry from the owning run, never a period of its
    own; another tenant's file is ``file.not_found``. ``fetch`` reads the bytes the link names, so
    a restore never sees anything but what M18 holds now. ``reads`` counts the ``get_file`` calls,
    so a test can prove a restore asked M18 rather than a copy.
    """

    def __init__(self) -> None:
        # (tenant, file id) -> (metadata, bytes): what M18 holds.
        self.stored: dict[tuple[str, str], tuple[Any, bytes]] = {}
        # (tenant, run id) -> the run's retain_until, as M9 pushes it.
        self.retain: dict[tuple[str, str], Any] = {}
        self.fail_store = False
        self.reads = 0

    async def store_file(
        self, ctx: TenantContext, owner: Any, name: str, content_type: str, data: Any
    ) -> Any:
        from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
        from oaf_kernel.errors import ApiError
        from oaf_kernel.time import utcnow

        if ctx.credential != "run" or owner != OwnerRef(kind="run", id=ctx.actor.id):
            raise ApiError("auth.forbidden", status=403)
        body = b"".join([chunk async for chunk in data])
        if self.fail_store:
            self.fail_store = False
            raise ApiError("file.storage_unavailable", status=503)
        meta = FileMeta(
            id=new_id("fil"),
            owner=owner,
            name=name,
            content_type=content_type,
            size=len(body),
            state="stored",
            pinned=False,
            expires_at=self.retain.get((ctx.tenant_id, owner.id)),
            created_at=utcnow(),
        )
        self.stored[(ctx.tenant_id, meta.id)] = (meta, body)
        return meta

    def _file(self, ctx: TenantContext, file_id: str) -> tuple[Any, bytes]:
        from oaf_kernel.errors import ApiError

        found = self.stored.get((ctx.tenant_id, file_id))
        if found is None:
            raise ApiError("file.not_found", status=404)
        return found

    async def get_file(self, ctx: TenantContext, file_id: str) -> Any:
        self.reads += 1
        return self._file(ctx, file_id)[0]

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Any:
        from datetime import timedelta

        from oaf_kernel.contracts.m18_files import Link
        from oaf_kernel.time import utcnow

        self._file(ctx, file_id)
        return Link(
            url=f"https://files.planted/{ctx.tenant_id}/{file_id}",
            method="GET",
            expires_at=utcnow() + timedelta(minutes=5),
        )

    async def fetch(self, link: Any, limit: int) -> bytes:
        tenant, file_id = link.url.rsplit("/", 2)[-2:]
        return self.stored[(tenant, file_id)][1][: limit + 1]

    def set_retain_until(self, tenant_id: str, run_id: str, at: Any) -> None:
        from oaf_kernel.contracts.m18_files import OwnerRef

        self.retain[(tenant_id, run_id)] = at
        for key, (meta, body) in list(self.stored.items()):
            if key[0] == tenant_id and meta.owner == OwnerRef(kind="run", id=run_id):
                self.stored[key] = (meta.model_copy(update={"expires_at": at}), body)

    def set_meta(self, tenant_id: str, file_id: str, **changes: Any) -> None:
        meta, body = self.stored[(tenant_id, file_id)]
        self.stored[(tenant_id, file_id)] = (meta.model_copy(update=changes), body)
