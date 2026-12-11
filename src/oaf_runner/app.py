# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two listeners of ``oaf-runner`` (ADR 0020 point 1).

* ``create_internal_app``: the internal listener (``:9000``), serving ``RunnerInternalV1``
  (``/internal/m10/v1/{proxy_fetch, oauth_exchange, start_box, stop_box, snapshot_workspace}``)
  and ``RunnerHealthInternalV1`` (``/internal/m10/v1/{runner_check, capacity,
  running_images}``, no credential, caller ``api``) through the kernel's adapter. Never
  published outside the internal network; boxes never route to it.
* ``create_app``: the service port (``:8002``), serving only the operator routes the gateway in
  ``oaf-api`` forwards (``/v1/operator/egress-allowlist``) and a health check.

The context of a forwarded credential is built here from the database alone. The adapter has
already set the scope and checked the kind (``session``, ``api_key`` or, for a watcher poll,
``job`` for ``proxy_fetch``; ``run`` for the box operations); the actor is the credential's subject
(a session's user, a run credential's run, a job) or the credential itself (an API key), as M01
names them.

**Built from settings, with nothing injected** (G5): the box operations are backed by the real
``BoxService`` on the Docker daemon, M1's broker-token operations and M9's box reports over internal
calls with this service's token, the broker over its control channel, and the event watcher and the
box sweeper, which run for the listener's lifetime (the sweeper's first pass is the reconciliation
after a restart).
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import IdentityInternalV1
from oaf_kernel.contracts.m03_vault import VaultInternalV1
from oaf_kernel.contracts.m05_tools import ToolsInternalV1
from oaf_kernel.contracts.m09_orchestrator import OrchestratorInternalV1
from oaf_kernel.contracts.m10_runner import RunnerInternalV1
from oaf_kernel.contracts.m13_observability import ObservabilityInternalV1
from oaf_kernel.contracts.m18_files import FilesInternalV1
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal import ForwardedCall, internal_client, mount_internal
from oaf_kernel.internal.http import internal_masking_filter
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_runner.boxes.rows import MaintenanceRows, PgBoxRows
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.wiring import LocalBoxes, local_boxes
from oaf_runner.broker.control import HttpBrokerControl
from oaf_runner.clients import (
    RemoteBoxReports,
    RemoteBrokerTokens,
    RemoteInjections,
    RemoteMinter,
    RemotePackages,
    RemoteReleaseGenerations,
    RemoteRunPins,
    RemoteTrust,
)
from oaf_runner.consumers import M02Outbox, TenancyConsumer
from oaf_runner.egress.allowlist import AllowlistStore
from oaf_runner.egress.oauth_exchange import M13ExchangeAudit, OAuthExchange, connection_allowlist
from oaf_runner.egress.proxy import EgressProxy
from oaf_runner.files import M18SnapshotFiles
from oaf_runner.health import RunnerHealth, egress_entry_counter
from oaf_runner.health_internal import RunnerHealthInternal, RunnerHealthInternalV1
from oaf_runner.internal import RunnerInternal
from oaf_runner.operator_routes import InstallationAudit, M13InstallationAudit, operator_router
from oaf_runner.settings import SettingError, Settings

logger = logging.getLogger("oaf_runner")

_SUBJECT = text("SELECT oaf.current_subject()")
_CREDENTIAL_ID = text("SELECT oaf.current_credential_id()")

__all__ = [
    "RunnerBoxes",
    "create_app",
    "create_internal_app",
    "forwarded_context",
    "runner_boxes",
]


async def forwarded_context(conn: AsyncConnection, forwarded: ForwardedCall) -> TenantContext:
    """The ``TenantContext`` of a forwarded ``session``, ``api_key``, ``run`` or ``job``, from the
    database.

    Runs inside the scoped transaction, after the adapter's kind check, so a dead or foreign
    credential has already been refused. The forwarded hash is carried in the context only
    (request-scoped, never logged) because the adapter requires the context to name it.

    A run credential's subject **is its run**, read here and nowhere else: ``BoxService`` compares
    the run a spec names against this actor's id ("a run credential reaches only its own run's
    boxes"), so the id must come from the database and not from the request.
    """
    if forwarded.kind == "session":
        subject = (await conn.execute(_SUBJECT)).scalar_one()
        if subject is None:
            raise ApiError("auth.unauthenticated", status=401)
        actor = Actor(kind="user", id=from_uuid(subject, "usr"))
    elif forwarded.kind == "run":
        subject = (await conn.execute(_SUBJECT)).scalar_one()
        if subject is None:
            raise ApiError("auth.unauthenticated", status=401)
        actor = Actor(kind="run", id=from_uuid(subject, "run"))
    elif forwarded.kind == "api_key":
        credential = (await conn.execute(_CREDENTIAL_ID)).scalar_one()
        if credential is None:
            raise ApiError("auth.unauthenticated", status=401)
        actor = Actor(kind="api_key", id=from_uuid(credential, "key"))
    elif forwarded.kind == "job":
        # M11's watcher polls (``proxy_fetch`` route kind ``watcher``): M01's source table names a
        # job by its subject, or by the credential when the job row names none.
        subject = (await conn.execute(_SUBJECT)).scalar_one()
        if subject is not None:
            actor = Actor(kind="job", id=from_uuid(subject, "job"))
        else:
            credential = (await conn.execute(_CREDENTIAL_ID)).scalar_one()
            if credential is None:
                raise ApiError("auth.unauthenticated", status=401)
            actor = Actor(kind="job", id=from_uuid(credential, "cred"))
    else:  # the declaration admits no other kind; refuse rather than guess an actor
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    return TenantContext(
        tenant_id=forwarded.tenant_id,
        actor=actor,
        credential=forwarded.kind,
        credential_hash=forwarded.credential_hash,
        source=forwarded.source,
        request_id=new_id("req"),
    )


def _engine(settings: Settings) -> AsyncEngine:
    return create_engine(settings.database_conninfo_url(), pool_pre_ping=True)


@dataclass
class RunnerBoxes:
    """The box operations' service and what has to start and stop with the listener: the event
    watcher and daemon client (``local``) and the internal and control clients (``closers``)."""

    service: BoxService
    local: LocalBoxes | None = None
    closers: list[Any] = field(default_factory=list)
    # The tenancy consumer, when a maintenance login is configured (``oaf_runner.consumers``).
    consumer: TenancyConsumer | None = None
    maintenance: AsyncEngine | None = None

    async def start(self) -> None:
        if self.local is not None:
            await self.local.start()
        if self.consumer is not None:
            self.consumer.start()

    async def aclose(self) -> None:
        if self.consumer is not None:
            await self.consumer.stop()
        # First, while the clients a running start cleanup needs are still open.
        await self.service.aclose()
        if self.local is not None:
            await self.local.aclose()
        for client in self.closers:
            await client.aclose()
        if self.maintenance is not None:
            await self.maintenance.dispose()


def runner_boxes(settings: Settings, *, engine: AsyncEngine | None = None) -> RunnerBoxes:
    """The production box operations, from the settings alone (G5).

    ``OAF_SERVICE_TOKEN_FILE`` is required: every module these call is another process, and the
    service token is how each of them knows this is ``runner``. ``engine`` is the database
    ``capacity`` counts installation-wide allowlist entries in.
    """
    token = settings.service_token()
    if token is None:
        raise SettingError(
            "set OAF_SERVICE_TOKEN_FILE: start_box and stop_box call M01, M03, M09 and the broker"
        )
    identity = internal_client(
        IdentityInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    orchestrator = internal_client(
        OrchestratorInternalV1,  # type: ignore[type-abstract]
        settings.orchestrator_internal_url,
        token,
    )
    vault = internal_client(
        VaultInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    broker = HttpBrokerControl(settings.broker_control_url, token)
    # M18 for the workspace snapshot (oaf-kernel#181): its internal listener in oaf-api, and its
    # content routes for the bytes, each request from this process (``oaf_runner.files``).
    m18 = internal_client(
        FilesInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    files = M18SnapshotFiles(m18, settings.files_content_url)
    # M5's package mounts and trust policy (oaf-kernel#185), on oaf-api's internal listener.
    tools = internal_client(
        ToolsInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    reports = RemoteBoxReports(orchestrator)
    # M10's own definers A86-A88 under the maintenance login, if one is configured: the sweeper's
    # row pass and the tenancy consumer. Without it neither runs (``Settings``).
    maintenance_url = settings.maintenance_conninfo_url()
    maintenance = (
        create_engine(maintenance_url, pool_pre_ping=True) if maintenance_url is not None else None
    )
    sweep_rows = MaintenanceRows(maintenance) if maintenance is not None else None
    local = local_boxes(
        settings,
        tokens=RemoteBrokerTokens(identity),
        reporter=reports,
        broker=broker,
        # The sweeper asks M9 whether each box's claim is still current, with no credential.
        claims=reports,
        egress_entries=egress_entry_counter(engine) if engine is not None else None,
        # m10_runner.boxes on each box call's own scoped transaction.
        rows=PgBoxRows(),
        sweep_rows=sweep_rows,
        # Way 3: M3's injection_for_run for connections that enter the box.
        injections=RemoteInjections(vault),
        # The workspace snapshot's store and restore, under the run credential of each call.
        files=files,
        # P3-2e: the run's own package pins, which a box's package mounts are checked against.
        run_pins=RemoteRunPins(orchestrator),
        # oaf-kernel#185: minted connections (way 2), and each package fetched from M18 in checked
        # chunks with the trust root from M5.
        minter=RemoteMinter(vault),
        package_source=RemotePackages(tools, m18),
        trust=RemoteTrust(tools),
        # M10 (2026-12-09, #34): an engine box of a run with a generation is admitted by it.
        generations=RemoteReleaseGenerations(tools),
    )
    consumer = (
        TenancyConsumer(M02Outbox(engine), sweep_rows)
        if engine is not None and sweep_rows is not None
        else None
    )
    return RunnerBoxes(
        local.service,
        local,
        [identity, orchestrator, vault, broker, m18, files, tools],
        consumer,
        maintenance,
    )


def create_internal_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine | None = None,
    proxy: EgressProxy | None = None,
    boxes: RunnerBoxes | None = None,
    health: RunnerHealth | None = None,
    oauth: OAuthExchange | None = None,
) -> FastAPI:
    """The internal listener.

    ``uvicorn oaf_runner.app:create_internal_app --factory --port 9000``. ``proxy``, ``boxes`` and
    ``oauth`` are the seams a test replaces; without them all are built from ``settings``.
    ``oauth_exchange`` audits through M13 with the service token; with no token configured it is
    not built, and every exchange is ``egress.unreachable`` (nothing goes out unaudited).
    """
    settings = settings or Settings()
    engine = engine or _engine(settings)
    proxy = proxy or EgressProxy(
        store=AllowlistStore(), platform_networks=settings.platform_networks()
    )
    held = boxes if boxes is not None else runner_boxes(settings, engine=engine)
    closers: list[Any] = []
    if oauth is None and isinstance(proxy, EgressProxy):
        token = settings.service_token()
        if token is not None:
            observability = internal_client(
                ObservabilityInternalV1,  # type: ignore[type-abstract]
                settings.api_internal_url,
                token,
            )
            closers.append(observability)
            oauth = OAuthExchange(
                proxy,
                allowlist=connection_allowlist(AllowlistStore()),
                audit=M13ExchangeAudit(observability),
            )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await held.start()
        try:
            yield
        finally:
            await held.aclose()
            for client in closers:
                await client.aclose()

    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, lifespan=lifespan)
    install_error_handler(app)
    mount_internal(
        app,
        "m10",
        1,
        RunnerInternal(proxy, held.service, oauth),
        RunnerInternalV1,
        engine=engine,
        context_resolver=forwarded_context,
        masking_filter=internal_masking_filter,
        # No idempotency schema: start_box and oauth_exchange return a secret and stop_box is
        # declared deduplicated=False (oaf-kernel v0.5.1), so none stores a row.
    )
    # ``RunnerHealth`` (runner_check, capacity) for M17 and M13: served by the same adapter, with
    # no credential (``oaf_runner.health_internal``).
    served = health if health is not None else (held.local.health if held.local else None)
    if served is not None:
        mount_internal(
            app,
            "m10",
            1,
            RunnerHealthInternal(served),
            RunnerHealthInternalV1,
            engine=engine,
            context_resolver=forwarded_context,
            masking_filter=internal_masking_filter,
        )
    app.state.engine = engine
    app.state.boxes = held
    app.state.health = served
    app.state.oauth = oauth
    return app


def create_app(
    settings: Settings | None = None,
    *,
    engine: AsyncEngine | None = None,
    audit: InstallationAudit | None = None,
) -> FastAPI:
    """The service port: ``uvicorn oaf_runner.app:create_app --factory --port 8002``."""
    settings = settings or Settings()
    engine = engine or _engine(settings)
    if audit is None:
        token = settings.service_token()
        if token is None:
            raise SettingError("set OAF_SERVICE_TOKEN_FILE: the allowlist routes audit through M13")
        client = internal_client(
            ObservabilityInternalV1,  # type: ignore[type-abstract]
            settings.api_internal_url,
            token,
        )
        audit = M13InstallationAudit(client)
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    install_error_handler(app)
    app.include_router(
        operator_router(engine=engine, audit=audit, platform_networks=settings.platform_networks())
    )

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.state.engine = engine
    return app
