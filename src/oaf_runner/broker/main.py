# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-runner-broker``: the credential broker and its API relay as a served process (G6).

The same image as ``oaf-runner``, a second entry point. Built from ``OAF_*`` settings with nothing
injected:

* M01 (``resolve_broker_token``, ``is_credential_live``), M03 (``credential_for_broker_provider``,
  ``credential_for_broker``), M04 (``get_provider_route``, ``record_usage`` for the usage of
  record, ``get_run_spend`` for where a run's running cost starts, and ``get_prices`` for what a
  limited run's call may cost at most, oaf-kernel#187) and M05 (``route_specs``,
  slice 2's connection routes) over ADR 0020 internal calls to oaf-api's internal listener, and
  M09 (``ask_host``, ``report_host_refused``, OpenAgenticFramework#55) on oaf-orchestrator's, with
  this process's service token -- the runner's: the broker is service ``runner`` (kernel v0.6.0
  declares ``runner`` as the caller of all six);
* the operator egress allowlist read from ``m10_runner.egress_allowlist`` (the four columns the
  address check needs, which ``oaf_worker`` holds), per call, so an operator's change applies to
  the next request;
* the API relay, forwarding ``/v1/...`` to ``OAF_PUBLIC_API_URL`` through its own fixed-gateway
  check (G13);
* the revocation consumer (``broker.revocations``): M01's outbox, read with M01's reader under the
  same login, so ``identity.broker_token.revoked`` drops the run's cached token lookups.

**Listeners.** The control listener (``oaf_runner.broker.control``) is the one listener on
``OAF_BIND_ADDRESS``, the broker's platform address. The box-facing listeners -- the broker on
``:8080`` and the relay on ``:8081`` -- are bound per run, on the broker's address on that run's
network, when the runner opens the run, and closed when it closes it (G11). So neither box-facing
port is ever open on a platform network, and a box reaches them only on its own run's network.

**Start-up refuses with a reason** (exit 78), as ``oaf-runner`` does: a missing token, database
password or gateway network is a configuration error, not a crash.
"""

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import uvicorn
from oaf_kernel.contracts.m01_identity import IdentityInternalV1
from oaf_kernel.contracts.m03_vault import VaultInternalV1
from oaf_kernel.contracts.m04_providers import ProvidersInternalV1
from oaf_kernel.contracts.m05_tools import ToolsInternalV1
from oaf_kernel.contracts.m09_orchestrator import OrchestratorInternalV1
from oaf_kernel.db import create_engine, no_tenant_transaction
from oaf_kernel.internal import internal_client
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.broker.control import RunListeners, create_control_app
from oaf_runner.broker.core import Broker
from oaf_runner.broker.credential_free import FreeHostRoutes
from oaf_runner.broker.journal import FileJournal
from oaf_runner.broker.ports import RouteKind
from oaf_runner.broker.relay import ApiRelay
from oaf_runner.broker.revocations import M01Outbox, RevocationConsumer
from oaf_runner.clients import (
    RemoteBrokerIdentity,
    RemoteBrokerVault,
    RemoteConnectionAttention,
    RemoteConnectionRoutes,
    RemoteHostAccess,
    RemoteMcpServerRoutes,
    RemotePrices,
    RemoteProviderRoutes,
    RemoteRunSpend,
    RemoteUsageRecorder,
)
from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.settings import SettingError, Settings

__all__ = ["BrokerProcess", "DatabaseAllowlist", "build_broker", "main"]

log = logging.getLogger("oaf_runner.broker")


class DatabaseAllowlist:
    """The broker's ``AllowlistSource``: the entries that could admit one tenant and route kind.

    Read on a transaction with no tenant scope: the table is installation-scoped, and the broker
    holds no tenant credential of its own at that point (the run's is forwarded to other modules,
    never used for this read).
    """

    def __init__(self, engine: AsyncEngine, store: AllowlistStore | None = None) -> None:
        self._engine = engine
        self._store = store or AllowlistStore()

    async def __call__(self, tenant_id: str, route_kind: RouteKind) -> Allowlist:
        async with no_tenant_transaction(self._engine) as conn:
            return await self._store.for_fetch(conn, tenant_id=tenant_id, route_kind=route_kind)


@dataclass
class BrokerProcess:
    """Everything the broker process holds, and the one call that serves it."""

    settings: Settings
    engine: AsyncEngine
    broker: Broker
    relay: ApiRelay
    listeners: RunListeners
    clients: list[Any]
    revocations: RevocationConsumer

    async def serve(self) -> None:
        token = self.settings.service_token()
        assert token is not None  # build_broker refused otherwise
        server = uvicorn.Server(
            uvicorn.Config(
                create_control_app(self.listeners, token),
                host=self.settings.bind_address,
                port=self.settings.broker_control_port,
                log_config=None,
            )
        )
        self.revocations.start()
        try:
            await server.serve()
        finally:
            await self.aclose()

    async def aclose(self) -> None:
        await self.revocations.stop()
        await self.listeners.aclose()
        for client in self.clients:
            await client.aclose()
        await self.engine.dispose()


def build_broker(settings: Settings) -> BrokerProcess:
    """The broker process from its settings; ``SettingError`` naming what is missing."""
    token = settings.service_token()
    if token is None:
        raise SettingError(
            "set OAF_SERVICE_TOKEN_FILE: the broker calls M01, M03, M04, M05 and M09"
            " as service runner"
        )
    gateway_networks = settings.gateway_networks()
    pool = ipaddress.ip_network(settings.box_subnet_pool, strict=True)
    engine = create_engine(settings.database_conninfo_url(), pool_pre_ping=True)
    identity_client = internal_client(
        IdentityInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    vault_client = internal_client(
        VaultInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    providers_client = internal_client(
        ProvidersInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    tools_client = internal_client(
        ToolsInternalV1,  # type: ignore[type-abstract]
        settings.api_internal_url,
        token,
    )
    # OpenAgenticFramework#55: M09's ``ask_host`` and ``report_host_refused``, on oaf-orchestrator's
    # internal listener, for a site an agent's run has not bound.
    orchestrator_client = internal_client(
        OrchestratorInternalV1,  # type: ignore[type-abstract]
        settings.orchestrator_internal_url,
        token,
    )
    identity = RemoteBrokerIdentity(identity_client)
    broker = Broker(
        identity=identity,
        vault=RemoteBrokerVault(vault_client),
        providers=RemoteProviderRoutes(providers_client),
        connections=RemoteConnectionRoutes(tools_client),
        # The 401 rule on an oauth connection route (oaf-runner#5): one refresh, then the mark.
        attention=RemoteConnectionAttention(tools_client),
        # P3-2e: a frozen agent's allowed hosts, as ``free.<host>`` routes injecting nothing.
        credential_free=FreeHostRoutes(),
        allowlist=DatabaseAllowlist(engine),
        platform_networks=settings.platform_networks(),
        usage=RemoteUsageRecorder(providers_client),
        # P3-5e: where a run's running cost starts, for its max spend.
        spend=RemoteRunSpend(providers_client),
        # oaf-runner#74: M04's ``get_prices`` (oaf-kernel#187), what a limited run's call may
        # cost at most, and the journal its reservations are made durable in before forwarding.
        prices=RemotePrices(providers_client),
        journal=FileJournal(Path(settings.broker_state_dir)),
        # oaf-kernel#192: M05's route to a pinned MCP server; its secret is M03's
        # ``credential_for_broker`` with ``mcp_server_id`` (``RemoteBrokerVault``).
        mcp=RemoteMcpServerRoutes(tools_client),
        host_access=RemoteHostAccess(orchestrator_client),
    )
    relay = ApiRelay(
        gateway_url=settings.public_api_url,
        identity=identity,
        broker=broker,
        gateway_networks=gateway_networks,
    )
    listeners = RunListeners(
        broker,
        relay,
        pool,
        broker_port=settings.broker_port,
        relay_port=settings.relay_port,
    )
    return BrokerProcess(
        settings,
        engine,
        broker,
        relay,
        listeners,
        [identity_client, vault_client, providers_client, tools_client, orchestrator_client],
        RevocationConsumer(M01Outbox(engine), broker),
    )


def main() -> int:
    """Start the broker, or refuse with the reason in the log and exit 78 (ruling RA2)."""
    try:
        settings = Settings()
        settings.check_startup()
        process = build_broker(settings)
    except SettingError as exc:
        log.error("oaf-runner-broker refuses to start: %s", exc)
        return 78
    except ValueError as exc:
        log.error("oaf-runner-broker refuses to start: a setting is unset or malformed: %s", exc)
        return 78
    asyncio.run(process.serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
