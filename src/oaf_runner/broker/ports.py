# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the broker calls, and the route it builds from the answers (contract M10 section 3).

Each port is the subset of a module's contract the broker uses, with the contract's own signature,
so a kernel fake or an internal-call client of that module satisfies it unchanged:

* ``BrokerIdentity``: M01's ``resolve_broker_token`` and ``is_credential_live``;
* ``BrokerVault``: M03's ``credential_for_broker_provider`` and ``credential_for_broker``;
* ``ProviderRoutes``: M04's ``get_provider_route``;
* ``UsageRecorder``: M04's ``record_usage`` (usage of record, P2-G24; oaf-kernel#150), whose answer
  carries the call's ``estimated_cost`` for the run's running cost (P3-5e);
* ``RunSpendSource``: M04's ``get_run_spend``, where a run's running cost starts (P3-5e);
* ``PriceSource``: M04's ``get_prices``, what a limited run's call may cost at most (P3-5e).

``ConnectionRoutes`` is the kernel's port onto M05's ``route_specs`` (slice 2, S10-3): the route
**template** (``github_api``, ``github_git``) of a connection bound to the run, as an
``UpstreamRoute`` with exact ``allowed`` entries. The broker built without one answers every
connection route ``broker.destination_not_bound``. ``UpstreamRoute`` is the kernel's too, so the
route a client returns and the rule the broker applies to it (``UpstreamRoute.admits``) are one
implementation.

``ConnectionAttention`` is M05's two runner operations for the 401 rule on an ``oauth`` connection
route (amended 2026-11-20, oaf-runner#5): ``request_token_refresh`` and
``report_connection_needs_attention``, each under the run's own credential. Neither ever answers a
token; the refreshed credential is read again from ``M03.credential_for_broker``. The broker built
without one handles an ``oauth`` route's 401 as a refused refresh (409, the connection marked for
the run), so it fails closed.

``CredentialFreeRoutes`` gives a builder-allowed host as a route that injects nothing
(``oaf_runner.broker.credential_free``, P3-2e); the broker built without one answers those routes
``broker.destination_not_bound``.

``AllowlistSource`` gives the operator's egress allowlist entries for one tenant and route kind
(ruling R30). Without one the broker admits no private address, which is stricter, never looser.
"""

from collections.abc import Awaitable, Callable
from typing import Literal, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import (
    ModelPrice,
    ProviderRoute,
    RunSpend,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.contracts.m05_tools import TokenRefreshOutcome
from oaf_kernel.contracts.m09_orchestrator import HostAccessAnswer
from oaf_kernel.contracts.m10_runner import ConnectionRoutes, UpstreamRoute

from oaf_runner.egress.allowlist import Allowlist

__all__ = [
    "AllowlistSource",
    "BrokerIdentity",
    "BrokerVault",
    "ConnectionAttention",
    "ConnectionRoutes",
    "CredentialFreeRoutes",
    "HostAccess",
    "PriceSource",
    "ProviderRoutes",
    "RouteKind",
    "RunSpendSource",
    "UpstreamRoute",
    "UsageRecorder",
    "no_allowlist",
]

RouteKind = Literal["provider", "connection", "credential_free", "mcp", "mail"]


class BrokerIdentity(Protocol):
    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        """M01: the live, bound, source-matching token's run; refuses otherwise."""
        ...

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        """M01: whether the run credential the grant names is still live."""
        ...


class BrokerVault(Protocol):
    async def credential_for_broker_provider(
        self, ctx: TenantContext, run_id: str, provider_id: str
    ) -> SecretValue:
        """M03, ruling R22: the provider's key, refused for a provider outside the run's scope."""
        ...

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        """M03 way 1: the connection's secret, for a connection bound to the run."""
        ...

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        """M03 way 1 for a pinned MCP server's route (oaf-kernel#192): the secret of the
        connection M3 finds for the server; ``vault.not_bound_to_run`` for anything else."""
        ...


class ProviderRoutes(Protocol):
    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        """M04, ruling R22: upstream base URL, protocol and injection kind; never a secret."""
        ...


class UsageRecorder(Protocol):
    async def record_usage(self, ctx: TenantContext, record: UsageRecordIn) -> UsageRecord | None:
        """M04: store one LLM call's usage under the run's credential, once per ``call_id``, and
        answer the stored row (its ``estimated_cost`` from M04's prices). ``None`` only from a
        recorder that stores no cost; the running cost then adds nothing for the call."""
        ...


class RunSpendSource(Protocol):
    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        """M04: the run's recorded calls and total estimated cost; ``usage.run_not_found`` when
        nothing is recorded for it."""
        ...


class PriceSource(Protocol):
    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        """M04 section 2: price per token where known, for the broker's running cost; ``None``
        when unknown. On M04's internal listener since oaf-kernel#187 (``RemotePrices``)."""
        ...


class ConnectionAttention(Protocol):
    async def request_token_refresh(
        self, ctx: TenantContext, connection_id: str
    ) -> TokenRefreshOutcome:
        """M05: ask the provider for one refresh of the connection's token, for the run the
        credential names; ``already_asked`` when the run has asked before. Never a token."""
        ...

    async def report_connection_needs_attention(
        self, ctx: TenantContext, connection_id: str
    ) -> None:
        """M05: mark the connection ``needs_attention`` with reason ``revoked``; idempotent on the
        status (a repeat mark changes nothing and emits nothing)."""
        ...


class HostAccess(Protocol):
    """M09's ``ask_host`` and ``report_host_refused`` under the run's own credential
    (OpenAgenticFramework#55). Neither waits for a person."""

    async def ask_host(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> HostAccessAnswer:
        """Raise the run's ``host_access`` card for ``host`` the first time; afterwards say how it
        stands: ``pending``, ``allowed`` or ``denied``."""
        ...

    async def report_host_refused(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> None:
        """Record on the run that the broker refused a ``free.<host>`` it could not bind."""
        ...


class CredentialFreeRoutes(Protocol):
    async def credential_free_route(self, ctx: TenantContext, route: str) -> UpstreamRoute:
        """A builder-allowed host, as a route that injects nothing (``free.<host>``)."""
        ...


AllowlistSource = Callable[[str, RouteKind], Awaitable[Allowlist]]


async def no_allowlist(tenant_id: str, route_kind: RouteKind) -> Allowlist:
    """No operator entries: every private address is refused."""
    return Allowlist()
