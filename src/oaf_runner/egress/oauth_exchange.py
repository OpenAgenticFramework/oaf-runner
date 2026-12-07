# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``proxy_fetch`` mode ``oauth_exchange`` (contract M10 section 2; ruling R28; C57).

M5's OAuth code exchange: the token request that turns a consumed authorisation code into tokens.
It is an installation-scoped fetch with **no credential** -- the tenant's flow is bound by
``oaf-api``, which consumed the ``oauth_flows`` row and read its recorded token endpoint; M10
cannot read that row (R24), so it records the flow id for audit only. The rules, each held here:

* **only from ``oaf-api``'s service identity** (``api``): any other caller is ``auth.forbidden``;
* **no credential**: a call that carries a tenant credential is
  ``auth.credential_kind_not_accepted`` (ADR 0020 point 2: a mode that takes none cannot share an
  operation with one that requires one);
* **POST only**, ``https`` only, to the token endpoint the request names; the body (the code, the
  verifier, the client id, perhaps the client secret) is never logged; a client secret sent as
  ``client_secret_basic`` travels as an injected ``Authorization`` header and nothing else may;
* **no redirect at all**: a 3xx is ``egress.unreachable``, its ``Location`` neither followed nor
  returned;
* **the address check** on the resolved address, with route kind ``oauth`` and **only ``tenants:
  all`` allowlist entries** -- the mode has no tenant, so a tenant's own entry never applies
  (minor m-F);
* **audited with the flow id before anything is sent**: an audit that cannot be written fails the
  exchange with ``egress.unreachable``, so no exchange goes out unrecorded.

**Mounted** as ``RunnerInternalV1.oauth_exchange`` (oaf-kernel#185): declared for caller ``api``
with no credential kind, so the adapter refuses another caller and a forwarded credential before the
handler runs, and ``OAuthExchangeRequest`` is the kernel's. :meth:`OAuthExchange.oauth_exchange`
holds both rules again from the adapter's ``current_service`` and bound context
(``oaf_runner.internal``). In production the allowlist is read on the adapter's own no-tenant
transaction (:func:`connection_allowlist`) and the audit is M13's ``record_installation_audit``
(:class:`M13ExchangeAudit`).
"""

import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import OAuthExchangeRequest, OutboundResponse, RouteKind
from oaf_kernel.contracts.m13_observability import (
    ObservabilityInternalV1,
    RecordInstallationAudit,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.internal import current_connection, idempotency_key

from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.egress.proxy import EgressProxy, unreachable

__all__ = [
    "OAUTH_AUDIT_ACTION",
    "OAUTH_EXCHANGE_CALLER",
    "OAUTH_ROUTE_KIND",
    "M13ExchangeAudit",
    "OAuthExchange",
    "OAuthExchangeRequest",
    "connection_allowlist",
]

logger = logging.getLogger("oaf_runner.egress.oauth")

#: The one caller (ADR 0020 bare service name): ``oaf-api``, for M5.
OAUTH_EXCHANGE_CALLER = "api"
#: The allowlist route kind the mode is checked under (R30).
OAUTH_ROUTE_KIND: RouteKind = "oauth"
#: The installation audit's action for one exchange (worker ruling, PR body).
OAUTH_AUDIT_ACTION = "runner.oauth_exchange"

AuditExchange = Callable[[str], Awaitable[None]]
AllowlistReader = Callable[[], Awaitable[Allowlist]]


def connection_allowlist(store: AllowlistStore) -> AllowlistReader:
    """The ``tenants: all`` entries with route kind ``oauth``, read on the adapter's own
    transaction (a no-tenant one: the operation declares no credential kind)."""

    async def read() -> Allowlist:
        conn = current_connection.get()
        if conn is None:
            raise RuntimeError("oauth_exchange runs only inside the internal adapter's transaction")
        return await store.for_fetch(conn, tenant_id=None, route_kind=OAUTH_ROUTE_KIND)

    return read


class M13ExchangeAudit:
    """``M13.record_installation_audit`` for one exchange, with no credential (installation scope;
    M13 records ``source = system``). The entry names the flow id and nothing else of the
    request: no URL, no header, no body. One key per exchange: a key by flow alone would answer a
    second exchange's audit with the first's record, and that exchange would go out unrecorded."""

    def __init__(self, client: ObservabilityInternalV1) -> None:
        self._client = client

    async def __call__(self, flow_id: str) -> None:
        entry = AuditEntry(
            scope="installation",
            tenant_id=None,
            actor=Actor(kind="system", id=OAUTH_EXCHANGE_CALLER),
            source="system",
            action=OAUTH_AUDIT_ACTION,
            target_kind="oauth_flow",
            target_id=flow_id,
            before=None,
            after=None,
            at=datetime.now(UTC),
            request_id=new_id("req"),
        )
        with idempotency_key(f"m10-oauth-exchange-{uuid.uuid4().hex}"):
            await self._client.record_installation_audit(RecordInstallationAudit(entry=entry))


class OAuthExchange:
    """The mode over the egress proxy's one-hop fetch (``EgressProxy.fetch_once``).

    ``allowlist`` reads the ``tenants: all`` entries with route kind ``oauth`` (``AllowlistStore.
    for_fetch(tenant_id=None, route_kind="oauth")``); ``audit`` records the flow id (M13's
    installation audit) and raises if it could not."""

    def __init__(
        self, proxy: EgressProxy, *, allowlist: AllowlistReader, audit: AuditExchange
    ) -> None:
        self._proxy = proxy
        self._allowlist = allowlist
        self._audit = audit

    async def oauth_exchange(
        self,
        request: OAuthExchangeRequest,
        *,
        caller: str | None,
        credential: TenantContext | None,
    ) -> OutboundResponse:
        if caller != OAUTH_EXCHANGE_CALLER:
            raise ApiError("auth.forbidden", status=403)
        if credential is not None:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if request.method != "POST":  # the model admits nothing else; held here as well
            raise ApiError("request.validation", status=422)
        try:
            await self._audit(request.flow_id)
            allowlist = await self._allowlist()
        except Exception as exc:
            logger.info("oauth exchange refused: cause=%s", type(exc).__name__)
            raise unreachable() from None
        return await self._proxy.fetch_once(
            request.token_url,
            method="POST",
            headers=request.headers,
            injected_headers={
                name: value.get_secret_value() for name, value in request.injected_headers.items()
            },
            body=request.body,
            # No tenant: only an installation-wide entry may admit a private token endpoint.
            tenant_id=None,
            allowlist=allowlist,
            route_kind=OAUTH_ROUTE_KIND,
        )
