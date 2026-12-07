# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``getEgressAllowlist`` and ``updateEgressAllowlist`` (contract M10 section 3; Ruling N2).

The gateway in ``oaf-api`` checks the operator (with a recent second factor) and forwards the call
with **its own service identity** and the operator's credential hash. This service checks:

1. the caller is service ``api`` (``oaf.verify_service_token``); any other caller is refused;
2. the forwarded credential is a live ``session``;
3. and, in the database, that the session is an operator's: A144 and A143, the only whole read and
   the only write of the list, refuse any other caller (``42501``, answered ``auth.forbidden``).
   A144 runs before the body is read, so a non-operator's body is never read (M10 section 2; RA1).

The audit's actor is ``oaf.current_subject()`` in the same scoped transaction, the value A143
records as ``created_by``.

Every change is written in one transaction and audited in the installation stream through
``M13.record_installation_audit`` **before** that transaction commits, so an audit that fails
leaves the list unchanged (fail closed: no unaudited change).
"""

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import ExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, AuditSource
from oaf_kernel.contracts.m13_observability import (
    ObservabilityInternalV1,
    RecordInstallationAudit,
)
from oaf_kernel.db import scope_transaction
from oaf_kernel.errors import ApiError, request_id_of
from oaf_kernel.ids import from_uuid
from oaf_kernel.internal import ServiceLookupError, idempotency_key
from oaf_kernel.internal.http import internal_masking_filter
from oaf_kernel.internal.identity import (
    AUTHORIZATION,
    ON_BEHALF_OF,
    SOURCE,
    check_sizes,
    parse_on_behalf_of,
    parse_service_token,
    parse_source,
    secrets_in,
    single,
    verify_service_token,
)
from oaf_kernel.logmask import MaskingFilter
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_runner.egress.address_check import IPNetwork
from oaf_runner.egress.allowlist import (
    AllowlistStore,
    parse_allowlist,
    snapshot,
    validate_entries,
)

logger = logging.getLogger("oaf_runner.operator")

PATH = "/v1/operator/egress-allowlist"
# The one caller these routes admit (Ruling N2), as oaf.service_identities names it.
GATEWAY_SERVICE = "api"
# The request body cap: far above any list of MAX_ENTRIES entries a person writes.
MAX_BODY_BYTES = 262_144
_SUBJECT = text("SELECT oaf.current_subject()")

__all__ = [
    "GATEWAY_SERVICE",
    "PATH",
    "InstallationAudit",
    "M13InstallationAudit",
    "operator_router",
]


class InstallationAudit(Protocol):
    async def record(self, entry: AuditEntry) -> None:
        """Write one installation-scope entry, or raise."""


class M13InstallationAudit:
    """``M13.record_installation_audit`` over oaf-api's internal listener (ADR 0020)."""

    def __init__(self, client: ObservabilityInternalV1) -> None:
        self._client = client

    async def record(self, entry: AuditEntry) -> None:
        # One key per change: a retried call is deduplicated by the callee, never written twice.
        with idempotency_key(f"m10-egress-allowlist-{uuid.uuid4().hex}"):
            await self._client.record_installation_audit(RecordInstallationAudit(entry=entry))


@dataclass(frozen=True)
class _Operator:
    conn: AsyncConnection
    source: AuditSource


def _too_large() -> ApiError:
    return ApiError("request.too_large", status=413)


async def _read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise _too_large()
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY_BYTES:
            raise _too_large()
        body += chunk
    return bytes(body)


class _Routes:
    def __init__(
        self,
        engine: AsyncEngine,
        store: AllowlistStore,
        audit: InstallationAudit,
        platform_networks: list[IPNetwork],
        masking: MaskingFilter,
    ) -> None:
        self.engine = engine
        self.store = store
        self.audit = audit
        self.platform = platform_networks
        self.masking = masking

    @asynccontextmanager
    async def operator(self, request: Request) -> AsyncIterator[_Operator]:
        """The gateway's call, checked; yields a transaction scoped to the forwarded session."""
        headers = request.headers
        with ExitStack() as held:
            for value in secrets_in(headers):
                held.enter_context(self.masking.hold(value))
            check_sizes(headers)
            token = parse_service_token(single(headers, AUTHORIZATION, authentication=True))
            try:
                service = await verify_service_token(self.engine, token)
            except ServiceLookupError:
                raise ApiError("platform.unavailable", status=503) from None
            if service != GATEWAY_SERVICE:
                raise ApiError("auth.forbidden", status=403)
            behalf = single(headers, ON_BEHALF_OF)
            if behalf is None:
                raise ApiError("auth.unauthenticated", status=401)
            credential_hash, tenant = parse_on_behalf_of(behalf)
            source = parse_source(single(headers, SOURCE))
            async with scope_transaction(self.engine, SecretStr(credential_hash), tenant) as (
                conn,
                kind,
            ):
                if kind != "session":
                    raise ApiError("auth.credential_kind_not_accepted", status=403)
                yield _Operator(conn, source)

    async def get(self, request: Request) -> JSONResponse:
        async with self.operator(request) as op:
            current = await self.store.read(op.conn)
        return JSONResponse(current.model_dump(mode="json"))

    async def put(self, request: Request) -> JSONResponse:
        async with self.operator(request) as op:
            # The body is read only once the caller is known to be an operator: A144 refuses
            # anyone else, so a refused request is answered before its body is read.
            await self.store.read(op.conn)
            wanted = validate_entries(parse_allowlist(await _read_body(request)), self.platform)
            before = await self.store.replace(op.conn, wanted)
            subject = (await op.conn.execute(_SUBJECT)).scalar_one()
            # Written before the transaction commits: an audit that fails rolls the change back.
            await self.audit.record(
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=Actor(kind="user", id=from_uuid(subject, "usr")),
                    source=op.source,
                    action="runner.egress_allowlist.updated",
                    target_kind="egress_allowlist",
                    target_id="installation",
                    before=snapshot(before),
                    after=snapshot(wanted),
                    at=datetime.now(UTC),
                    request_id=request_id_of(request),
                )
            )
            current = await self.store.read(op.conn)
        logger.info("egress allowlist replaced: %d entries", len(current.entries))
        return JSONResponse(current.model_dump(mode="json"))


def operator_router(
    *,
    engine: AsyncEngine,
    audit: InstallationAudit,
    platform_networks: list[IPNetwork],
    store: AllowlistStore | None = None,
    masking: MaskingFilter = internal_masking_filter,
) -> APIRouter:
    """``GET`` and ``PUT`` ``/v1/operator/egress-allowlist``, for the gateway's forward only."""
    routes = _Routes(engine, store or AllowlistStore(), audit, platform_networks, masking)
    router = APIRouter()
    router.add_api_route(
        PATH, routes.get, methods=["GET"], operation_id="getEgressAllowlist", response_model=None
    )
    router.add_api_route(
        PATH, routes.put, methods=["PUT"], operation_id="updateEgressAllowlist", response_model=None
    )
    return router
