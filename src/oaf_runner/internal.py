# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerInternalV1``'s implementation: what the internal listener mounts (G5).

Five operations, each a thin hand-off to the component that owns it: ``proxy_fetch`` to the
egress proxy, ``oauth_exchange`` (oaf-kernel#185; caller ``api``, no credential) to
``OAuthExchange``, ``start_box``, ``stop_box`` and ``snapshot_workspace`` (oaf-kernel#175, pausing a
long-lived run; oaf-runner#67) to ``BoxService``. A snapshot or a restore needs an M18 this process
can reach; a service built without one answers ``box.snapshot_failed`` and ``box.start_failed``
(``oaf_runner.boxes.service``). The kernel's adapter has already
checked the calling service, the credential kind (``run`` for the two box operations, from
``orchestrator`` only) and the body, and bound the caller's ``TenantContext`` before any of these
runs; they read that context, and nothing in the request decides whose it is.
"""

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import (
    BeginInputRequest,
    Box,
    BoxSpec,
    BoxStopped,
    InputBegun,
    OAuthExchangeRequest,
    OutboundRequest,
    OutboundResponse,
    SnapshotWorkspaceRequest,
    StopBoxRequest,
    WorkspaceSnapshot,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.internal import current_service

from oaf_runner.boxes.service import BoxService
from oaf_runner.egress.oauth_exchange import OAuthExchange
from oaf_runner.egress.proxy import EgressProxy, unreachable

__all__ = ["RunnerInternal"]


def _bound() -> TenantContext:
    ctx = current_tenant_context.get()
    if ctx is None:
        raise RuntimeError("a box operation runs only inside the internal adapter's call")
    return ctx


class RunnerInternal:
    """``/internal/m10/v1/{proxy_fetch, oauth_exchange, start_box, stop_box,
    snapshot_workspace}``. Without an ``OAuthExchange`` (no service token to audit with), every
    exchange is ``egress.unreachable``: nothing goes out unaudited."""

    def __init__(
        self, proxy: EgressProxy, boxes: BoxService, oauth: OAuthExchange | None = None
    ) -> None:
        self._proxy = proxy
        self._boxes = boxes
        self._oauth = oauth

    def __repr__(self) -> str:
        return "RunnerInternal()"

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        return await self._proxy.proxy_fetch(request)

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        if self._oauth is None:
            raise unreachable()
        # The adapter has checked both already; the exchange holds them again from what it bound.
        return await self._oauth.oauth_exchange(
            request, caller=current_service.get(), credential=current_tenant_context.get()
        )

    async def start_box(self, request: BoxSpec) -> Box:
        return await self._boxes.start_box(_bound(), request)

    async def stop_box(self, request: StopBoxRequest) -> BoxStopped:
        await self._boxes.stop_box(_bound(), request.box_id, request.reason)
        return BoxStopped()

    async def snapshot_workspace(self, request: SnapshotWorkspaceRequest) -> WorkspaceSnapshot:
        return await self._boxes.snapshot_workspace(_bound(), request.box_id, request.fencing)

    async def begin_input(self, request: BeginInputRequest) -> InputBegun:
        """oaf-runner#94: only service ``orchestrator`` reaches this (the declaration's callers,
        held by the adapter), never a box: the internal listener is not on a run network."""
        await self._boxes.begin_input(
            _bound(), request.box_id, request.fencing, request.input_seq, request.model_calls_used
        )
        return InputBegun()
