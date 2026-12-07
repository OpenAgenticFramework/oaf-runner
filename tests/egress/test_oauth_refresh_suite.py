# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10OAuthRefreshFetchSuite`` against the runner's own ``proxy_fetch`` (oaf-kernel#187).

The token refresh is ``proxy_fetch`` route kind ``oauth``: one POST, from ``api`` under the
refresh job's ``job`` credential, that follows no redirect. ``internal(service)`` is
``RunnerInternal.proxy_fetch`` -- what the listener mounts -- with ``service`` bound as the
adapter's ``current_service`` and the credential the suite binds (``bind_credential``) as the
adapter's tenant context, over the real ``EgressProxy``. Each token endpoint is a local TLS server
reached only through ``MappingBackend`` from the address the check returned. The allowlist reader
hands the check every entry, other tenants' included, so the check's own refusal of one is what is
measured; that the adapter refuses another caller over the wire is the kernel's listener test.
"""

import hashlib
import tempfile
from collections.abc import AsyncIterator, Mapping
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import (
    EgressAllowlistEntry,
    OutboundRequest,
    OutboundResponse,
    RouteKind,
    RunnerInternalV1,
)
from oaf_kernel.ids import new_id
from oaf_kernel.internal import current_connection, current_service
from oaf_kernel.testing.m10_runner import ExchangeSeen, M10OAuthRefreshFetchSuite

from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.egress.proxy import EgressProxy
from oaf_runner.internal import RunnerInternal
from tests.boxes.doubles import idle_boxes
from tests.support import MappingBackend, Reply, Seen, StubDNS, Upstream, make_ca

#: The suite's hosts, each with an address of its own; ``private`` moves one to a refused range.
HOSTS = {
    "oauth.example.test": "93.184.215.50",
    "elsewhere.example.test": "93.184.215.51",
    "idp.internal.test": "93.184.215.52",
}
PRIVATE = "10.20.30.51"
_PLAIN = {"content-type", "accept"}


def tenant_id(name: str) -> str:
    """The suite names tenants (``ten_m10_refresh_d``); the allowlist takes real tenant ids."""
    return "ten_" + hashlib.sha256(name.encode()).hexdigest()[:32]


class _EveryEntry(AllowlistStore):
    """``for_fetch`` with no database: every entry, whatever tenant or route kind it names."""

    def __init__(self, entries: list[EgressAllowlistEntry]) -> None:
        super().__init__()
        self._entries = entries

    async def for_fetch(  # type: ignore[override]
        self, conn: Any, *, tenant_id: str | None, route_kind: RouteKind
    ) -> Allowlist:
        return Allowlist(list(self._entries))


class _AsService:
    """The adapter's bindings for one call: the calling service and a transaction's connection.
    The forwarded credential is whatever the suite bound with ``bind_credential``."""

    def __init__(self, internal: RunnerInternal, service: str) -> None:
        self._internal = internal
        self._service = service

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        service = current_service.set(self._service)
        connection = current_connection.set(object())  # type: ignore[arg-type]
        try:
            return await self._internal.proxy_fetch(request)
        finally:
            current_connection.reset(connection)
            current_service.reset(service)


class RunnerRefreshHarness:
    kind: Literal["fake"] = "fake"

    def __init__(
        self,
        tmp: Path,
        stack: AsyncExitStack,
        hosts: Mapping[str, str] = HOSTS,
        private_host: str = "idp.internal.test",
    ) -> None:
        # ``hosts`` and ``private_host`` let another suite on the same handler name its own
        # servers (``test_chat_delivery_suite.py``); ``private_host`` is also served on PRIVATE.
        self._stack = stack
        self.hosts = dict(hosts)
        self.private_host = private_host
        self.ca = make_ca(tmp, list(self.hosts))
        self.dns = StubDNS(dict((h, [a]) for h, a in self.hosts.items()))
        self.backend = MappingBackend()
        self.replies: dict[str, Reply] = {}
        self.seen: list[ExchangeSeen] = []
        self.entries: list[EgressAllowlistEntry] = []
        proxy = EgressProxy(
            store=_EveryEntry(self.entries),
            platform_networks=[],
            resolve=self.dns,
            network_backend=self.backend,
            ssl_context=self.ca.client,
        )
        self.internal_impl = RunnerInternal(proxy, idle_boxes().service)

    async def start(self) -> None:
        for host, address in self.hosts.items():
            up = await self._stack.enter_async_context(
                Upstream(self._handler(host), tls=self.ca.server)
            )
            self.backend.route(address, 443, up)
            if host == self.private_host:
                self.backend.route(PRIVATE, 443, up)

    def _handler(self, host: str) -> Any:
        def handle(seen: Seen) -> Reply:
            headers = {k.lower(): v for k, v in seen.headers}
            self.seen.append(
                ExchangeSeen(
                    url=f"https://{host}{seen.target}",
                    method=seen.method,
                    headers={k: v for k, v in headers.items() if k in _PLAIN},
                    injected={k: v for k, v in headers.items() if k == "authorization"},
                    body=seen.body,
                )
            )
            return self.replies.get(host, Reply(404))

        return handle

    async def context(self, tenant: str, kind: Any, role: Any = None) -> TenantContext:
        return TenantContext(
            tenant_id=tenant_id(tenant),
            actor=Actor(kind="user", id=new_id("usr")),
            credential=kind,
            credential_hash="0" * 64,
            source="ui",
            request_id=new_id("req"),
        )

    def internal(self, service: str) -> RunnerInternalV1:
        return _AsService(self.internal_impl, service)  # type: ignore[return-value]

    async def serve(
        self,
        url: str,
        *,
        status: int = 200,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
        private: bool = False,
    ) -> None:
        host = urlsplit(url).hostname or ""
        self.replies[host] = Reply(status, list((headers or {}).items()), body)
        self.dns.table[host] = [PRIVATE if private else self.hosts[host]]

    async def allow(self, host: str, *, tenant: str | None, route_kind: str) -> None:
        # The entry names the address the host resolves to now, as an operator's entry would.
        (address,) = self.dns.table[host]
        self.entries.append(
            EgressAllowlistEntry(
                target=str(address),
                port=443,
                tenants="all" if tenant is None else [tenant_id(tenant)],
                route_kinds=[route_kind],  # type: ignore[list-item]
                reason="planted",
            )
        )

    async def fail_audit(self) -> None:  # the refresh is not audited per call
        raise NotImplementedError

    async def sent(self) -> list[ExchangeSeen]:
        return list(self.seen)

    async def audited(self) -> list[str]:
        return []


@pytest.fixture
async def harness() -> AsyncIterator[RunnerRefreshHarness]:
    with tempfile.TemporaryDirectory() as tmp:
        async with AsyncExitStack() as stack:
            built = RunnerRefreshHarness(Path(tmp), stack)
            await built.start()
            yield built


class TestRunnerOAuthRefreshFetch(M10OAuthRefreshFetchSuite):
    """M10 section 7 *The token refresh* on the handler the listener mounts."""


async def test_a_refresh_past_its_deadline_sends_nothing(harness: RunnerRefreshHarness) -> None:
    """The no-redirect path keeps ``proxy_fetch``'s deadline: with none of it left, nothing is
    sent and the answer is the one ``egress.unreachable``."""
    import time

    from oaf_kernel.db import bind_credential
    from oaf_kernel.errors import ApiError
    from oaf_kernel.internal import call_deadline

    await harness.serve("https://oauth.example.test/token", body=b"{}")
    job = await harness.context("ten_m10_refresh_deadline", "job")
    request = OutboundRequest.model_validate(
        {
            "method": "POST",
            "url": "https://oauth.example.test/token",
            "route_kind": "oauth",
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "body": "",
        }
    )
    token = call_deadline.set(time.time())
    try:
        with bind_credential(job), pytest.raises(ApiError) as refused:
            await harness.internal("api").proxy_fetch(request)
    finally:
        call_deadline.reset(token)
    assert refused.value.code == "egress.unreachable"
    assert harness.seen == []
    with bind_credential(job):
        answer = await harness.internal("api").proxy_fetch(request)
    assert answer.status == 200 and len(harness.seen) == 1
