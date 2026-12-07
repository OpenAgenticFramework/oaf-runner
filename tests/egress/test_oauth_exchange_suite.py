# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10OAuthExchangeSuite`` against the runner's own ``oauth_exchange`` (oaf-kernel#185).

``internal(service)`` is ``RunnerInternal.oauth_exchange`` -- what the listener mounts -- with
``service`` bound as the adapter's ``current_service`` and no credential, over the real
``OAuthExchange`` and ``EgressProxy.fetch_once``. Each token endpoint is a local TLS server reached
only through ``MappingBackend`` from the address the check returned; the allowlist reader hands the
check every entry, a tenant's included, so the check's own refusal of one is what is measured.
That the adapter refuses another caller and a forwarded credential before the handler is measured
over the wire in ``tests/test_oauth_exchange_listener.py``.
"""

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
    OAuthExchangeRequest,
    OutboundResponse,
    RunnerInternalV1,
)
from oaf_kernel.ids import new_id
from oaf_kernel.internal import current_service
from oaf_kernel.testing.m10_runner import ExchangeSeen, M10OAuthExchangeSuite

from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.egress.oauth_exchange import OAuthExchange
from oaf_runner.egress.proxy import EgressProxy
from oaf_runner.internal import RunnerInternal
from tests.boxes.doubles import idle_boxes
from tests.support import MappingBackend, Reply, Seen, StubDNS, Upstream, make_ca

#: The suite's hosts, each with an address of its own; ``private`` moves one to a refused range.
HOSTS = {
    "oauth.example.test": "93.184.215.40",
    "elsewhere.example.test": "93.184.215.41",
    "idp.internal.test": "93.184.215.42",
}
PRIVATE = "10.20.30.41"
_PLAIN = {"content-type", "accept"}


class _AsService:
    def __init__(self, internal: RunnerInternal, service: str) -> None:
        self._internal = internal
        self._service = service

    async def oauth_exchange(self, request: OAuthExchangeRequest) -> OutboundResponse:
        token = current_service.set(self._service)
        try:
            return await self._internal.oauth_exchange(request)
        finally:
            current_service.reset(token)


class RunnerOAuthHarness:
    kind: Literal["fake"] = "fake"

    def __init__(self, tmp: Path, stack: AsyncExitStack) -> None:
        self._stack = stack
        self.ca = make_ca(tmp, list(HOSTS))
        self.dns = StubDNS(dict((h, [a]) for h, a in HOSTS.items()))
        self.backend = MappingBackend()
        self.replies: dict[str, Reply] = {}
        self.seen: list[ExchangeSeen] = []
        self.flows: list[str] = []
        self.entries: list[EgressAllowlistEntry] = []
        self.audit_fails = False
        self.upstreams: dict[str, Upstream] = {}
        proxy = EgressProxy(
            store=AllowlistStore(),
            platform_networks=[],
            resolve=self.dns,
            network_backend=self.backend,
            ssl_context=self.ca.client,
        )

        async def allowlist() -> Allowlist:
            return Allowlist(list(self.entries))

        async def audit(flow_id: str) -> None:
            if self.audit_fails:
                raise RuntimeError("audit store unavailable")
            self.flows.append(flow_id)

        self.internal_impl = RunnerInternal(
            proxy, idle_boxes().service, OAuthExchange(proxy, allowlist=allowlist, audit=audit)
        )

    async def start(self) -> None:
        for host, address in HOSTS.items():
            up = await self._stack.enter_async_context(
                Upstream(self._handler(host), tls=self.ca.server)
            )
            self.upstreams[host] = up
            self.backend.route(address, 443, up)
            if host == "idp.internal.test":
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
            tenant_id=tenant,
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
        self.dns.table[host] = [PRIVATE if private else HOSTS[host]]

    async def allow(self, host: str, *, tenant: str | None, route_kind: str) -> None:
        # The entry names the address the host resolves to now, as an operator's entry would.
        (address,) = self.dns.table[host]
        self.entries.append(
            EgressAllowlistEntry(
                target=str(address),
                port=443,
                tenants="all" if tenant is None else ["ten_" + "e" * 32],
                route_kinds=[route_kind],  # type: ignore[list-item]
                reason="planted",
            )
        )

    async def fail_audit(self) -> None:
        self.audit_fails = True

    async def sent(self) -> list[ExchangeSeen]:
        return list(self.seen)

    async def audited(self) -> list[str]:
        return list(self.flows)


@pytest.fixture
async def harness() -> AsyncIterator[RunnerOAuthHarness]:
    with tempfile.TemporaryDirectory() as tmp:
        async with AsyncExitStack() as stack:
            built = RunnerOAuthHarness(Path(tmp), stack)
            await built.start()
            yield built


class TestRunnerOAuthExchange(M10OAuthExchangeSuite):
    """M10 section 7 *``oauth_exchange``* on the handler the listener mounts."""


async def test_with_no_exchange_built_every_call_is_unreachable_and_nothing_is_sent(
    harness: RunnerOAuthHarness,
) -> None:
    """No service token, no audit: ``RunnerInternal`` without an ``OAuthExchange`` sends nothing."""
    from oaf_kernel.errors import ApiError

    from oaf_runner.internal import RunnerInternal as Bare

    bare = Bare(object(), idle_boxes().service)  # type: ignore[arg-type]
    request = OAuthExchangeRequest.model_validate(
        {"flow_id": "oaf_" + "f" * 32, "token_url": "https://oauth.example.test/token", "body": ""}
    )
    with pytest.raises(ApiError) as refused:
        await _AsService(bare, "api").oauth_exchange(request)
    assert refused.value.code == "egress.unreachable"
    assert harness.seen == []


async def test_the_m13_audit_names_the_flow_alone_under_a_fresh_key_each_time() -> None:
    from oaf_kernel.contracts.m13_observability import RecordInstallationAudit
    from oaf_kernel.internal.idempotency import bound_idempotency_key

    from oaf_runner.egress.oauth_exchange import OAUTH_AUDIT_ACTION, M13ExchangeAudit

    class Recorder:
        def __init__(self) -> None:
            self.seen: list[tuple[RecordInstallationAudit, str | None]] = []

        async def record_installation_audit(self, request: RecordInstallationAudit) -> None:
            self.seen.append((request, bound_idempotency_key()))

    recorder = Recorder()
    audit = M13ExchangeAudit(recorder)  # type: ignore[arg-type]
    flow = "oaf_" + "d" * 32
    await audit(flow)
    await audit(flow)
    (first, key_a), (_, key_b) = recorder.seen
    entry = first.entry
    assert (entry.scope, entry.tenant_id, entry.source) == ("installation", None, "system")
    assert (entry.action, entry.target_kind, entry.target_id) == (
        OAUTH_AUDIT_ACTION,
        "oauth_flow",
        flow,
    )
    assert entry.before is None and entry.after is None
    # A second exchange of the same flow is a record of its own, never deduplicated into the first.
    assert key_a is not None and key_b is not None and key_a != key_b
