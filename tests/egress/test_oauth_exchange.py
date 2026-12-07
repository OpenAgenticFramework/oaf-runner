# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``proxy_fetch`` mode ``oauth_exchange`` (P3-2e; ruling R28; ``egress.oauth_exchange``).

No database: the allowlist reader is given directly, as the ``tenants: all`` entries with route
kind ``oauth`` the store would answer. Every token endpoint is a local TLS server reached only
through ``MappingBackend``, from the exact address the check returned.
"""

import base64
import logging
import tempfile
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from oaf_kernel.contracts.m10_runner import EgressAllowlistEntry
from oaf_kernel.errors import ApiError
from pydantic import ValidationError

from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.egress.oauth_exchange import OAuthExchange, OAuthExchangeRequest
from oaf_runner.egress.proxy import EgressProxy
from tests.boxes.doubles import run_context
from tests.support import Authority, MappingBackend, Reply, StubDNS, Upstream, make_ca

PUBLIC = "93.184.215.30"
PRIVATE = "10.20.30.40"
TOKEN_HOST = "oauth2.example.com"
INSIDE_HOST = "idp.corp.example"
FLOW = "oaf_" + "f1" * 16
CLIENT_SECRET = "cs-PLANTED-oauth-7c1e"
CODE = "code-PLANTED-4411"


@dataclass
class Audit:
    flows: list[str] = field(default_factory=list)
    fail: bool = False

    async def __call__(self, flow_id: str) -> None:
        if self.fail:
            raise RuntimeError("audit store unavailable")
        self.flows.append(flow_id)


@dataclass
class World:
    ca: Authority
    dns: StubDNS
    backend: MappingBackend
    audit: Audit
    entries: list[EgressAllowlistEntry]
    exchange: OAuthExchange


@pytest.fixture
def ca() -> Iterator[Authority]:
    with tempfile.TemporaryDirectory() as tmp:
        yield make_ca(Path(tmp), [TOKEN_HOST, INSIDE_HOST])


@pytest.fixture
def w(ca: Authority) -> World:
    dns = StubDNS({TOKEN_HOST: [PUBLIC], INSIDE_HOST: [PRIVATE]})
    backend = MappingBackend()
    proxy = EgressProxy(
        store=AllowlistStore(),
        platform_networks=[],
        resolve=dns,
        network_backend=backend,
        ssl_context=ca.client,
    )
    audit = Audit()
    entries: list[EgressAllowlistEntry] = []

    async def allowlist() -> Allowlist:
        # Every entry, a tenant's included: ``for_fetch(tenant_id=None, ...)`` already leaves a
        # tenant's out, and the check must refuse one by itself as well (the mode has no tenant).
        return Allowlist(entries)

    return World(
        ca, dns, backend, audit, entries, OAuthExchange(proxy, allowlist=allowlist, audit=audit)
    )


@pytest.fixture
async def endpoint(w: World) -> AsyncIterator[Upstream]:
    reply = Reply(200, [("content-type", "application/json")], b'{"access_token":"at-PLANTED"}')
    async with Upstream(reply, tls=w.ca.server) as up:
        w.backend.route(PUBLIC, 443, up)
        yield up


def token_request(**kw: object) -> OAuthExchangeRequest:
    body = f"grant_type=authorization_code&code={CODE}".encode()
    return OAuthExchangeRequest.model_validate(
        {
            "flow_id": FLOW,
            "token_url": f"https://{TOKEN_HOST}/token",
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "injected_headers": {
                "authorization": "Basic "
                + base64.b64encode(f"cid:{CLIENT_SECRET}".encode()).decode()
            },
            "body": base64.b64encode(body).decode(),
            **kw,
        }
    )


async def unreachable(w: World, request: OAuthExchangeRequest) -> None:
    with pytest.raises(ApiError) as refused:
        await w.exchange.oauth_exchange(request, caller="api", credential=None)
    assert (refused.value.code, refused.value.status, refused.value.details) == (
        "egress.unreachable",
        502,
        {},
    )


async def test_proxy_fetch_oauth_exchange_mode_without_credential_only_from_oaf_api_post_no_redirect(  # noqa: E501 - the issue's name
    w: World, endpoint: Upstream, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    # From oaf-api, with no credential: one POST to the token endpoint, audited with the flow id.
    answer = await w.exchange.oauth_exchange(token_request(), caller="api", credential=None)
    assert (answer.status, answer.body) == (200, b'{"access_token":"at-PLANTED"}')
    (seen,) = endpoint.seen
    assert seen.method == "POST" and seen.target == "/token"
    assert CODE.encode() in seen.body
    basic = "Basic " + base64.b64encode(f"cid:{CLIENT_SECRET}".encode()).decode()
    assert seen.header("authorization") == basic  # client_secret_basic, the one injected header
    assert w.audit.flows == [FLOW]

    # Only from oaf-api's service identity.
    for caller in ("triggers", "orchestrator", "runner", None):
        with pytest.raises(ApiError) as refused:
            await w.exchange.oauth_exchange(token_request(), caller=caller, credential=None)
        assert refused.value.code == "auth.forbidden"
    # Never under a credential: a tenant's session or the flow's job is not this mode.
    for kind in ("session", "job", "run"):
        ctx = run_context().model_copy(update={"credential": kind})
        with pytest.raises(ApiError) as refused:
            await w.exchange.oauth_exchange(token_request(), caller="api", credential=ctx)
        assert refused.value.code == "auth.credential_kind_not_accepted"
    # POST only, https only.
    for bad in ({"method": "GET"}, {"token_url": f"http://{TOKEN_HOST}/token"}):
        with pytest.raises(ValidationError):
            token_request(**bad)
    assert len(endpoint.seen) == 1 and w.audit.flows == [FLOW]  # none of those sent or audited

    # No redirect at all: a 3xx is unreachable, its Location neither followed nor returned.
    endpoint_reply = endpoint
    async with Upstream(Reply(body=b"inside"), tls=w.ca.server) as inside:
        w.backend.route(PRIVATE, 443, inside)
        w.backend.route(PUBLIC, 443, endpoint_reply)
        for status in (301, 302, 303, 307, 308):
            async with Upstream(
                Reply(status, [("Location", f"https://{TOKEN_HOST}/elsewhere")]), tls=w.ca.server
            ) as redirecting:
                w.backend.route(PUBLIC, 443, redirecting)
                await unreachable(w, token_request())
                assert len(redirecting.seen) == 1
        assert inside.seen == []

    # Nothing the request carried reaches a log line.
    text = caplog.text
    assert CLIENT_SECRET not in text and CODE not in text
    assert base64.b64encode(f"cid:{CLIENT_SECRET}".encode()).decode() not in text


async def test_a_private_token_endpoint_needs_an_installation_wide_oauth_entry(
    w: World, ca: Authority
) -> None:
    async with Upstream(Reply(body=b'{"ok":1}'), tls=ca.server) as inside:
        w.backend.route(PRIVATE, 443, inside)
        request = token_request(token_url=f"https://{INSIDE_HOST}/token")
        await unreachable(w, request)
        # A tenant's own entry never applies: the mode has no tenant (minor m-F).
        w.entries.append(
            EgressAllowlistEntry(
                target=PRIVATE,
                port=443,
                tenants=["ten_" + "a" * 32],
                route_kinds=["oauth"],
                reason="planted",
            )
        )
        await unreachable(w, request)
        # An installation-wide entry for another route kind does not either.
        w.entries.append(
            EgressAllowlistEntry(
                target=PRIVATE, port=443, tenants="all", route_kinds=["mcp"], reason="planted"
            )
        )
        await unreachable(w, request)
        assert inside.seen == []
        # The control: tenants all, route kind oauth.
        w.entries.append(
            EgressAllowlistEntry(
                target=PRIVATE, port=443, tenants="all", route_kinds=["oauth"], reason="planted"
            )
        )
        answer = await w.exchange.oauth_exchange(request, caller="api", credential=None)
        assert answer.status == 200 and len(inside.seen) == 1


async def test_an_exchange_that_cannot_be_audited_is_never_sent(
    w: World, endpoint: Upstream
) -> None:
    w.audit.fail = True
    await unreachable(w, token_request())
    assert endpoint.seen == []


@pytest.mark.parametrize(
    "bad",
    [
        {"flow_id": "not-a-flow"},
        {"headers": {"cookie": "a=b"}},
        {"headers": {"x-api-key": "k"}},
        {"injected_headers": {"x-client-secret": "s"}},
        {"token_url": f"https://user:pw@{TOKEN_HOST}/token"},
        {"token_url": f"https://{TOKEN_HOST}/token#frag"},
        {"body": base64.b64encode(b"x" * (64 * 1024 + 1)).decode()},
        {"mode": "default"},
    ],
)
def test_the_request_carries_only_what_a_token_request_needs(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError) as refused:
        token_request(**bad)
    assert CLIENT_SECRET not in str(refused.value)
