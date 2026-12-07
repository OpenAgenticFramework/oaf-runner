# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerInternalV1.oauth_exchange`` over the internal listener and a real database
(oaf-kernel#185).

The kernel's adapter on ``create_internal_app``: a service token checked by
``oaf.verify_service_token``, the operation declared for caller ``api`` with no credential kind, so
another caller and a forwarded credential are refused before the handler runs, and the handler
runs on the adapter's no-tenant transaction, where ``connection_allowlist`` reads
``m10_runner.egress_allowlist`` as ``oaf_worker``. The allowlist is written through
``updateEgressAllowlist`` on ``create_app``, as the gateway forwards it.
"""

import base64
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.app import create_app, create_internal_app
from oaf_runner.egress.allowlist import AllowlistStore
from oaf_runner.egress.oauth_exchange import OAuthExchange, connection_allowlist
from oaf_runner.egress.proxy import EgressProxy
from oaf_runner.settings import Settings

from .boxes.doubles import idle_boxes
from .conftest import Rows
from .support import Authority, MappingBackend, Reply, StubDNS, Upstream, make_ca
from .test_proxy_fetch import RecordingAudit

EXCHANGE = "/internal/m10/v1/oauth_exchange"
ALLOWLIST = "/v1/operator/egress-allowlist"
PUBLIC = "93.184.215.50"
INSIDE = "10.20.30.50"
TOKEN_HOST = "oauth2.example.com"
INSIDE_HOST = "idp.corp.example"
FLOW = "oaf_" + "c4" * 16
TOKENS = b'{"access_token":"at-PLANTED-listener"}'


class Flows:
    def __init__(self) -> None:
        self.flows: list[str] = []

    async def __call__(self, flow_id: str) -> None:
        self.flows.append(flow_id)


@dataclass
class World:
    rows: Rows
    backend: MappingBackend
    internal: httpx.AsyncClient
    service: httpx.AsyncClient
    flows: Flows
    ca: Authority

    async def exchange(
        self, url: str, *, caller: str = "api", headers: dict[str, str] | None = None
    ) -> httpx.Response:
        body = {
            "flow_id": FLOW,
            "token_url": url,
            "headers": {"content-type": "application/x-www-form-urlencoded"},
            "injected_headers": {"authorization": "Basic Y2lkOmNzLVBMQU5URUQ="},
            "body": base64.b64encode(b"grant_type=authorization_code&code=PLANTED").decode(),
        }
        sent = {"Authorization": f"Service {self.rows.service(caller)}", **(headers or {})}
        return await self.internal.post(EXCHANGE, json=body, headers=sent)

    async def allow(self, **entry: Any) -> None:
        fields: dict[str, Any] = {
            "target": INSIDE,
            "port": 443,
            "tenants": "all",
            "route_kinds": ["oauth"],
            "reason": "on-premises identity provider",
        }
        fields.update(entry)
        operator = self.rows.operator()
        answer = await self.service.put(
            ALLOWLIST,
            json={"entries": [fields]},
            headers={"Authorization": f"Service {self.rows.service('api')}", **operator.behalf()},
        )
        assert answer.status_code == 200, answer.text


@pytest.fixture
async def world(rows: Rows, engine: AsyncEngine) -> AsyncIterator[World]:
    with tempfile.TemporaryDirectory() as tmp:
        ca = make_ca(Path(tmp), [TOKEN_HOST, INSIDE_HOST])
        backend = MappingBackend()
        settings = Settings(bind_address="127.0.0.1", egress_platform_networks=["172.30.0.0/16"])
        proxy = EgressProxy(
            store=AllowlistStore(),
            platform_networks=settings.platform_networks(),
            resolve=StubDNS({TOKEN_HOST: [PUBLIC], INSIDE_HOST: [INSIDE]}),
            network_backend=backend,
            ssl_context=ca.client,
        )
        flows = Flows()
        oauth = OAuthExchange(proxy, allowlist=connection_allowlist(AllowlistStore()), audit=flows)
        internal = create_internal_app(
            settings, engine=engine, proxy=proxy, boxes=idle_boxes(), oauth=oauth
        )
        service = create_app(settings, engine=engine, audit=RecordingAudit())
        async with (
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=internal, raise_app_exceptions=False),
                base_url="http://runner",
            ) as internal_client,
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=service, raise_app_exceptions=False),
                base_url="http://runner",
            ) as service_client,
        ):
            yield World(rows, backend, internal_client, service_client, flows, ca)


def _code(response: httpx.Response) -> str:
    return str(response.json()["error"]["code"])


async def test_oauth_exchange_is_served_to_api_alone_with_no_credential(world: World) -> None:
    reply = Reply(200, [("content-type", "application/json")], TOKENS)
    async with Upstream(reply, tls=world.ca.server) as endpoint:
        world.backend.route(PUBLIC, 443, endpoint)
        url = f"https://{TOKEN_HOST}/token"

        # Another caller, and api forwarding a credential: refused before the handler.
        for caller in ("orchestrator", "triggers"):
            refused = await world.exchange(url, caller=caller)
            assert (refused.status_code, _code(refused)) == (403, "auth.forbidden"), caller
        forwarded = await world.exchange(url, headers=world.rows.credential("session").behalf())
        assert _code(forwarded) == "auth.credential_kind_not_accepted"
        assert endpoint.seen == [] and world.flows.flows == []

        # Control: api with no credential. One POST, audited first; the answer crosses whole.
        answer = await world.exchange(url)
        assert answer.status_code == 200, answer.text
        assert base64.b64decode(answer.json()["body"]) == TOKENS
        (seen,) = endpoint.seen
        assert (seen.method, seen.target) == ("POST", "/token")
        assert seen.header("authorization") == "Basic Y2lkOmNzLVBMQU5URUQ="
        assert world.flows.flows == [FLOW]


async def test_a_private_token_endpoint_needs_an_installation_wide_oauth_entry_in_the_table(
    world: World,
) -> None:
    """The allowlist is read on the adapter's no-tenant transaction: a tenant's entry and an
    installation-wide entry of another route kind never admit; ``tenants: all`` with ``oauth``
    does."""
    reply = Reply(200, [("content-type", "application/json")], TOKENS)
    async with Upstream(reply, tls=world.ca.server) as endpoint:
        world.backend.route(INSIDE, 443, endpoint)
        url = f"https://{INSIDE_HOST}/token"
        assert _code(await world.exchange(url)) == "egress.unreachable"
        await world.allow(tenants=[world.rows.credential("session").tenant_id])
        assert _code(await world.exchange(url)) == "egress.unreachable"
        await world.allow(route_kinds=["mcp"])
        assert _code(await world.exchange(url)) == "egress.unreachable"
        assert endpoint.seen == []
        await world.allow()
        answer = await world.exchange(url)
        assert answer.status_code == 200, answer.text
        assert len(endpoint.seen) == 1
