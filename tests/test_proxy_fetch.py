# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10's phase 1 tests (contract section 7), over the real listeners and a real database.

``proxy_fetch`` is called through the kernel's adapter on ``create_internal_app``, exactly as
oaf-api's M04 will call it: a service token checked by ``oaf.verify_service_token``, a forwarded
credential checked by ``oaf.current_credential_kind`` in a scoped transaction, and the allowlist
read from ``m10_runner.egress_allowlist``. The allowlist itself is written through
``updateEgressAllowlist`` on ``create_app``, as the gateway forwards it.

Every upstream is a local server, reachable only through ``MappingBackend`` from the exact
address a test routes; a DNS stub answers every name.
"""

import base64
import logging
import tempfile
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m10_runner import (
    HostImage,
    RunnerCapacity,
    RunnerCheck,
    RunnerProblem,
    RunningImages,
    RunningImagesQuery,
    RunningService,
)
from oaf_kernel.ids import from_uuid
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.app import create_app, create_internal_app
from oaf_runner.egress.allowlist import AllowlistStore
from oaf_runner.egress.proxy import EgressProxy
from oaf_runner.settings import Settings

from .boxes.doubles import idle_boxes
from .conftest import Credential, Rows
from .support import MappingBackend, Reply, StubDNS, Upstream, make_ca

FETCH = "/internal/m10/v1/proxy_fetch"
ALLOWLIST = "/v1/operator/egress-allowlist"
PUBLIC_A = "93.184.215.14"
PUBLIC_B = "93.184.215.15"
OLLAMA = "10.20.30.40"


class RecordingAudit:
    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []
        self.fail = False

    async def record(self, entry: AuditEntry) -> None:
        if self.fail:
            raise RuntimeError("audit unavailable")
        self.entries.append(entry)


@dataclass
class World:
    rows: Rows
    dns: StubDNS
    backend: MappingBackend
    internal: httpx.AsyncClient
    service: httpx.AsyncClient
    audit: RecordingAudit

    async def fetch(
        self,
        credential: Credential,
        request: dict[str, Any],
        *,
        caller: str = "api",
        deadline: float | None = None,
    ) -> httpx.Response:
        headers = {"Authorization": f"Service {self.rows.service(caller)}", **credential.behalf()}
        if deadline is not None:
            headers["OAF-Deadline"] = repr(deadline)
        return await self.internal.post(
            FETCH, json={"route_kind": "key_test", **request}, headers=headers
        )

    async def operator(
        self,
        method: str,
        credential: Credential | None,
        entries: list[dict[str, Any]] | None = None,
        *,
        caller: str | None = "api",
    ) -> httpx.Response:
        headers: dict[str, str] = {}
        if caller is not None:
            headers["Authorization"] = f"Service {self.rows.service(caller)}"
        if credential is not None:
            headers.update(credential.behalf())
        body = None if entries is None else {"entries": entries}
        return await self.service.request(method, ALLOWLIST, json=body, headers=headers)

    async def allow(self, operator: Credential, *entries: dict[str, Any]) -> None:
        answer = await self.operator("PUT", operator, list(entries))
        assert answer.status_code == 200, answer.text


def body(response: httpx.Response) -> bytes:
    return base64.b64decode(response.json()["body"])


def code(response: httpx.Response) -> str:
    return str(response.json()["error"]["code"])


def is_unreachable(response: httpx.Response) -> bool:
    error = response.json().get("error", {})
    return response.status_code == 502 and error.get("code") == "egress.unreachable"


def _world(rows: Rows, engine: AsyncEngine, *, ssl_context: Any = None) -> World:
    dns = StubDNS({"api.provider.example": [PUBLIC_A], "b.example": [PUBLIC_B]})
    backend = MappingBackend()
    settings = Settings(bind_address="127.0.0.1", egress_platform_networks=["172.30.0.0/16"])
    proxy = EgressProxy(
        store=AllowlistStore(),
        platform_networks=settings.platform_networks(),
        resolve=dns,
        network_backend=backend,
        ssl_context=ssl_context,
    )
    audit = RecordingAudit()
    internal = create_internal_app(settings, engine=engine, proxy=proxy, boxes=idle_boxes())
    service = create_app(settings, engine=engine, audit=audit)
    return World(
        rows,
        dns,
        backend,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=internal, raise_app_exceptions=False),
            base_url="http://runner",
        ),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=service, raise_app_exceptions=False),
            base_url="http://runner",
        ),
        audit,
    )


@pytest.fixture
async def world(rows: Rows, engine: AsyncEngine) -> AsyncIterator[World]:
    built = _world(rows, engine)
    try:
        yield built
    finally:
        await built.internal.aclose()
        await built.service.aclose()


def entry(**kw: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "target": OLLAMA,
        "port": 11434,
        "tenants": "all",
        "route_kinds": ["key_test"],
        "reason": "on-premises Ollama",
    }
    fields.update(kw)
    return fields


# ------------------------------------------------------------------------------------------------


async def test_proxy_fetch_serves_key_test_post_under_session_and_api_key(world: World) -> None:
    def provider(seen: Any) -> Reply:
        return Reply(
            200,
            [("Content-Type", "application/json"), ("Set-Cookie", "t=1"), ("X-Request-Id", "r")],
            b'{"ok": true}',
        )

    async with Upstream(provider) as upstream:
        world.backend.route(PUBLIC_A, 80, upstream)
        for kind in ("session", "api_key"):
            credential = world.rows.credential(kind)
            answer = await world.fetch(
                credential,
                {
                    "method": "POST",
                    "url": "http://api.provider.example/v1/messages",
                    "headers": {
                        "content-type": "application/json",
                        "anthropic-version": "2023-06-01",
                    },
                    "injected_headers": {"x-api-key": f"sk-test-{kind}-0123456789"},
                    "body": base64.b64encode(b'{"max_tokens": 1}').decode(),
                },
            )
            assert answer.status_code == 200, answer.text
            assert answer.json()["status"] == 200
            assert answer.json()["headers"] == {"content-type": "application/json"}
            assert body(answer) == b'{"ok": true}'
            seen = upstream.seen[-1]
            assert (seen.method, seen.target, seen.body) == (
                "POST",
                "/v1/messages",
                b'{"max_tokens": 1}',
            )
            assert seen.header("x-api-key") == f"sk-test-{kind}-0123456789"
            assert seen.header("host") == "api.provider.example"
            assert seen.header("anthropic-version") == "2023-06-01"
        # A provider's own refusal is an answer, not an error.
    async with Upstream(Reply(401, [("Content-Type", "application/json")], b"{}")) as upstream:
        world.backend.route(PUBLIC_A, 80, upstream)
        answer = await world.fetch(
            world.rows.credential("session"),
            {"method": "GET", "url": "http://api.provider.example/v1/models"},
        )
        assert (answer.status_code, answer.json()["status"]) == (200, 401)
    # Kinds no row admits for a key test, and a dead credential, are refused; a ``job`` is
    # admitted only for ``watcher`` (tests/test_proxy_fetch_job.py).
    for kind in ("run", "job", "delegation"):
        refused = await world.fetch(
            world.rows.credential(kind), {"method": "GET", "url": "http://api.provider.example/"}
        )
        assert (refused.status_code, code(refused)) == (403, "auth.credential_kind_not_accepted")
    dead = world.rows.credential("session")
    world.rows.revoke(dead)
    refused = await world.fetch(dead, {"method": "GET", "url": "http://api.provider.example/"})
    assert refused.status_code in (401, 403)
    assert len(upstream.seen) == 1


REFUSED_TARGETS = [
    "10.0.0.5",
    "172.16.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "127.0.0.1",
    "0.0.0.0",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
    "::1",
    "fe80::1",
    "fc00::1",
    "fec0::1",
    "224.0.0.1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a9fe:a9fe",
    "2002:7f00:1::1",
    "172.30.0.9",  # a per-run network: platform-internal
]


async def test_proxy_fetch_refuses_private_loopback_link_local_and_internal_ranges_and_redirects_to_them(  # noqa: E501 (the contract names it)
    world: World,
) -> None:
    credential = world.rows.credential("session")
    # A name that resolves to each refused address, and the address itself as a URL literal.
    for address in REFUSED_TARGETS:
        world.dns.table["internal.example"] = [address]
        literal = f"[{address}]" if ":" in address else address
        for url in ("http://internal.example/", f"http://{literal}/"):
            answer = await world.fetch(credential, {"method": "GET", "url": url})
            assert is_unreachable(answer), (address, url, answer.text)
    # Other spellings of loopback, read by the resolver as the address the socket would use.
    for url in ("http://2130706433/", "http://0x7f.1/", "http://127.1/", "http://0177.0.0.1/"):
        assert is_unreachable(await world.fetch(credential, {"method": "GET", "url": url})), url
    # A name with one public and one private address is refused as a whole.
    world.dns.table["mixed.example"] = [PUBLIC_A, "10.0.0.5"]
    assert is_unreachable(
        await world.fetch(credential, {"method": "GET", "url": "http://mixed.example/"})
    )
    assert world.backend.connects == []

    # Redirects to each refused range, absolute and by name, are refused on that hop.
    world.dns.table["internal.example"] = ["10.0.0.5"]
    for location in (
        "http://internal.example/admin",
        "http://127.0.0.1/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "http://172.30.0.9:9000/internal/",
    ):
        async with Upstream(Reply(302, [("Location", location)])) as upstream:
            world.backend.route(PUBLIC_A, 80, upstream)
            world.backend.connects.clear()
            answer = await world.fetch(
                credential, {"method": "GET", "url": "http://api.provider.example/start"}
            )
            assert is_unreachable(answer), location
            assert world.backend.connects == [(PUBLIC_A, 80)]


async def test_proxy_fetch_connects_only_to_the_checked_address(
    rows: Rows, engine: AsyncEngine
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        ca = make_ca(Path(tmp), ["api.provider.example", "rebind.example"])
        world = _world(rows, engine, ssl_context=ca.client)
        try:
            credential = rows.credential("session")
            # First lookup public, every later one loopback: the fetch reaches the first only.
            world.dns.table["rebind.example"] = [[PUBLIC_A], ["127.0.0.1"]]
            async with Upstream(Reply(body=b"public"), tls=ca.server) as upstream:
                world.backend.route(PUBLIC_A, 443, upstream)
                world.backend.route(
                    "127.0.0.1", 443, upstream
                )  # reachable, so only the check stops it
                answer = await world.fetch(
                    credential, {"method": "GET", "url": "https://rebind.example/x"}
                )
                assert answer.status_code == 200, answer.text
                assert body(answer) == b"public"
                assert world.backend.connects == [(PUBLIC_A, 443)]
                assert world.dns.calls == ["rebind.example"]
                # TLS kept the URL's host: SNI, certificate check and Host all name it.
                assert upstream.sni == ["rebind.example"]
                assert upstream.seen[0].header("host") == "rebind.example"

            # Each hop is resolved and checked again: a redirect after the rebind is refused.
            async with Upstream(Reply(302, [("Location", "/again")]), tls=ca.server) as upstream:
                world.backend.route(PUBLIC_A, 443, upstream)
                world.backend.route("127.0.0.1", 443, upstream)
                world.backend.connects.clear()
                answer = await world.fetch(
                    credential, {"method": "GET", "url": "https://rebind.example/x"}
                )
                assert is_unreachable(answer)
                assert world.backend.connects == []  # the second lookup is loopback: no connect

            world.dns.table["rebind.example"] = [[PUBLIC_A], ["127.0.0.1"]]
            world.dns._turn.clear()
            async with Upstream(Reply(302, [("Location", "/again")]), tls=ca.server) as upstream:
                world.backend.route(PUBLIC_A, 443, upstream)
                world.backend.route("127.0.0.1", 443, upstream)
                world.backend.connects.clear()
                answer = await world.fetch(
                    credential, {"method": "GET", "url": "https://rebind.example/x"}
                )
                assert is_unreachable(answer)
                assert world.backend.connects == [(PUBLIC_A, 443)]
                assert len(upstream.seen) == 1

            # A certificate for another name is refused even at the checked address.
            world.dns.table["other.example"] = [PUBLIC_A]
            async with Upstream(Reply(body=b"x"), tls=ca.server) as upstream:
                world.backend.route(PUBLIC_A, 443, upstream)
                answer = await world.fetch(
                    credential, {"method": "GET", "url": "https://other.example/"}
                )
                assert is_unreachable(answer)
                assert upstream.seen == []
        finally:
            await world.internal.aclose()
            await world.service.aclose()


async def test_proxy_fetch_refused_and_unreachable_answer_the_same_error(
    rows: Rows, engine: AsyncEngine
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        ca = make_ca(Path(tmp), ["someone-else.example"])
        world = _world(rows, engine, ssl_context=ca.client)
        try:
            credential = rows.credential("session")
            world.dns.table.update(
                {
                    "refused.example": ["10.0.0.5"],
                    "closed.example": [PUBLIC_B],  # no route: the connection is refused
                    "tls.example": [PUBLIC_A],
                    "slow.example": ["93.184.215.16"],
                }
            )
            answers = []
            async with (
                Upstream(Reply(body=b"x"), tls=ca.server) as tls,
                Upstream(Reply(body=b"late", delay=3.0)) as slow,
                Upstream(Reply(302, [("Location", "http://refused.example/")])) as hop,
            ):
                world.backend.route(PUBLIC_A, 443, tls)
                world.backend.route("93.184.215.16", 80, slow)
                world.dns.table["hop.example"] = ["93.184.215.17"]
                world.backend.route("93.184.215.17", 80, hop)
                for url, deadline in (
                    ("http://refused.example/", None),  # refused address
                    ("http://[::1]/", None),  # refused literal
                    ("http://nothing.invalid/", None),  # does not resolve
                    ("http://closed.example/", None),  # connection refused
                    ("https://tls.example/", None),  # certificate for another name
                    ("http://slow.example/", time.time() + 1.0),  # out of time
                    ("http://hop.example/", None),  # a redirect to a refused address
                ):
                    answers.append(
                        await world.fetch(
                            credential, {"method": "GET", "url": url}, deadline=deadline
                        )
                    )
            shapes = set()
            for answer in answers:
                error = answer.json()["error"]
                shapes.add(
                    (
                        answer.status_code,
                        error["code"],
                        error["message"],
                        repr(error.get("details")),
                        tuple(sorted(k for k in error if k != "request_id")),
                    )
                )
            assert len(shapes) == 1, shapes
            status, error_code, _message, details, _keys = shapes.pop()
            assert (status, error_code) == (502, "egress.unreachable")
            assert details in ("None", "{}")
            # Spanish too, from the kernel catalogue.
            spanish = await world.internal.post(
                FETCH,
                json={"route_kind": "key_test", "method": "GET", "url": "http://refused.example/"},
                headers={
                    "Authorization": f"Service {rows.service('api')}",
                    "Accept-Language": "es",
                    **credential.behalf(),
                },
            )
            assert spanish.json()["error"]["message"].startswith("No se pudo contactar")
        finally:
            await world.internal.aclose()
            await world.service.aclose()


async def test_proxy_fetch_drops_credentials_on_cross_origin_redirect(world: World) -> None:
    credential = world.rows.credential("api_key")
    request = {
        "method": "GET",
        "url": "http://api.provider.example/start",
        "headers": {"accept": "application/json"},
        "injected_headers": {
            "authorization": "Bearer sk-secret-0123456789",
            "x-api-key": "sk-other-0123456789",
        },
    }

    def first(seen: Any) -> Reply:
        if seen.target == "/start":
            return Reply(302, [("Location", "http://b.example/landing")])
        return Reply(body=b"back home")

    def second(seen: Any) -> Reply:
        return Reply(301, [("Location", "http://api.provider.example/home")])

    async with Upstream(first) as a, Upstream(second) as b:
        world.backend.route(PUBLIC_A, 80, a)
        world.backend.route(PUBLIC_B, 80, b)
        answer = await world.fetch(credential, request)
        assert answer.status_code == 200, answer.text
        assert body(answer) == b"back home"
        assert a.seen[0].header("authorization") == "Bearer sk-secret-0123456789"
        # The other origin got neither credential, and neither came back on the hop home.
        for seen in (b.seen[0], a.seen[1]):
            assert {"authorization", "x-api-key", "cookie"}.isdisjoint(seen.names())
            assert seen.header("accept") == "application/json"

    # A 307 or 308 to another origin is never followed: it goes back to the caller, unresolved.
    for status in (307, 308):
        async with Upstream(Reply(status, [("Location", "http://never-resolved.example/x")])) as a:
            world.backend.route(PUBLIC_A, 80, a)
            world.dns.calls.clear()
            post = {**request, "method": "POST", "body": base64.b64encode(b"secret body").decode()}
            answer = await world.fetch(credential, post)
            assert answer.json()["status"] == status
            assert answer.json()["headers"]["location"] == "http://never-resolved.example/x"
            assert "never-resolved.example" not in world.dns.calls


async def test_a_secret_in_the_query_goes_in_the_first_request_alone(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    """oaf-kernel#42: added after the URL's own query, and to no redirect, not even one back to
    the same origin."""
    secret = "planted&query=secret"
    credential = world.rows.credential("session")
    request = {
        "method": "GET",
        "url": "http://api.provider.example/account.json?x=1",
        "injected_query": {"api_key": secret},
    }

    def same_origin(seen: Any) -> Reply:
        if seen.target.startswith("/account.json"):
            return Reply(302, [("Location", "/home")])
        return Reply(302, [("Location", "http://b.example/landing")])

    caplog.set_level(logging.DEBUG)
    async with Upstream(same_origin) as a, Upstream(Reply(body=b"done")) as b:
        world.backend.route(PUBLIC_A, 80, a)
        world.backend.route(PUBLIC_B, 80, b)
        answer = await world.fetch(credential, request)
        assert (answer.status_code, body(answer)) == (200, b"done"), answer.text
        assert [seen.target for seen in a.seen] == [
            "/account.json?x=1&api_key=planted%26query%3Dsecret",
            "/home",
        ]
        assert [seen.target for seen in b.seen] == ["/landing"]
        for seen in (*a.seen, *b.seen):
            assert "planted" not in repr(seen.headers)
    assert "planted" not in caplog.text


async def test_operator_allowlist_admits_only_the_listed_target(world: World) -> None:
    operator = world.rows.operator()
    tenant = world.rows.credential("session")
    world.dns.table.update(
        {"ollama.lan": [OLLAMA], "neighbour.lan": ["10.20.30.41"], "named.lan": ["10.9.9.9"]}
    )
    async with Upstream(Reply(body=b"ollama")) as ollama:
        for address, port in (
            (OLLAMA, 11434),
            (OLLAMA, 11435),
            ("10.20.30.41", 11434),
            ("10.9.9.9", 11434),
        ):
            world.backend.route(address, port, ollama)
        url = "http://ollama.lan:11434/api/tags"
        assert is_unreachable(await world.fetch(tenant, {"method": "GET", "url": url}))
        await world.allow(operator, entry(), entry(target="named.lan", reason="named host"))
        answer = await world.fetch(tenant, {"method": "GET", "url": url})
        assert (answer.status_code, body(answer)) == (200, b"ollama")
        assert is_unreachable(
            await world.fetch(tenant, {"method": "GET", "url": "http://ollama.lan:11435/"})
        )
        assert is_unreachable(
            await world.fetch(tenant, {"method": "GET", "url": "http://neighbour.lan:11434/"})
        )
        # A host-name entry admits that name; the same address under another name stays refused.
        world.dns.table["alias.lan"] = ["10.9.9.9"]
        assert (
            await world.fetch(tenant, {"method": "GET", "url": "http://named.lan:11434/"})
        ).status_code == 200
        assert is_unreachable(
            await world.fetch(tenant, {"method": "GET", "url": "http://alias.lan:11434/"})
        )
        # An entry lifts only the private refusal: a listed name pointed at loopback or metadata
        # reaches nothing.
        # Each address is routed to the live upstream, so only the check can stop the fetch.
        for address in ("127.0.0.1", "169.254.169.254", "100.100.100.200", "172.30.0.2"):
            world.backend.route(address, 11434, ollama)
            world.dns.table["named.lan"] = [address]
            world.backend.connects.clear()
            assert is_unreachable(
                await world.fetch(tenant, {"method": "GET", "url": "http://named.lan:11434/"})
            )
            assert world.backend.connects == [], address

    # The list reads back as written, and the change was audited with the operator as actor.
    listed = await world.operator("GET", operator)
    assert listed.json()["entries"] == [entry(), entry(target="named.lan", reason="named host")]
    assert [e.action for e in world.audit.entries] == ["runner.egress_allowlist.updated"]
    audited = world.audit.entries[0]
    assert (audited.scope, audited.tenant_id, audited.actor.kind) == ("installation", None, "user")
    assert audited.before == {"entries": []}
    assert audited.after is not None and len(audited.after["entries"]) == 2

    # Invalid entries are refused whole, with no detail that echoes a value.
    for bad in (
        entry(target="169.254.169.254"),
        entry(target="100.64.0.0/10"),
        entry(target="127.0.0.1"),
        entry(target="172.30.0.0/24"),  # overlaps the installation's own network
        entry(target="*.lan"),
        entry(port=0),
        entry(tenants=[]),
        entry(route_kinds=["teleport"]),
        {**entry(), "extra": 1},
    ):
        refused = await world.operator("PUT", operator, [bad])
        assert (refused.status_code, code(refused)) == (400, "egress.allowlist_entry_invalid"), bad
        assert refused.json()["error"].get("details") in (None, {})
    assert (await world.operator("GET", operator)).json()["entries"] == listed.json()["entries"]

    # A change the audit cannot record is not made (fail closed).
    world.audit.fail = True
    failed = await world.operator("PUT", operator, [])
    assert failed.status_code == 500
    assert (await world.operator("GET", operator)).json()["entries"] == listed.json()["entries"]


async def test_allowlist_entry_for_tenant_a_refuses_tenant_b(world: World) -> None:
    operator = world.rows.operator()
    tenant_a = world.rows.credential("api_key")
    tenant_b = world.rows.credential("api_key")
    world.dns.table["ollama.lan"] = [OLLAMA]
    async with Upstream(Reply(body=b"a only")) as ollama:
        world.backend.route(OLLAMA, 11434, ollama)
        await world.allow(operator, entry(tenants=[tenant_a.tenant_id]))
        url = {"method": "GET", "url": "http://ollama.lan:11434/"}
        assert (await world.fetch(tenant_a, url)).status_code == 200
        assert is_unreachable(await world.fetch(tenant_b, url))
        # A credential forwarded with another tenant's id is no credential at all.
        forged = Credential(tenant_b.hash, tenant_a.tenant_id, "api_key", "api_key")
        assert (await world.fetch(forged, url)).status_code == 401
        assert len(ollama.seen) == 1


async def test_allowlist_entry_for_one_route_kind_refuses_another(world: World) -> None:
    operator = world.rows.operator()
    tenant = world.rows.credential("session")
    world.dns.table["ollama.lan"] = [OLLAMA]
    async with Upstream(Reply(body=b"ok")) as ollama:
        world.backend.route(OLLAMA, 11434, ollama)
        url = {"method": "GET", "url": "http://ollama.lan:11434/"}
        await world.allow(operator, entry(route_kinds=["provider", "watcher", "credential_free"]))
        assert is_unreachable(await world.fetch(tenant, url))
        await world.allow(operator, entry(route_kinds=["provider", "key_test"]))
        assert (await world.fetch(tenant, url)).status_code == 200
    # A caller cannot pick another caller's route kind (rule 10): ``watcher`` is M11's.
    refused = await world.fetch(tenant, {**url, "route_kind": "watcher"})
    assert (refused.status_code, code(refused)) == (403, "auth.forbidden")
    # Nor one no declaration names.
    refused = await world.fetch(tenant, {**url, "route_kind": "mcp"})
    assert (refused.status_code, code(refused)) == (422, "request.validation")


async def test_operator_routes_refuse_any_caller_but_oaf_api(world: World) -> None:
    operator = world.rows.operator()
    api_key = world.rows.credential("api_key")
    for caller in ("triggers", "orchestrator", "runner"):
        for method, entries in (("GET", None), ("PUT", [entry()])):
            refused = await world.operator(method, operator, entries, caller=caller)
            assert (refused.status_code, code(refused)) == (403, "auth.forbidden"), caller
    no_token = await world.operator("PUT", operator, [entry()], caller=None)
    assert (no_token.status_code, code(no_token)) == (401, "auth.unauthenticated")
    bad_token = await world.service.get(
        ALLOWLIST, headers={"Authorization": "Service " + "f" * 64, **operator.behalf()}
    )
    assert (bad_token.status_code, code(bad_token)) == (401, "auth.unauthenticated")
    no_credential = await world.operator("GET", None)
    assert (no_credential.status_code, code(no_credential)) == (401, "auth.unauthenticated")
    wrong_kind = await world.operator("PUT", api_key, [entry()])
    assert (wrong_kind.status_code, code(wrong_kind)) == (403, "auth.credential_kind_not_accepted")
    # A live session that is not an operator's: refused by A144 before the body is read, and by
    # the database rather than by this service, which holds no operator check of its own.
    not_operator = world.rows.credential("session")
    for method, entries in (("GET", None), ("PUT", [entry()])):
        refused = await world.operator(method, not_operator, entries)
        assert (refused.status_code, code(refused)) == (403, "auth.forbidden"), method
    assert world.audit.entries == []
    assert (await world.operator("GET", operator)).json() == {"entries": []}
    # proxy_fetch: a key test from service api only (``triggers`` owns ``watcher``, not this).
    for caller in ("triggers", "orchestrator"):
        refused = await world.fetch(
            operator, {"method": "GET", "url": "http://api.provider.example/"}, caller=caller
        )
        assert (refused.status_code, code(refused)) == (403, "auth.forbidden")


async def test_egress_allowlist_change_and_its_installation_audit_commit_together(
    world: World,
) -> None:
    """M10 section 7. A143's replacement and the installation audit are one transaction: an audit
    that fails leaves the old list, and one that succeeds names the subject A143 recorded."""
    operator = world.rows.operator()
    await world.allow(operator, entry())
    first = world.rows.su.execute("SELECT created_by FROM m10_runner.egress_allowlist").fetchall()

    # The audit fails: nothing A143 wrote survives, not even the created_by of a new row.
    world.audit.fail = True
    failed = await world.operator("PUT", operator, [entry(target="named.lan", reason="named")])
    assert failed.status_code == 500
    assert world.rows.su.execute(
        "SELECT target, created_by FROM m10_runner.egress_allowlist"
    ).fetchall() == [(OLLAMA, first[0][0])]
    assert len(world.audit.entries) == 1

    # The audit succeeds: the list changes, and the entry's actor is the row's created_by.
    world.audit.fail = False
    await world.allow(operator, entry(target="named.lan", reason="named"))
    [(target, created_by)] = world.rows.su.execute(
        "SELECT target, created_by FROM m10_runner.egress_allowlist"
    ).fetchall()
    assert target == "named.lan"
    audited = world.audit.entries[-1]
    subject = world.rows.users[-1]
    assert created_by == str(subject)
    assert audited.actor.id == from_uuid(subject, "usr")
    assert audited.before == {"entries": [entry()]}
    assert audited.after == {"entries": [entry(target="named.lan", reason="named")]}


# --- RunnerHealth on the same listener (oaf_runner.health_internal) ------------------------------


class _StubHealth:
    def __init__(self) -> None:
        self.checks = 0

    async def runner_check(self) -> RunnerCheck:
        self.checks += 1
        return RunnerCheck.of([RunnerProblem.of("broker_unreachable")])

    async def capacity(self) -> RunnerCapacity:
        return RunnerCapacity(
            boxes_running=3, capacity=200, failing_boxes=1, installation_wide_egress_entries=2
        )

    async def running_images(self, query: RunningImagesQuery) -> RunningImages:
        return RunningImages(
            services=[RunningService(service="api", digests=["sha256:" + "a" * 64])],
            images=[HostImage(digest=d, present=False) for d in query.images],
        )


async def test_runner_health_is_served_to_oaf_api_with_no_credential(
    rows: Rows, engine: AsyncEngine
) -> None:
    settings = Settings(bind_address="127.0.0.1", egress_platform_networks=["172.30.0.0/16"])
    health = _StubHealth()
    app = create_internal_app(
        settings,
        engine=engine,
        proxy=object(),
        boxes=idle_boxes(),
        health=health,  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://runner"
    ) as client:

        async def call(
            name: str, caller: str, body: dict[str, Any] | None = None, **extra: str
        ) -> httpx.Response:
            headers = {"Authorization": f"Service {rows.service(caller)}", **extra}
            return await client.post(f"/internal/m10/v1/{name}", json=body or {}, headers=headers)

        box = "sha256:" + "c" * 64
        images = await call("running_images", "api", {"images": [box]})
        images_other = await call("running_images", "orchestrator", {"images": [box]})
        images_forwarded = await call(
            "running_images", "api", {"images": [box]}, **rows.credential("session").behalf()
        )
        images_by_name = await call("running_images", "api", {"images": ["ghcr.io/x@" + box]})
        check = await call("runner_check", "api")
        capacity = await call("capacity", "api")
        other = await call("runner_check", "orchestrator")
        no_token = await client.post("/internal/m10/v1/capacity", json={})
        forwarded = await call("capacity", "api", **rows.credential("session").behalf())

    assert check.status_code == 200, check.text
    assert RunnerCheck.model_validate(check.json()) == RunnerCheck.of(
        [RunnerProblem.of("broker_unreachable")]
    )
    assert capacity.status_code == 200, capacity.text
    assert RunnerCapacity.model_validate(capacity.json()).boxes_running == 3
    # Only ``api`` (M17, M13); a call with no service token; a forwarded credential.
    assert other.status_code == 403, other.text
    assert no_token.status_code == 401, no_token.text
    assert forwarded.status_code in (400, 403), forwarded.text
    assert health.checks == 1
    assert images.status_code == 200, images.text
    assert RunningImages.model_validate(images.json()).images == [
        HostImage(digest=box, present=False)
    ]
    assert images_other.status_code == 403, images_other.text
    assert images_forwarded.status_code in (400, 403), images_forwarded.text
    assert images_by_name.status_code == 422, images_by_name.text
