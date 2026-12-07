# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The fetch rules of ``proxy_fetch`` (M10 section 2, rules 6-9), on ``EgressProxy.fetch``.

No database: the allowlist is given directly. Every upstream is a local server reached only
through ``MappingBackend``, which connects an address the proxy asked for to a server when a test
declared that exact route.
"""

import gzip
import time
import zlib
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from oaf_kernel.contracts.m10_runner import (
    MAX_RESPONSE_BODY_BYTES,
    EgressAllowlistEntry,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.errors import ApiError

from oaf_runner.egress.allowlist import Allowlist, AllowlistStore
from oaf_runner.egress.proxy import EgressProxy

from .support import MappingBackend, Reply, StubDNS, Upstream

TEN_A = "ten_" + "a" * 32
PUBLIC_A = "93.184.215.14"
PUBLIC_B = "93.184.215.15"


@dataclass
class World:
    dns: StubDNS
    backend: MappingBackend
    proxy: EgressProxy

    async def fetch(
        self,
        request: OutboundRequest,
        deadline: float | None = None,
        allowlist: Allowlist | None = None,
    ) -> OutboundResponse:
        return await self.proxy.fetch(
            request,
            tenant_id=TEN_A,
            allowlist=allowlist if allowlist is not None else Allowlist(),
            deadline=deadline,
        )


@pytest.fixture
def world() -> World:
    dns = StubDNS({"a.example": [PUBLIC_A], "b.example": [PUBLIC_B]})
    backend = MappingBackend()
    proxy = EgressProxy(
        store=AllowlistStore(), platform_networks=[], resolve=dns, network_backend=backend
    )
    return World(dns, backend, proxy)


def get(url: str, **kw: object) -> OutboundRequest:
    return OutboundRequest.model_validate(
        {"method": "GET", "url": url, "route_kind": "key_test", **kw}
    )


async def unreachable(
    world: World,
    request: OutboundRequest,
    deadline: float | None = None,
    allowlist: Allowlist | None = None,
) -> None:
    with pytest.raises(ApiError) as refused:
        await world.fetch(request, deadline, allowlist)
    assert (refused.value.code, refused.value.status, refused.value.details) == (
        "egress.unreachable",
        502,
        {},
    )


@pytest.fixture
async def upstream_a(world: World) -> AsyncIterator[Upstream]:
    async with Upstream(Reply(body=b"ok", headers=[("Content-Type", "text/plain")])) as up:
        world.backend.route(PUBLIC_A, 80, up)
        yield up


async def test_plain_get_carries_host_and_identity_encoding(
    world: World, upstream_a: Upstream
) -> None:
    answer = await world.fetch(get("http://a.example/v1/models?x=1", headers={"user-agent": "t"}))
    assert (answer.status, answer.body, answer.headers) == (
        200,
        b"ok",
        {"content-type": "text/plain"},
    )
    seen = upstream_a.seen[0]
    assert (seen.method, seen.target) == ("GET", "/v1/models?x=1")
    assert seen.header("host") == "a.example"
    assert seen.header("accept-encoding") == "identity"
    assert world.backend.connects == [(PUBLIC_A, 80)]


async def test_only_allow_listed_response_headers_and_location_on_3xx_only(world: World) -> None:
    reply = Reply(
        headers=[
            ("Content-Type", "application/json"),
            ("Retry-After", "5"),
            ("Set-Cookie", "s=1"),
            ("X-Upstream", "secret-ish"),
            ("Location", "http://a.example/elsewhere"),
        ],
        body=b"{}",
    )
    async with Upstream(reply) as up:
        world.backend.route(PUBLIC_A, 80, up)
        answer = await world.fetch(get("http://a.example/"))
    assert answer.headers == {"content-type": "application/json", "retry-after": "5"}


async def test_set_cookie_is_never_sent_on_a_later_hop(world: World) -> None:
    def handler(seen: object) -> Reply:
        if seen.target == "/start":
            return Reply(302, [("Location", "/next"), ("Set-Cookie", "session=abc")])
        return Reply(body=b"done")

    async with Upstream(handler) as up:
        world.backend.route(PUBLIC_A, 80, up)
        answer = await world.fetch(get("http://a.example/start"))
    assert answer.body == b"done"
    assert [s.header("cookie") for s in up.seen] == [None, None]


async def test_five_redirects_are_followed_and_a_sixth_is_unreachable(world: World) -> None:
    def chain(limit: int):  # type: ignore[no-untyped-def]
        def handler(seen: object) -> Reply:
            step = int(seen.target.strip("/") or 0)
            if step < limit:
                return Reply(302, [("Location", f"/{step + 1}")])
            return Reply(body=b"end")

        return handler

    async with Upstream(chain(5)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        assert (await world.fetch(get("http://a.example/0"))).body == b"end"
    async with Upstream(chain(6)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        await unreachable(world, get("http://a.example/0"))
        assert len(up.seen) == 6  # the sixth redirect was answered and not followed


async def test_301_302_303_continue_as_bodyless_get_and_head_stays_head(world: World) -> None:
    for status in (301, 302, 303):

        def handler(seen: object, status: int = status) -> Reply:
            if seen.target == "/post":
                return Reply(status, [("Location", "/after")])
            return Reply(body=b"after")

        async with Upstream(handler) as up:
            world.backend.route(PUBLIC_A, 80, up)
            post = OutboundRequest(
                method="POST", url="http://a.example/post", route_kind="key_test", body=b"e30="
            )
            await world.fetch(post)
            second = up.seen[1]
            assert (second.method, second.body, second.header("content-length")) == (
                "GET",
                b"",
                None,
            )
            head = OutboundRequest(
                method="HEAD", url="http://a.example/post", route_kind="key_test"
            )
            await world.fetch(head)
            assert up.seen[3].method == "HEAD"


async def test_307_308_same_origin_keep_method_body_and_credentials(world: World) -> None:
    for status in (307, 308):

        def handler(seen: object, status: int = status) -> Reply:
            if seen.target == "/a":
                return Reply(status, [("Location", "/b")])
            return Reply(body=b"b")

        async with Upstream(handler) as up:
            world.backend.route(PUBLIC_A, 80, up)
            request = OutboundRequest.model_validate(
                {
                    "method": "PUT",
                    "url": "http://a.example/a",
                    "route_kind": "key_test",
                    "injected_headers": {"x-api-key": "sk-same-origin-secret"},
                    "body": "aGk=",
                }
            )
            await world.fetch(request)
            second = up.seen[1]
            assert (second.method, second.body) == ("PUT", b"hi")
            assert second.header("x-api-key") == "sk-same-origin-secret"


async def test_https_to_http_on_the_same_host_is_another_origin(world: World) -> None:
    """The scheme is part of the origin: a downgrade drops the credential."""
    import tempfile
    from pathlib import Path

    from .support import make_ca

    with tempfile.TemporaryDirectory() as tmp:
        ca = make_ca(Path(tmp), ["a.example"])
        proxy = EgressProxy(
            store=AllowlistStore(),
            platform_networks=[],
            resolve=world.dns,
            network_backend=world.backend,
            ssl_context=ca.client,
        )
        async with (
            Upstream(Reply(302, [("Location", "http://a.example/plain")]), tls=ca.server) as tls,
            Upstream(Reply(body=b"plain")) as plain,
        ):
            world.backend.route(PUBLIC_A, 443, tls)
            world.backend.route(PUBLIC_A, 80, plain)
            request = get("https://a.example/", injected_headers={"authorization": "Bearer sk-x"})
            answer = await proxy.fetch(request, tenant_id=TEN_A, allowlist=Allowlist())
    assert answer.body == b"plain"
    assert tls.seen[0].header("authorization") == "Bearer sk-x"
    assert plain.seen[0].header("authorization") is None


async def test_malformed_or_repeated_location_is_unreachable(world: World) -> None:
    for headers in (
        [("Location", "ftp://a.example/x")],
        [("Location", "http://user:pw@a.example/")],
        [("Location", "http://a.example/a b")],
        [("Location", "/one"), ("Location", "/two")],
    ):
        async with Upstream(Reply(302, headers)) as up:
            world.backend.route(PUBLIC_A, 80, up)
            await unreachable(world, get("http://a.example/"))


async def test_gzip_and_deflate_are_decoded(world: World) -> None:
    for coding, data in (("gzip", gzip.compress(b"hello")), ("deflate", zlib.compress(b"hello"))):
        async with Upstream(Reply(headers=[("Content-Encoding", coding)], body=data)) as up:
            world.backend.route(PUBLIC_A, 80, up)
            assert (await world.fetch(get("http://a.example/"))).body == b"hello"


async def test_decoded_body_over_the_cap_is_unreachable_and_at_the_cap_is_served(
    world: World,
) -> None:
    at_cap = gzip.compress(b"a" * MAX_RESPONSE_BODY_BYTES)
    async with Upstream(Reply(headers=[("Content-Encoding", "gzip")], body=at_cap)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        assert len((await world.fetch(get("http://a.example/"))).body) == MAX_RESPONSE_BODY_BYTES
    # A small compressed body that expands past the cap (a decompression bomb).
    bomb = gzip.compress(b"\0" * (MAX_RESPONSE_BODY_BYTES * 4))
    assert len(bomb) < 64 * 1024
    async with Upstream(Reply(headers=[("Content-Encoding", "gzip")], body=bomb)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        await unreachable(world, get("http://a.example/"))
    async with Upstream(Reply(body=b"x" * (MAX_RESPONSE_BODY_BYTES + 1))) as up:
        world.backend.route(PUBLIC_A, 80, up)
        await unreachable(world, get("http://a.example/"))


async def test_other_or_stacked_codings_and_truncated_gzip_are_unreachable(world: World) -> None:
    for headers, body in (
        ([("Content-Encoding", "br")], b"x"),
        ([("Content-Encoding", "gzip, gzip")], gzip.compress(gzip.compress(b"x"))),
        ([("Content-Encoding", "gzip"), ("Content-Encoding", "deflate")], b"x"),
        ([("Content-Encoding", "gzip")], gzip.compress(b"hello")[:-6]),
        ([("Content-Encoding", "gzip")], gzip.compress(b"a") + gzip.compress(b"b")),
    ):
        async with Upstream(Reply(headers=headers, body=body)) as up:
            world.backend.route(PUBLIC_A, 80, up)
            await unreachable(world, get("http://a.example/"))


async def test_response_headers_over_the_cap_are_unreachable(world: World) -> None:
    big = [(f"X-H{i}", "v" * 1000) for i in range(17)]
    async with Upstream(Reply(headers=big)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        await unreachable(world, get("http://a.example/"))


async def test_the_call_deadline_bounds_the_whole_fetch(world: World) -> None:
    async with Upstream(Reply(body=b"late", delay=2.0)) as up:
        world.backend.route(PUBLIC_A, 80, up)
        started = time.monotonic()
        await unreachable(world, get("http://a.example/"), deadline=time.time() + 0.5)
        assert time.monotonic() - started < 1.5
        await unreachable(world, get("http://a.example/"), deadline=time.time() - 1)


async def test_environment_proxy_settings_are_ignored(
    world: World, upstream_a: Upstream, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with Upstream(Reply(body=b"proxy")) as proxy_server:
        for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy_server.port}")
        answer = await world.fetch(get("http://a.example/"))
    assert answer.body == b"ok"
    assert proxy_server.seen == []


async def test_injected_values_are_never_logged(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG")
    secret = "sk-live-0123456789abcdef"
    request = get("http://a.example/path?q=secret-query", injected_headers={"x-api-key": secret})
    world.dns.table["a.example"] = ["10.0.0.1"]
    await unreachable(world, request)
    text = caplog.text
    assert "egress refused: route_kind=key_test range=10.0.0.0/8" in text
    for leaked in (secret, "secret-query", "a.example", "/path"):
        assert leaked not in text


async def test_a_successful_fetch_logs_no_host_address_or_upstream_header_at_debug(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    """The HTTP layer's own trace names the address and prints Set-Cookie (review round 1,
    finding 4): it is held at WARNING, so even a DEBUG process logs none of it."""
    caplog.set_level("DEBUG")
    secret = "sk-live-fedcba9876543210"
    reply = Reply(headers=[("Set-Cookie", "sess=upstream-cookie-value")], body=b"ok")
    async with Upstream(reply) as up:
        world.backend.route(PUBLIC_A, 80, up)
        answer = await world.fetch(
            get("http://a.example/path?q=secret-query", injected_headers={"x-api-key": secret})
        )
    assert answer.body == b"ok"
    for leaked in (secret, "upstream-cookie-value", PUBLIC_A, "a.example", "secret-query"):
        assert leaked not in caplog.text, leaked


# ---------------------------------------------------------------------------
# Dual-stack hosts (oaf-runner#90, reading 2). Every address is routed in the backend, so only the
# address check decides which one the proxy connects to.
# ---------------------------------------------------------------------------

PUBLIC_V6 = "2606:4700::1111"


async def test_a_dual_stack_host_without_an_entry_is_reached_over_ipv4_only(world: World) -> None:
    world.dns.table["dual.example"] = [PUBLIC_V6, PUBLIC_A]
    async with Upstream(Reply(body=b"v4")) as v4, Upstream(Reply(body=b"v6")) as v6:
        world.backend.route(PUBLIC_A, 80, v4)
        world.backend.route(PUBLIC_V6, 80, v6)
        answer = await world.fetch(get("http://dual.example/v1/models"))
        assert answer.body == b"v4"
        assert world.backend.connects == [(PUBLIC_A, 80)]
        assert v6.seen == []
        assert world.dns.calls == ["dual.example"]


async def test_an_unlisted_ipv6_is_never_tried_after_the_ipv4_address_fails(world: World) -> None:
    """Dropped means dropped: not a fallback once the checked IPv4 address refuses to connect."""
    world.dns.table["dual.example"] = [PUBLIC_A, PUBLIC_V6]
    async with Upstream(Reply(body=b"v6")) as v6:
        world.backend.route(PUBLIC_V6, 80, v6)  # PUBLIC_A has no route: its connect fails
        await unreachable(world, get("http://dual.example/"))
        assert world.backend.connects == [(PUBLIC_A, 80)]
        assert v6.seen == []


async def test_a_host_with_only_an_unlisted_public_ipv6_is_unreachable(world: World) -> None:
    world.dns.table["v6only.example"] = [PUBLIC_V6]
    async with Upstream(Reply(body=b"v6")) as v6:
        world.backend.route(PUBLIC_V6, 80, v6)
        await unreachable(world, get("http://v6only.example/"))
        assert world.backend.connects == []


@pytest.mark.parametrize("bad", ["10.0.0.5", "127.0.0.1", "fc00::5"])
@pytest.mark.parametrize("bad_first", [False, True])
async def test_a_dual_stack_host_with_a_private_address_is_unreachable_whole(
    world: World, bad: str, bad_first: bool
) -> None:
    """Both orders: the bad address after a dropped IPv6 (the loop must keep checking), and before
    it, so the refusal comes from the bad address itself rather than from the IPv6 one."""
    order = [PUBLIC_A, bad, PUBLIC_V6] if bad_first else [PUBLIC_V6, PUBLIC_A, bad]
    world.dns.table["mixed.example"] = order
    async with Upstream(Reply(body=b"x")) as up:
        for address in (PUBLIC_A, PUBLIC_V6, bad):
            world.backend.route(address, 80, up)
        await unreachable(world, get("http://mixed.example/"))
        assert world.backend.connects == []


async def test_an_allow_listed_ipv6_host_is_still_reached_over_ipv6(world: World) -> None:
    world.dns.table["dual.example"] = [PUBLIC_V6, PUBLIC_A]
    entry = EgressAllowlistEntry.model_validate(
        {
            "target": "dual.example",
            "port": 80,
            "tenants": [TEN_A],
            "route_kinds": ["key_test"],
            "reason": "IPv6 provider",
        }
    )
    async with Upstream(Reply(body=b"v4")) as v4, Upstream(Reply(body=b"v6")) as v6:
        world.backend.route(PUBLIC_A, 80, v4)
        world.backend.route(PUBLIC_V6, 80, v6)
        answer = await world.fetch(get("http://dual.example/"), allowlist=Allowlist([entry]))
        assert answer.body == b"v6"
        assert world.backend.connects == [(PUBLIC_V6, 80)]


async def test_a_redirect_to_a_dual_stack_host_is_checked_again_and_reaches_ipv4_only(
    world: World,
) -> None:
    world.dns.table["dual.example"] = [PUBLIC_V6, PUBLIC_A]
    async with (
        Upstream(Reply(302, [("Location", "http://dual.example/next")])) as start,
        Upstream(Reply(body=b"v4")) as v4,
        Upstream(Reply(body=b"v6")) as v6,
    ):
        world.backend.route(PUBLIC_B, 80, start)
        world.backend.route(PUBLIC_A, 80, v4)
        world.backend.route(PUBLIC_V6, 80, v6)
        answer = await world.fetch(get("http://b.example/"))
        assert answer.body == b"v4"
        assert world.backend.connects == [(PUBLIC_B, 80), (PUBLIC_A, 80)]
