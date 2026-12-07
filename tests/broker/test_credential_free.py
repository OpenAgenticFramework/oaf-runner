# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Credential-free routes (P3-2e; C41; ``oaf_runner.broker.credential_free``).

The broker side runs the real ``Broker`` over the broker test world, with the production
``FreeHostRoutes`` answering ``free.<host>`` (pointed at the world's plain-HTTP upstream on its
port, where production uses ``https`` on 443). The runner side runs the real ``BoxService`` on
``FakeDaemon``: the allowed hosts the frozen agent names are the only routes opened.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import ValidationError

from oaf_runner.broker.control import OpenRun
from oaf_runner.broker.credential_free import (
    FreeHostRoutes,
    free_host,
    free_routes_from_engine_spec,
)
from tests.boxes.doubles import FROZEN_AGENT, RecordingBrokerControl, engine_spec, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.broker_harness import HARNESS_LIMITS, UPSTREAM_DOMAIN, World, world
from tests.phase3_doubles import service_for
from tests.support import Reply

DOCS = RouteSpec("docs", "credential_free", inject_header=None)
HOST = f"docs.{UPSTREAM_DOMAIN}"
FREE = f"free.{HOST}"


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


async def free_run(w: World, names: list[str] | None = None) -> Any:
    """A run whose only routes are credential-free: ``free.docs.<domain>`` by default."""
    run = await w.broker_run(routes=[DOCS], bound=[])
    w.broker._credential_free = FreeHostRoutes(scheme="http", port=DOCS.port)
    tenant_id = w._runs[run.run_id].tenant_id
    w.broker.open_run(tenant_id, run.run_id, [], names or [FREE], model_limits=HARNESS_LIMITS)
    return run


async def call(w: World, run: Any, name: str = FREE, path: str = "/page") -> Any:
    return await w.broker_call(run, f"/c/{name}{path}", method="GET", body=b"")


async def test_a_credential_free_route_reaches_its_host_and_injects_nothing(w: World) -> None:
    run = await free_run(w)
    answer = await call(w, run, path="/page?q=1")
    assert (answer.status, answer.body) == (200, b'{"ok":true}')
    (sent,) = await w.forwarded("docs")
    assert sent.path == "/page?q=1"
    names = {n.lower() for n, _ in sent.headers}
    # Nothing injected, and the box's broker token stripped: the host gets no credential at all.
    assert not names & {"authorization", "x-api-key", "cookie", "proxy-authorization"}
    assert run.token not in " ".join(v for _n, v in sent.headers)
    assert dict((n.lower(), v) for n, v in sent.headers)["host"].startswith(HOST)


async def test_credential_free_route_refuses_internal_address_after_dns_and_redirect(
    w: World,
) -> None:
    run = await free_run(w, [FREE, f"free.meta.{UPSTREAM_DOMAIN}"])
    assert (await call(w, run)).status == 200

    # A redirect into the platform is an answer the box gets, never followed by the broker...
    inside = "http://internal.planted.test/admin"
    w.sinks["docs"].reply = Reply(302, [("location", inside)], b"")
    redirected = await call(w, run)
    assert redirected.status == 302 and redirected.header_values("location") == [inside]
    assert "internal.planted.test" not in await w.upstreams_contacted()
    # ...and a next request to it is not a route the run has.
    followed = await call(w, run, "free.internal.planted.test", "/admin")
    assert (followed.status, followed.code) == (403, "broker.destination_not_bound")
    assert followed.upstream_called is False

    # The allowed name re-resolving to a private address is refused on the next connection.
    w.sinks["docs"].reply = Reply(200, [("content-type", "application/json")], b'{"ok":true}')
    await w.rebind_route_addresses("docs", ["10.0.0.5"])
    rebound = await call(w, run)
    assert (rebound.status, rebound.code) == (403, "broker.upstream_refused")
    assert rebound.upstream_called is False
    # Every address the name answers is checked: one public among private ones is still refused.
    await w.rebind_route_addresses("docs", ["151.101.1.1", "169.254.169.254"])
    assert (await call(w, run)).code == "broker.upstream_refused"

    # An allowed host whose name is the metadata address's is refused the same way.
    w.dns.table[f"meta.{UPSTREAM_DOMAIN}"] = ["169.254.169.254"]
    meta = await call(w, run, f"free.meta.{UPSTREAM_DOMAIN}")
    assert (meta.code, meta.upstream_called) == ("broker.upstream_refused", False)


async def test_an_allowlist_entry_admits_a_credential_free_host_only_for_its_route_kind(
    w: World,
) -> None:
    """R30: an operator entry for provider routes never admits a builder's host."""
    run = await free_run(w)
    await w.rebind_route_addresses("docs", ["10.0.0.5"])
    await w.set_egress_allowlist("A", [("10.0.0.5", DOCS.port, "provider")])
    assert (await call(w, run)).code == "broker.upstream_refused"
    # The control: the same entry for credential_free routes admits it.
    await w.set_egress_allowlist("A", [("10.0.0.5", DOCS.port, "credential_free")])
    assert (await call(w, run)).status == 200


async def test_only_the_names_the_run_was_opened_with_are_routed(w: World) -> None:
    run = await free_run(w)
    for name in (f"free.other.{UPSTREAM_DOMAIN}", "free.10.0.0.5", "free.docs"):
        answer = await call(w, run, name)
        assert answer.code in ("broker.destination_not_bound", "broker.request_form_refused")
        assert answer.upstream_called is False


async def test_the_route_table_answers_only_plain_host_names() -> None:
    routes = FreeHostRoutes()
    route = await routes.credential_free_route(run_context(), "free.api.example.com")
    assert (route.kind, route.base_url, route.inject_header) == (
        "credential_free",
        "https://api.example.com",
        None,
    )
    for name in ("free.10.0.0.5", "free.API.example.com", "free.a..b.com", "docs", "free.x"):
        with pytest.raises(ApiError):
            await routes.credential_free_route(run_context(), name)


@pytest.mark.parametrize(
    "host",
    [
        "10.0.0.5",
        "::1",
        "Api.example.com",
        "api.example.com.",
        "api.example.com:8443",
        "user@api.example.com",
        "localhost",
        "a..example.com",
        "-a.example.com",
        "example.123",
        "",
    ],
)
def test_an_allowed_host_is_a_plain_lowercase_dns_name(host: str) -> None:
    with pytest.raises(ValueError):
        free_host(host)


def test_the_routes_come_from_the_frozen_agents_allowed_hosts() -> None:
    hosts = ["b.example.com", "a.example.com", "a.example.com"]
    names = free_routes_from_engine_spec({"definition": {**FROZEN_AGENT, "allowed_hosts": hosts}})
    assert names == ["free.a.example.com", "free.b.example.com"]
    assert free_routes_from_engine_spec(None) == []
    assert free_routes_from_engine_spec({"definition": FROZEN_AGENT}) == []


def test_the_control_channel_refuses_a_name_that_is_not_free_host() -> None:
    base: dict[str, Any] = {
        "tenant_id": "ten_x",
        "run_id": "run_x",
        "box_id": "box_x",
        "stamp": 1,
        "listen_address": "172.30.0.3",
        "token_length": 10,
        "token_sha256": "0" * 64,
    }
    assert OpenRun(**base, credential_free=["free.a.example.com"]).credential_free
    for name in ("free.10.0.0.5", "docs", "free.a.example.com:443"):
        with pytest.raises(ValidationError):
            OpenRun(**base, credential_free=[name])


async def test_start_box_opens_the_agents_allowed_hosts_and_nothing_else() -> None:
    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    try:
        ctx = run_context()
        run_id = str(ctx.actor.id)
        definition = {**FROZEN_AGENT, "allowed_hosts": ["api.example.com"]}
        wanted = spec(run_id=run_id).model_copy(
            update={"engine_spec": engine_spec(run_id, definition=definition)}
        )
        wanted = type(wanted).model_validate({**wanted.model_dump(), "run_token": wanted.run_token})
        await service.start_box(ctx, wanted)
        assert broker.credential_free == [["free.api.example.com"]]
        # A box with no allowed host opens none.
        other = run_context()
        await service.start_box(other, spec(run_id=str(other.actor.id)))
        assert broker.credential_free[-1] == []
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize(
    "host",
    ["10.0.0.5", "metadata.google.internal.", "Api.example.com"],
)
async def test_start_box_refuses_an_allowed_host_that_is_not_a_plain_name(host: str) -> None:
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        run_id = str(ctx.actor.id)
        definition = {**FROZEN_AGENT, "allowed_hosts": [host]}
        base = spec(run_id=run_id)
        wanted = type(base).model_validate(
            {
                **base.model_dump(),
                "run_token": base.run_token,
                "engine_spec": engine_spec(run_id, definition=definition),
            }
        )
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, wanted)
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()
