# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``proxy_fetch`` for M11's watcher polls: route kind ``watcher``, from service ``triggers``,
under a ``job`` credential (contract M10 section 2 as amended 2026-11-16; oaf-kernel#150; rule 10),
and M11's sample fetch under ``session``, ``api_key`` or ``run`` (OpenAgenticFramework#612).

Over the same real listener and database as ``test_proxy_fetch.py``: the kernel adapter checks the
service token and the forwarded credential, and the callee pairs the route kind with its owning
caller and that caller's kinds (``FETCH_ROUTE_OWNERS``). A watcher fetch passes every fetch rule a
key test does: the address check on every hop, the operator allowlist by tenant **and** route kind.
"""

import uuid
from typing import Any

from .conftest import Credential
from .support import Reply, Upstream
from .test_proxy_fetch import (
    OLLAMA,
    PUBLIC_A,
    REFUSED_TARGETS,
    World,
    code,
    entry,
    is_unreachable,
    world,
)

__all__ = ["world"]  # the fixture, re-used

FEED = {"method": "GET", "url": "http://api.provider.example/feed.json"}


async def _poll(world: World, credential: Credential, request: dict[str, Any], **kw: Any) -> Any:
    return await world.fetch(
        credential, {"route_kind": "watcher", **request}, caller=kw.pop("caller", "triggers"), **kw
    )


async def test_proxy_fetch_serves_watcher_get_under_job(world: World) -> None:
    job = world.rows.credential("job", subject=uuid.uuid4())
    async with Upstream(Reply(200, [("Content-Type", "application/json")], b'{"items":[]}')) as up:
        world.backend.route(PUBLIC_A, 80, up)
        answer = await _poll(
            world,
            job,
            {**FEED, "injected_headers": {"authorization": "Bearer planted-watcher-key-7f1c"}},
        )
        assert answer.status_code == 200, answer.text
        assert answer.json()["status"] == 200
        (seen,) = up.seen
        assert (seen.method, seen.target) == ("GET", "/feed.json")
        assert seen.header("authorization") == "Bearer planted-watcher-key-7f1c"
        # The planted key never comes back to the caller.
        assert "planted-watcher-key" not in answer.text


async def test_watcher_route_kind_is_admitted_only_from_triggers(world: World) -> None:
    """Rule 10, each pair: the owner under its kind is served, every other pair is refused before
    any address is resolved or any upstream opened."""
    async with Upstream(Reply(body=b"ok")) as up:
        world.backend.route(PUBLIC_A, 80, up)
        job = world.rows.credential("job")
        assert (await _poll(world, job, FEED)).status_code == 200
        served = len(up.seen)

        # ``api`` (M04) asking for M11's route kind, under every kind it holds and under a job.
        for kind in ("session", "api_key", "job"):
            refused = await _poll(world, world.rows.credential(kind), FEED, caller="api")
            assert (refused.status_code, code(refused)) == (403, "auth.forbidden"), kind
        # ``triggers`` under a person's kinds or a run: M11's sample fetch (a workflow's test run,
        # "Run now", the assistant's test run; OpenAgenticFramework#612) is the same request.
        for kind in ("session", "api_key", "run"):
            sampled = await _poll(world, world.rows.credential(kind), FEED)
            assert sampled.status_code == 200, (kind, sampled.text)
        # ``triggers`` asking for M04's route kind, with its own job.
        refused = await world.fetch(job, FEED, caller="triggers")
        assert (refused.status_code, code(refused)) == (403, "auth.forbidden")
        # A job on M04's route kind from M04's caller: the kind is not key_test's.
        refused = await world.fetch(job, FEED, caller="api")
        assert (refused.status_code, code(refused)) == (403, "auth.credential_kind_not_accepted")
        # A kind no watcher row admits never reaches the handler; nor do other services.
        refused = await _poll(world, world.rows.credential("delegation"), FEED)
        want = (403, "auth.credential_kind_not_accepted")
        assert (refused.status_code, code(refused)) == want
        for caller in ("orchestrator", "runner"):
            refused = await _poll(world, job, FEED, caller=caller)
            assert (refused.status_code, code(refused)) == (403, "auth.forbidden"), caller
        assert len(up.seen) == served + 3
        assert world.dns.calls.count("api.provider.example") == 4


async def test_watcher_fetch_to_an_internal_address_is_refused(world: World) -> None:
    """The address check on a watcher poll: every private, loopback, link-local, metadata and
    per-run range is ``egress.unreachable`` and nothing is opened to it -- by name, as a literal,
    or through a public host that redirects there."""
    job = world.rows.credential("job")
    for address in REFUSED_TARGETS:
        world.dns.table["internal.example"] = [address]
        literal = f"[{address}]" if ":" in address else address
        for url in ("http://internal.example/x", f"http://{literal}/x"):
            answer = await _poll(world, job, {"method": "GET", "url": url})
            assert is_unreachable(answer), (address, url, answer.text)
    assert world.backend.connects == []

    world.dns.table["internal.example"] = ["10.0.0.5"]
    for location in (
        "http://internal.example/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://172.30.0.9:9000/internal/",
    ):
        async with Upstream(Reply(302, [("Location", location)])) as public:
            world.backend.route(PUBLIC_A, 80, public)
            world.backend.connects.clear()
            answer = await _poll(world, job, FEED)
            assert is_unreachable(answer), location
            assert world.backend.connects == [(PUBLIC_A, 80)]


async def test_watcher_allowlist_entry_is_its_own_route_kind(world: World) -> None:
    """R30 for ``watcher``: an operator entry admits a private target for the route kinds it names
    and for its tenants only, so a ``key_test`` entry never opens it to a watcher, a ``watcher``
    entry never opens it to a key test, and another tenant's job stays refused."""
    operator = world.rows.operator()
    tenant = uuid.uuid4()
    job = world.rows.credential("job", tenant)
    session = world.rows.credential("session", tenant)
    other = world.rows.credential("job")
    world.dns.table["ollama.lan"] = [OLLAMA]
    url = {"method": "GET", "url": "http://ollama.lan:11434/feed"}
    async with Upstream(Reply(body=b"ok")) as ollama:
        world.backend.route(OLLAMA, 11434, ollama)
        await world.allow(operator, entry(route_kinds=["key_test"]))
        assert is_unreachable(await _poll(world, job, url))
        await world.allow(operator, entry(route_kinds=["watcher"], tenants=[job.tenant_id]))
        assert (await _poll(world, job, url)).status_code == 200
        assert is_unreachable(await world.fetch(session, url))
        assert is_unreachable(await _poll(world, other, url))
        assert len(ollama.seen) == 1
