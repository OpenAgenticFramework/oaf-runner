# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``proxy_fetch`` for M13's chat delivery: route kind ``chat_delivery``, from service ``api``,
under the ``run`` credential that owns the pending action (contract M10 as amended 2026-11-19;
oaf-kernel#231; rule 10; oaf-runner#83).

Over the same real listener and database as ``test_proxy_fetch.py``: the kernel adapter checks the
service token and the forwarded credential, the callee pairs the route kind with its owning caller
and that caller's kinds (``FETCH_ROUTE_OWNERS``), and the allowlist is read from
``m10_runner.egress_allowlist`` for the run's tenant (R30) -- after the operator wrote a
``chat_delivery`` entry through A143, which 0006 taught the ninth kind.
"""

import base64
import uuid
from typing import Any

from .conftest import Credential
from .support import Reply, Upstream
from .test_proxy_fetch import OLLAMA, PUBLIC_A, World, code, entry, is_unreachable, world

__all__ = ["world"]  # the fixture, re-used

TOKEN = "Bearer planted-bot-token-5c2e"
MESSAGE = b'{"channel_id":"c1","message":"approve: https://oaf.example.test/a#planted"}'
PUBLIC_POST = "http://api.provider.example/api/v4/posts"
PRIVATE_POST = "http://chat.lan:8065/api/v4/posts"


def _post(url: str = PUBLIC_POST, **extra: Any) -> dict[str, Any]:
    """M13's call shape: one POST of the message, the bot token injected."""
    return {
        "method": "POST",
        "url": url,
        "route_kind": "chat_delivery",
        "headers": {"content-type": "application/json"},
        "injected_headers": {"authorization": TOKEN},
        "body": base64.b64encode(MESSAGE).decode(),
        **extra,
    }


async def _deliver(world: World, credential: Credential, **kw: Any) -> Any:
    url = kw.pop("url", PUBLIC_POST)
    return await world.fetch(credential, _post(url), caller=kw.pop("caller", "api"), **kw)


async def test_chat_delivery_is_served_from_api_under_a_run_credential(world: World) -> None:
    run = world.rows.credential("run", subject=uuid.uuid4())
    async with Upstream(Reply(201, [("Content-Type", "application/json")], b'{"id":"p1"}')) as up:
        world.backend.route(PUBLIC_A, 80, up)
        answer = await _deliver(world, run)
        assert answer.status_code == 200, answer.text
        assert answer.json()["status"] == 201
        (seen,) = up.seen
        assert (seen.method, seen.target, seen.body) == ("POST", "/api/v4/posts", MESSAGE)
        assert seen.header("authorization") == TOKEN
        # The bot token never comes back to the caller.
        assert "planted-bot-token" not in answer.text


async def test_chat_delivery_is_refused_from_any_other_service_or_credential_kind(
    world: World,
) -> None:
    """Rule 10's row: ``api`` under ``run`` is served; every other pair is refused before any
    address is resolved or any upstream opened."""
    async with Upstream(Reply(body=b"ok")) as up:
        world.backend.route(PUBLIC_A, 80, up)
        run = world.rows.credential("run")
        assert (await _deliver(world, run)).status_code == 200
        served = len(up.seen)

        # Another service, even under the run credential the route kind takes.
        for caller in ("triggers", "orchestrator", "runner"):
            refused = await _deliver(world, run, caller=caller)
            assert (refused.status_code, code(refused)) == (403, "auth.forbidden"), caller
        # ``api`` under a kind ``chat_delivery`` does not take, though ``key_test`` and ``oauth``
        # take them from the same service.
        for kind in ("session", "api_key", "job"):
            refused = await _deliver(world, world.rows.credential(kind))
            want = (403, "auth.credential_kind_not_accepted")
            assert (refused.status_code, code(refused)) == want, kind
        # A kind no route kind takes never reaches the handler.
        refused = await _deliver(world, world.rows.credential("delegation"))
        assert (refused.status_code, code(refused)) == (403, "auth.credential_kind_not_accepted")
        # The run credential cannot borrow another route kind of ``api``'s.
        for kind in ("key_test", "oauth"):
            borrowed = {**_post(), "route_kind": kind}
            if kind == "key_test":
                borrowed = {"method": "GET", "url": PUBLIC_POST, "route_kind": kind}
            refused = await world.fetch(run, borrowed)
            want = (403, "auth.credential_kind_not_accepted")
            assert (refused.status_code, code(refused)) == want, kind
        assert len(up.seen) == served
        assert world.dns.calls.count("api.provider.example") == 1


async def test_chat_delivery_is_post_only(world: World) -> None:
    """Rule 10's row sends one POST: any other method is refused at validation, nothing sent."""
    run = world.rows.credential("run")
    for method in ("GET", "HEAD", "PUT", "PATCH", "DELETE"):
        request = {**_post(), "method": method}
        if method not in ("PUT", "PATCH"):
            request.pop("body")
        answer = await world.fetch(run, request)
        assert (answer.status_code, code(answer)) == (422, "request.validation"), method
        assert "planted" not in answer.text
    assert world.backend.connects == []


async def test_chat_delivery_to_a_private_server_needs_a_chat_delivery_entry_for_the_runs_tenant(
    world: World,
) -> None:
    """R30 for ``chat_delivery``: a private chat server not on the allowlist is
    ``egress.unreachable`` with nothing opened; another tenant's ``chat_delivery`` entry and this
    tenant's entry of another route kind never open it; this tenant's ``chat_delivery`` entry does,
    for this tenant's run only; and an installation-wide one opens it for every tenant."""
    operator = world.rows.operator()
    tenant = uuid.uuid4()
    run = world.rows.credential("run", tenant)
    other = world.rows.credential("run")
    elsewhere = world.rows.credential("run")
    world.dns.table["chat.lan"] = [OLLAMA]
    chat = {"target": OLLAMA, "port": 8065, "reason": "on-premises chat server"}
    async with Upstream(Reply(201, body=b'{"id":"p1"}')) as server:
        world.backend.route(OLLAMA, 8065, server)
        assert is_unreachable(await _deliver(world, run, url=PRIVATE_POST))
        assert world.backend.connects == []

        await world.allow(
            operator,
            entry(**chat, route_kinds=["chat_delivery"], tenants=[other.tenant_id]),
            entry(**chat, route_kinds=["key_test", "oauth", "watcher"], tenants=[run.tenant_id]),
        )
        assert is_unreachable(await _deliver(world, run, url=PRIVATE_POST))
        assert server.seen == []

        await world.allow(
            operator, entry(**chat, route_kinds=["chat_delivery"], tenants=[run.tenant_id])
        )
        listed = (await world.operator("GET", operator)).json()["entries"]
        assert [e["route_kinds"] for e in listed] == [["chat_delivery"]]
        answer = await _deliver(world, run, url=PRIVATE_POST)
        assert answer.status_code == 200, answer.text
        assert answer.json()["status"] == 201
        assert is_unreachable(await _deliver(world, elsewhere, url=PRIVATE_POST))
        assert len(server.seen) == 1

        await world.allow(operator, entry(**chat, route_kinds=["chat_delivery"]))
        assert (await _deliver(world, elsewhere, url=PRIVATE_POST)).status_code == 200
        assert len(server.seen) == 2
