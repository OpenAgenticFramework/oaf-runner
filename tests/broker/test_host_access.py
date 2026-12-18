# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Spike: an ``ask`` run asks the platform about a host it does not have (glue#55)."""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext

from oaf_runner.broker.credential_free import FreeHostRoutes
from tests.broker.test_credential_free import DOCS, FREE, HOST, call
from tests.broker_harness import HARNESS_LIMITS, UPSTREAM_DOMAIN, World, world


class FakeHostAccess:
    """M9's side: one card per (run, host); ``answer`` is what the person said (None: open)."""

    def __init__(self) -> None:
        self.calls = 0
        self.cards: dict[tuple[str, str], str | None] = {}
        self.answer: str | None = None
        self.inside: dict[str, int] = {}
        self.most_inside = 0

    async def ask_host(self, ctx: TenantContext, run_id: str, host: str) -> str:
        self.calls += 1
        self.inside[host] = self.inside.get(host, 0) + 1
        self.most_inside = max(self.most_inside, self.inside[host])
        await asyncio.sleep(0.05)  # a real round trip: lets a second request overlap this one
        self.inside[host] -= 1
        self.cards.setdefault((run_id, host), None)
        return self.answer or "pending"


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


async def ask_run(w: World, fake: FakeHostAccess | None, *, mode: str = "ask", wait: str = "poll",
                  deadline_s: float = 600.0, poll_s: float = 0.0) -> Any:
    run = await w.broker_run(routes=[DOCS], bound=[])
    w.broker._credential_free = FreeHostRoutes(scheme="http", port=DOCS.port)
    w.broker._host_access = fake
    w.broker._host_wait = wait
    w.broker._host_deadline_s = deadline_s
    w.broker._host_poll_s = poll_s
    tenant_id = w._runs[run.run_id].tenant_id
    w.broker.open_run(tenant_id, run.run_id, [], [], model_limits=HARNESS_LIMITS, web_access=mode)
    return run


async def test_listed_only_never_asks(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake, mode="listed_only")
    answer = await call(w, run)
    assert (answer.code, answer.upstream_called) == ("broker.destination_not_bound", False)
    assert fake.calls == 0


async def test_poll_answers_pending_then_reaches_the_host_after_allow(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    first = await call(w, run)
    assert (first.status, first.code, first.upstream_called) == (
        409, "broker.host_access_pending", False)
    assert list(fake.cards) == [(run.run_id, HOST)]
    fake.answer = "allowed"
    assert (await call(w, run)).status == 200
    calls = fake.calls
    assert (await call(w, run)).status == 200
    assert fake.calls == calls  # bound now: not asked again


async def test_poll_deny_is_remembered_without_a_second_card(w: World) -> None:
    fake = FakeHostAccess()
    fake.answer = "denied"
    run = await ask_run(w, fake)
    first = await call(w, run)
    assert (first.status, first.code) == (403, "broker.host_denied")
    again = await call(w, run)
    assert (again.code, again.upstream_called) == ("broker.host_denied", False)
    assert fake.calls == 1


async def test_two_concurrent_requests_raise_one_card(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    a, b = await asyncio.gather(call(w, run), call(w, run))
    assert {a.code, b.code} == {"broker.host_access_pending"}
    assert fake.most_inside == 1  # never two asks for one host in flight at once
    assert len(fake.cards) == 1


async def test_hold_waits_and_then_sends(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake, wait="hold", deadline_s=5, poll_s=0.05)

    async def allow_later() -> None:
        await asyncio.sleep(0.5)
        fake.answer = "allowed"

    answer, _ = await asyncio.gather(call(w, run), allow_later())
    assert answer.status == 200


async def test_hold_deadline_answers_denied(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake, wait="hold", deadline_s=0.3, poll_s=0.05)
    answer = await call(w, run)
    assert (answer.code, answer.upstream_called) == ("broker.host_denied", False)
    calls = fake.calls
    assert (await call(w, run)).code == "broker.host_denied"
    assert fake.calls == calls  # the expired card counts as a deny for the rest of the run


async def test_an_allowed_host_still_fails_the_address_check(w: World) -> None:
    fake = FakeHostAccess()
    fake.answer = "allowed"
    run = await ask_run(w, fake)
    meta = f"meta.{UPSTREAM_DOMAIN}"
    w.dns.table[meta] = ["169.254.169.254"]
    answer = await call(w, run, f"free.{meta}")
    assert (answer.code, answer.upstream_called) == ("broker.upstream_refused", False)


async def test_a_name_that_is_not_a_host_is_never_asked(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    for name in ("free.10.0.0.5", "free.docs", "free.UPPER.example.com"):
        answer = await call(w, run, name)
        assert answer.upstream_called is False
        assert answer.code != "broker.host_access_pending"
    assert fake.calls == 0


async def test_waiting_on_a_card_does_not_spend_the_refusal_budget(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    for _ in range(40):  # more than the limiter's burst of 30, with no time to refill
        assert (await call(w, run)).code == "broker.host_access_pending"
    fake.answer = "allowed"
    assert (await call(w, run)).status == 200


async def test_a_host_past_the_route_cap_is_refused_before_anyone_is_asked(w: World) -> None:
    from oaf_runner.broker.credential_free import MAX_FREE_ROUTES

    fake = FakeHostAccess()
    fake.answer = "allowed"
    run = await ask_run(w, fake)
    tenant = w._runs[run.run_id].tenant_id
    for i in range(MAX_FREE_ROUTES):
        w.broker.bind_free_host(tenant, run.run_id, f"h{i}.example.com")
    answer = await call(w, run)
    assert (answer.status, answer.code) == (403, "broker.destination_not_bound")
    assert fake.calls == 0


async def test_a_run_asks_about_at_most_as_many_hosts_as_it_could_bind(w: World) -> None:
    from oaf_runner.broker.credential_free import MAX_FREE_ROUTES

    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    codes = [(await call(w, run, f"free.x{i}.example.com")).code for i in range(MAX_FREE_ROUTES + 6)]
    assert codes.count("broker.host_access_pending") == MAX_FREE_ROUTES
    assert codes[-6:] == ["broker.destination_not_bound"] * 6
    assert len(fake.cards) == MAX_FREE_ROUTES
    state = w.broker._runs[(w._runs[run.run_id].tenant_id, run.run_id)]
    assert len(state.asked) <= MAX_FREE_ROUTES and len(state.ask_locks) <= MAX_FREE_ROUTES


async def test_a_box_resending_fast_does_not_set_how_often_m9_is_asked(w: World) -> None:
    fake = FakeHostAccess()
    run = await ask_run(w, fake)
    w.broker._host_poll_s = 10.0
    for _ in range(5):
        assert (await call(w, run)).code == "broker.host_access_pending"
    assert fake.calls == 1
