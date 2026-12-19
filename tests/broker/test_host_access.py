# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An ``ask`` run asks M09 about a site it has not bound (OpenAgenticFramework#55).

M10 *Amendments (2026-12-19, OpenAgenticFramework#55)* point 3: poll, never hold. The broker
answers ``409 broker.host_access_pending`` at once, asks M09 at its own pace, binds the host on
``allowed`` and answers ``403 broker.host_denied`` on ``denied``.
"""

import asyncio

from oaf_kernel.errors import ApiError

from oaf_runner.broker.credential_free import FreeHostRoutes
from oaf_runner.broker.ratelimit import RefusalLimiter
from tests.broker.host_access_double import FakeHostAccess, w, web_run
from tests.broker.test_credential_free import DOCS, FREE, HOST, call
from tests.broker_harness import HARNESS_LIMITS, UPSTREAM_DOMAIN, World

__all__ = ["w"]


def _run_state(w: World, run: object) -> object:
    run_id = run.run_id  # type: ignore[attr-defined]
    return w.broker._runs[(w._runs[run_id].tenant_id, run_id)]


async def test_a_new_host_answers_pending_then_reaches_the_host_after_allow(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 0.0
    first = await call(w, run)
    assert (first.status, first.code, first.upstream_called) == (
        409,
        "broker.host_access_pending",
        False,
    )
    fake.answer = "allowed"
    second = await call(w, run)
    assert (second.status, second.body) == (200, b'{"ok":true}')
    assert fake.asked == [(run.run_id, 3, HOST)] * 2
    # Bound for the rest of the run: the next request is not asked about.
    assert (await call(w, run)).status == 200
    assert len(fake.asked) == 2


async def test_m9_is_asked_at_the_brokers_pace_not_the_boxs(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 60.0
    for _ in range(20):
        assert (await call(w, run)).code == "broker.host_access_pending"
    assert len(fake.asked) == 1


async def test_deny_is_remembered_and_m9_is_not_asked_again(w: World) -> None:
    fake = FakeHostAccess()
    fake.answer = "denied"
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 0.0
    for _ in range(4):
        answer = await call(w, run)
        assert (answer.status, answer.code, answer.upstream_called) == (
            403,
            "broker.host_denied",
            False,
        )
    assert len(fake.asked) == 1


async def test_two_concurrent_requests_ask_once(w: World) -> None:
    fake = FakeHostAccess()
    fake.delay_s = 0.1
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 60.0
    answers = await asyncio.gather(call(w, run), call(w, run))
    assert {a.code for a in answers} == {"broker.host_access_pending"}
    assert len(fake.asked) == 1 and fake.most_inside == 1


async def test_an_allowed_host_still_fails_the_address_check(w: World) -> None:
    fake = FakeHostAccess()
    fake.answer = "allowed"
    run = await web_run(w, fake)
    await w.rebind_route_addresses("docs", ["10.0.0.5"])
    answer = await call(w, run)
    assert (answer.code, answer.upstream_called) == ("broker.upstream_refused", False)


async def test_the_65th_host_is_refused_before_anyone_is_asked_and_reported(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake)
    w.broker.refusal_limiter = RefusalLimiter(burst=200)
    hosts = [f"h{i}.{UPSTREAM_DOMAIN}" for i in range(65)]
    for host in hosts[:64]:
        assert (await call(w, run, f"free.{host}")).code == "broker.host_access_pending"
    last = await call(w, run, f"free.{hosts[64]}")
    assert (last.status, last.code) == (403, "broker.destination_not_bound")
    assert [h for _r, _f, h in fake.asked] == hosts[:64]
    assert fake.reported == [(run.run_id, 3, hosts[64])]


async def test_bound_hosts_count_against_the_cap(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, free=[f"free.l{i}.{UPSTREAM_DOMAIN}" for i in range(60)])
    w.broker.refusal_limiter = RefusalLimiter(burst=200)
    for i in range(4):
        assert (await call(w, run, f"free.n{i}.{UPSTREAM_DOMAIN}")).code == (
            "broker.host_access_pending"
        )
    fifth = await call(w, run, f"free.n4.{UPSTREAM_DOMAIN}")
    assert fifth.code == "broker.destination_not_bound"
    assert len(fake.asked) == 4


async def test_an_answer_for_a_replaced_attempt_binds_nothing(w: World) -> None:
    fake = FakeHostAccess()
    fake.delay_s = 0.2
    fake.answer = "allowed"
    run = await web_run(w, fake)
    tenant_id = w._runs[run.run_id].tenant_id
    asking = asyncio.ensure_future(call(w, run))
    await asyncio.sleep(0.05)  # the ask is in flight at M09
    w.broker.open_run(
        tenant_id, run.run_id, [], [], model_limits=HARNESS_LIMITS, web_access="ask", fencing=4
    )
    answer = await asking
    assert (answer.code, answer.upstream_called) == ("broker.run_ended", False)
    assert FREE not in _run_state(w, run).routes  # type: ignore[attr-defined]


async def test_m9_failing_answers_upstream_unreachable_and_asks_again_later(w: World) -> None:
    fake = FakeHostAccess()
    fake.fail_with = ApiError("platform.unavailable", status=503)
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 0.0
    answer = await call(w, run)
    assert (answer.status, answer.code) == (502, "broker.upstream_unreachable")
    fake.fail_with = None
    fake.answer = "allowed"
    assert (await call(w, run)).status == 200
    assert len(fake.asked) == 2


async def test_m9_saying_the_run_ended_answers_run_ended(w: World) -> None:
    for code in ("run.ended", "run_operation.stale_fencing", "run.not_found"):
        fake = FakeHostAccess()
        fake.fail_with = ApiError(code, status=409)
        run = await web_run(w, fake)
        answer = await call(w, run)
        assert (answer.code, answer.upstream_called) == ("broker.run_ended", False), code


async def test_a_restarted_broker_asks_again_and_m9_answers_from_the_card(w: World) -> None:
    fake = FakeHostAccess()
    fake.answer = "allowed"
    run = await web_run(w, fake)
    assert (await call(w, run)).status == 200
    tenant_id = w._runs[run.run_id].tenant_id
    broker = w.restart_broker()
    assert broker._host_access is fake  # the new process is wired to M09 as the old one was
    broker._credential_free = FreeHostRoutes(scheme="http", port=DOCS.port)
    broker.open_run(
        tenant_id, run.run_id, [], [], model_limits=HARNESS_LIMITS, web_access="ask", fencing=3
    )
    assert (await call(w, run)).status == 200
    assert len(fake.asked) == 2 and len(fake.cards) == 1


async def test_hosts_sent_at_once_cannot_pass_the_cap(w: World) -> None:
    """Review: the cap is taken before anyone is asked, so requests for different new hosts sent
    together cannot all pass it while M09 is still answering the first ones."""
    fake = FakeHostAccess()
    fake.delay_s = 0.1
    run = await web_run(w, fake)
    w.broker.refusal_limiter = RefusalLimiter(burst=500)
    hosts = [f"c{i}.{UPSTREAM_DOMAIN}" for i in range(100)]
    answers = await asyncio.gather(*(call(w, run, f"free.{h}") for h in hosts))
    assert len(fake.asked) == 64
    assert sum(a.code == "broker.destination_not_bound" for a in answers) == 36
    assert len(_run_state(w, run).ask_locks) <= 64  # type: ignore[attr-defined]


async def test_m9_failing_is_asked_again_only_at_the_brokers_pace(w: World) -> None:
    """Review: a box resending while M09 is down must not set how often M09 is asked."""
    fake = FakeHostAccess()
    fake.fail_with = ApiError("platform.unavailable", status=503)
    run = await web_run(w, fake)
    w.broker._host_ask_interval_s = 60.0
    for _ in range(10):
        answer = await call(w, run)
        assert answer.code == "broker.upstream_unreachable"
    assert len(fake.asked) == 1


async def test_hosts_that_failed_to_ask_stay_within_the_cap(w: World) -> None:
    fake = FakeHostAccess()
    fake.fail_with = ApiError("platform.unavailable", status=503)
    run = await web_run(w, fake)
    w.broker.refusal_limiter = RefusalLimiter(burst=1000)
    for i in range(300):
        await call(w, run, f"free.f{i}.{UPSTREAM_DOMAIN}")
    state = _run_state(w, run)
    assert len(state.ask_locks) <= 64 and len(state.asked) <= 64  # type: ignore[attr-defined]
