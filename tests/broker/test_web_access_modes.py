# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An unbound ``free.<host>`` decided by the run's web access mode (OpenAgenticFramework#55).

M10 *Amendments (2026-12-19, OpenAgenticFramework#55)* points 2 and 4; the asking itself (``ask``)
is in ``test_host_access.py``.
"""

from oaf_runner.broker.ratelimit import RefusalLimiter, counts_as_refusal
from tests.broker.host_access_double import FakeHostAccess, w, web_run
from tests.broker.test_credential_free import FREE, HOST, call
from tests.broker_harness import UPSTREAM_DOMAIN, World

__all__ = ["w"]

OTHER = f"other.{UPSTREAM_DOMAIN}"


async def test_listed_only_refuses_an_unbound_host_and_reports_it_once(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="listed_only")
    for _ in range(2):
        answer = await call(w, run, f"free.{OTHER}")
        assert (answer.status, answer.code) == (403, "broker.destination_not_bound")
        assert answer.upstream_called is False
    assert fake.reported == [(run.run_id, 3, OTHER)]
    assert fake.asked == []


async def test_listed_only_reports_at_most_64_hosts(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="listed_only")
    # Seventy refusals from one box: room for all of them, so the cap measured is the report's.
    w.broker.refusal_limiter = RefusalLimiter(burst=100)
    for i in range(70):
        await call(w, run, f"free.h{i}.{UPSTREAM_DOMAIN}")
    assert [h for _r, _f, h in fake.reported] == [f"h{i}.{UPSTREAM_DOMAIN}" for i in range(64)]


async def test_none_refuses_even_a_listed_host(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="none", free=[FREE])
    answer = await call(w, run)
    assert (answer.code, answer.upstream_called) == ("broker.destination_not_bound", False)
    assert fake.reported == [(run.run_id, 3, HOST)]
    assert fake.asked == []


async def test_any_public_sends_an_unbound_public_host_without_asking(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="any_public")
    answer = await call(w, run, FREE, "/page?q=1")
    assert (answer.status, answer.body) == (200, b'{"ok":true}')
    assert fake.asked == [] and fake.reported == []
    tenant_id = w._runs[run.run_id].tenant_id
    assert FREE not in w.broker._runs[(tenant_id, run.run_id)].routes


async def test_any_public_still_runs_the_address_check(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="any_public")
    w.dns.table[f"meta.{UPSTREAM_DOMAIN}"] = ["169.254.169.254"]
    meta = await call(w, run, f"free.meta.{UPSTREAM_DOMAIN}")
    assert (meta.code, meta.upstream_called) == ("broker.upstream_refused", False)
    await w.rebind_route_addresses("docs", ["10.0.0.5"])
    inside = await call(w, run)
    assert (inside.code, inside.upstream_called) == ("broker.upstream_refused", False)


async def test_a_name_that_is_not_a_plain_host_is_never_routed(w: World) -> None:
    fake = FakeHostAccess()
    run = await web_run(w, fake, mode="any_public")
    for name in ("free.10.0.0.5", "free.docs", "free.EXAMPLE.com"):
        answer = await call(w, run, name)
        assert answer.code in ("broker.destination_not_bound", "broker.request_form_refused")
        assert answer.upstream_called is False
    assert fake.reported == [] and fake.asked == []


async def test_a_run_without_web_access_behaves_as_today(w: World) -> None:
    run = await web_run(w, None, mode="listed_only", free=[FREE])
    assert (await call(w, run)).status == 200
    answer = await call(w, run, f"free.{OTHER}")
    assert (answer.code, answer.upstream_called) == ("broker.destination_not_bound", False)


async def test_a_failed_report_does_not_change_the_answer(w: World) -> None:
    fake = FakeHostAccess()
    fake.fail_with = ConnectionError("m9 down")
    run = await web_run(w, fake, mode="listed_only")
    answer = await call(w, run, f"free.{OTHER}")
    assert (answer.status, answer.code) == (403, "broker.destination_not_bound")


def test_host_access_pending_does_not_spend_the_refusal_budget() -> None:
    assert counts_as_refusal("broker.host_access_pending", 409) is False
    assert counts_as_refusal("broker.host_denied", 403) is True
