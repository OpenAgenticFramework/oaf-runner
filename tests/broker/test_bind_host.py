# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Spike: a credential-free host bound to a run that is already open (glue#55)."""

from collections.abc import AsyncIterator
from typing import Any

import pytest

from oaf_runner.broker.credential_free import MAX_FREE_ROUTES
from tests.broker.test_credential_free import FREE, HOST, call, free_run
from tests.broker_harness import UPSTREAM_DOMAIN, World, world


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def _tenant(w: World, run: Any) -> str:
    return w._runs[run.run_id].tenant_id


async def test_a_host_bound_to_a_live_run_is_reached(w: World) -> None:
    run = await free_run(w, names=["free.unrelated.example"])
    first = await call(w, run)
    assert (first.code, first.upstream_called) == ("broker.destination_not_bound", False)
    assert w.broker.bind_free_host(_tenant(w, run), run.run_id, HOST) is True
    assert (await call(w, run)).status == 200
    # Binding again is a no-op that still says yes.
    assert w.broker.bind_free_host(_tenant(w, run), run.run_id, HOST) is True


async def test_a_bound_host_still_fails_the_address_check(w: World) -> None:
    run = await free_run(w, names=["free.unrelated.example"])
    meta = f"meta.{UPSTREAM_DOMAIN}"
    w.dns.table[meta] = ["169.254.169.254"]
    assert w.broker.bind_free_host(_tenant(w, run), run.run_id, meta) is True
    answer = await call(w, run, f"free.{meta}")
    assert (answer.code, answer.upstream_called) == ("broker.upstream_refused", False)
    await w.rebind_route_addresses("docs", ["10.0.0.5"])
    assert w.broker.bind_free_host(_tenant(w, run), run.run_id, HOST) is True
    assert (await call(w, run)).code == "broker.upstream_refused"


async def test_bind_refuses_an_unknown_or_closed_run(w: World) -> None:
    run = await free_run(w)
    tenant = _tenant(w, run)
    assert w.broker.bind_free_host(tenant, "run_nope", HOST) is False
    w.broker.close_run(tenant, run.run_id)
    assert w.broker.bind_free_host(tenant, run.run_id, f"other.{UPSTREAM_DOMAIN}") is False
    state = w.broker._runs.get((tenant, run.run_id))
    assert state is None or f"free.other.{UPSTREAM_DOMAIN}" not in state.routes


async def test_bind_refuses_an_ip_literal_and_the_65th_route(w: World) -> None:
    names = [f"free.h{i}.example.com" for i in range(MAX_FREE_ROUTES - 1)] + [FREE]
    run = await free_run(w, names=names)
    tenant = _tenant(w, run)
    with pytest.raises(ValueError):
        w.broker.bind_free_host(tenant, run.run_id, "10.0.0.5")
    with pytest.raises(ValueError):
        w.broker.bind_free_host(tenant, run.run_id, "one-too-many.example.com")
    assert "free.one-too-many.example.com" not in w.broker._runs[(tenant, run.run_id)].routes
