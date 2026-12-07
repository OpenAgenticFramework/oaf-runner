# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Broker refusals rate-limited per source (``broker.ratelimit``; M10 section 3; ADR 0004 point 3;
Gaps G55): ``test_broker_refusals_rate_limited_per_source`` and its edges, over the real broker and
relay in the broker harness."""

import asyncio
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.testing.m10_runner import RouteSpec

from oaf_runner.broker.core import BoxRequest
from oaf_runner.broker.ratelimit import BURST, RefusalLimiter, counts_as_refusal

from .broker_harness import BOX_ADDRESS, OTHER_ADDRESS, World, collect, world

ROUTES = (
    RouteSpec(
        route="llm",
        kind="provider",
        addresses=("151.101.1.1",),
        port=80,
        inject_header="x-api-key",
        inject_format="{}",
        methods=("POST", "GET"),
        paths=("/v1/",),
    ),
)
FORGED = "forged-planted-" + "d" * 32


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class CountingTokens:
    def __init__(self, inner: object) -> None:
        self.inner = inner
        self.resolves = 0

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        self.resolves += 1
        return await self.inner.resolve_broker_token(token_hash, source)  # type: ignore[attr-defined,no-any-return]

    async def is_credential_live(self, ctx: object) -> bool:
        return await self.inner.is_credential_live(ctx)  # type: ignore[attr-defined,no-any-return]


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as found:
        found.clock = Clock()  # type: ignore[attr-defined]
        found.broker.refusal_limiter = RefusalLimiter(clock=found.clock)  # type: ignore[attr-defined]
        found.counting = CountingTokens(found.tokens)  # type: ignore[attr-defined]
        found.broker._identity = found.counting  # type: ignore[attr-defined]
        yield found


async def _flood(w: World, run: object, source: str, n: int) -> None:
    for _ in range(n):
        answer = await w.broker_call(run, token=FORGED, source=source)  # type: ignore[arg-type]
        assert answer.code == "broker.token_invalid"


async def test_broker_refusals_rate_limited_per_source(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    await _flood(w, run, OTHER_ADDRESS, int(BURST))
    looked_up = w.counting.resolves  # type: ignore[attr-defined]

    limited = await w.broker_call(run, token=FORGED, source=OTHER_ADDRESS)

    assert (limited.status, limited.code) == (429, "broker.rate_limited")
    assert limited.header_values("retry-after") == ["1"]
    assert not limited.body_read and not limited.upstream_called
    assert w.counting.resolves == looked_up  # type: ignore[attr-defined]  # no M01 lookup
    assert b"oaf-broker:" in limited.body
    # Another source -- the box with its real token -- is untouched.
    assert (await w.broker_call(run)).code is None
    assert "broker refused: code=broker.rate_limited" in "\n".join(w.logs.lines)


async def test_a_limited_source_recovers_at_the_refill_rate_and_429_spends_nothing(
    w: World,
) -> None:
    run = await w.broker_run(routes=ROUTES)
    await _flood(w, run, BOX_ADDRESS, int(BURST))
    for _ in range(5):  # 429s while limited spend nothing
        assert (await w.broker_call(run)).code == "broker.rate_limited"

    w.clock.now += 1.0  # type: ignore[attr-defined]

    assert (await w.broker_call(run)).code is None  # one earned back, and a success spends none
    assert (await w.broker_call(run)).code is None
    assert (await w.broker_call(run, token=FORGED)).code == "broker.token_invalid"
    assert (await w.broker_call(run)).code == "broker.rate_limited"


async def test_relay_refusals_share_the_sources_budget(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    for _ in range(int(BURST)):
        response = await w.relay.handle(
            BoxRequest(method="GET", target="/outside/v1", source=OTHER_ADDRESS)
        )
        await collect(response)
        assert response.code == "broker.request_form_refused"

    relay = await w.relay.handle(BoxRequest(method="GET", target="/v1/x", source=OTHER_ADDRESS))
    await collect(relay)
    broker = await w.broker_call(run, source=OTHER_ADDRESS)

    assert relay.code == "broker.rate_limited" and relay.status == 429
    assert broker.code == "broker.rate_limited"
    assert (await w.broker_call(run)).code is None


async def test_unreachable_upstream_spends_nothing(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    w.backend.routes.clear()  # every upstream connection now fails: 502, not the box's refusal
    for _ in range(int(BURST) + 5):
        answer = await w.broker_call(run)
        assert answer.code == "broker.upstream_unreachable"
    # The whole budget is still there: a full burst of the box's own refusals is answered.
    await _flood(w, run, BOX_ADDRESS, int(BURST))
    assert (await w.broker_call(run)).code == "broker.rate_limited"


def test_what_counts_as_a_refusal() -> None:
    assert counts_as_refusal("broker.token_invalid", 401)
    assert counts_as_refusal("broker.path_refused", 403)
    assert not counts_as_refusal("broker.upstream_unreachable", 502)
    assert not counts_as_refusal("broker.rate_limited", 429)


def test_the_source_table_is_bounded_and_forgets_refilled_sources_first() -> None:
    clock = Clock()
    limiter = RefusalLimiter(burst=2, refill_per_s=0.25, max_sources=2, clock=clock)
    a, b, c = ("l", "a"), ("l", "b"), ("l", "c")
    for _ in range(3):
        limiter.take(a)  # "a" is limited
    limiter.take(b)
    clock.now += 5  # "b" has refilled to its burst; "a" has not
    limiter.take(c)

    assert set(limiter._buckets) == {a, c}
    with pytest.raises(ValueError):
        RefusalLimiter(burst=0)


async def test_two_runs_whose_boxes_share_an_address_have_separate_budgets(w: World) -> None:
    """Review round 1: boxes on two runs' networks can hold the same address. The broker listens
    on its own address on each run's network, so the budget is per (listener, box address)."""
    a = await w.broker_run("A", routes=ROUTES)
    b = await w.broker_run("B", routes=ROUTES)
    for _ in range(int(BURST)):
        answer = await w.broker_call(a, token=FORGED, listener="172.31.0.1")
        assert answer.code == "broker.token_invalid"
    assert (await w.broker_call(a, listener="172.31.0.1")).code == "broker.rate_limited"

    # Run B's box has the same address (BOX_ADDRESS) on its own network.
    assert (await w.broker_call(b, listener="172.31.0.17")).code is None


async def test_concurrent_forged_requests_reserve_before_the_lookup(w: World) -> None:
    """Review round 1: the unit is taken before M01 is asked, so concurrent forged requests
    cannot all pass a check made before any of them was refused."""
    run = await w.broker_run(routes=ROUTES)
    gate = asyncio.Event()
    inner = w.counting  # type: ignore[attr-defined]
    real = inner.resolve_broker_token

    async def slow(token_hash: str, source: BrokerBinding) -> BrokerGrant:
        await gate.wait()
        return await real(token_hash, source)

    inner.resolve_broker_token = slow
    calls = [
        asyncio.ensure_future(w.broker_call(run, token=FORGED, source=OTHER_ADDRESS))
        for _ in range(int(BURST) * 3)
    ]
    await asyncio.sleep(0.05)
    gate.set()
    answers = await asyncio.gather(*calls)

    codes = [a.code for a in answers]
    assert codes.count("broker.token_invalid") == int(BURST)
    assert codes.count("broker.rate_limited") == int(BURST) * 2
    assert inner.resolves == int(BURST)
