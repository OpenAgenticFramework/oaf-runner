# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's token-lookup cache (``broker.tokens``; M10 section 3 *Budget*; ADR 0019 Decision 7).

Over the real ``Broker`` in the broker harness. Each test names the invariant it would catch broken;
the planted violations are listed in the pull request that added them.
"""

import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.testing.m10_runner import RouteSpec
from oaf_kernel.time import utcnow
from pydantic import SecretStr

from oaf_runner.broker.revocations import Revocation, RevocationConsumer
from oaf_runner.broker.tokens import REVOCATION_FRESHNESS_S, TOKEN_CACHE_TTL_S, TokenCache

from .broker_harness import BOX_ADDRESS, OTHER_ADDRESS, World, world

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


class CountingTokens:
    """Wraps the harness's M01 rows and counts ``resolve_broker_token`` calls."""

    def __init__(self, inner: object) -> None:
        self.inner = inner
        self.resolves = 0
        self.live_checks = 0

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        self.resolves += 1
        return await self.inner.resolve_broker_token(token_hash, source)  # type: ignore[attr-defined,no-any-return]

    async def is_credential_live(self, ctx: object) -> bool:
        self.live_checks += 1
        return await self.inner.is_credential_live(ctx)  # type: ignore[attr-defined,no-any-return]


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as found:
        counting = CountingTokens(found.tokens)
        found.broker._identity = counting  # the seam the broker reads M01 through
        found.counting = counting  # type: ignore[attr-defined]
        yield found


def _counting(w: World) -> CountingTokens:
    return w.counting  # type: ignore[attr-defined,no-any-return]


async def test_a_hit_skips_the_lookup_but_never_the_live_check(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    for _ in range(3):
        assert (await w.broker_call(run)).code is None
    assert _counting(w).resolves == 1
    assert _counting(w).live_checks == 3


async def test_broker_token_cache_never_crosses_tenants(w: World) -> None:
    """ADR 0014's open bug class, broker row (audit G28). Two tenants' boxes have the **same**
    address on their own per-run networks; each token reaches only its own tenant and run, as M3
    is asked for the key, whichever was cached first."""
    a = await w.broker_run("A", routes=ROUTES)
    b = await w.broker_run("B", routes=ROUTES)
    asked: list[tuple[str, str]] = []
    vault = w.broker._vault
    real = vault.credential_for_broker_provider

    async def recorded(ctx: TenantContext, run_id: str, provider_id: str) -> SecretValue:
        asked.append((ctx.tenant_id, run_id))
        return await real(ctx, run_id, provider_id)

    vault.credential_for_broker_provider = recorded  # type: ignore[method-assign]

    for run in (a, b, a, b):
        assert (await w.broker_call(run)).code is None

    mine_a, mine_b = (w.tenant("A"), a.run_id), (w.tenant("B"), b.run_id)
    assert asked == [mine_a, mine_b, mine_a, mine_b]
    assert _counting(w).resolves == 2  # both hits on the second round
    assert w.broker.token_cache.runs() == {mine_a, mine_b}


async def test_a_cached_grant_is_never_served_for_another_token(w: World) -> None:
    """The key is the token's hash: a forged token from the cached source is still looked up and
    refused, never answered from the source's entry."""
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run)).code is None

    forged = await w.broker_call(run, token="forged-planted-" + "e" * 32)

    assert forged.code == "broker.token_invalid"
    assert len(await w.forwarded("llm")) == 1


async def test_a_cached_grant_is_never_served_to_another_source(w: World) -> None:
    """The key holds the source: the same token from another address is a miss, so M01's binding
    check runs and refuses it (``broker.source_mismatch``)."""
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run)).code is None

    other = await w.broker_call(run, source=OTHER_ADDRESS)

    assert other.code == "broker.source_mismatch"
    assert _counting(w).resolves == 2
    assert len(await w.forwarded("llm")) == 1


async def test_a_dead_run_credential_refuses_a_cached_token_and_drops_it(w: World) -> None:
    """Section 3: a dead run hash answers ``broker.run_ended`` and drops the cache entry -- on the
    very next call, with no event and no TTL wait."""
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run)).code is None

    await w.kill_run_credential(run)

    assert (await w.broker_call(run)).code == "broker.run_ended"
    assert w.broker.token_cache.runs() == set()
    assert len(await w.forwarded("llm")) == 1


async def test_revocation_event_drops_only_its_own_run(w: World) -> None:
    a = await w.broker_run("A", routes=ROUTES)
    b = await w.broker_run("B", routes=ROUTES)
    assert (await w.broker_call(a)).code is None
    assert (await w.broker_call(b)).code is None

    # The same run id under another tenant names nothing here.
    assert w.broker.tokens_revoked(w.tenant("B"), a.run_id) == 0
    assert w.broker.tokens_revoked(w.tenant("A"), a.run_id) == 1

    assert w.broker.token_cache.runs() == {(w.tenant("B"), b.run_id)}


async def test_revoked_token_with_a_live_credential_is_refused_after_the_event(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run)).code is None
    w.tokens.revoke(run.run_id)  # M01 revokes; the run credential is still live

    w.broker.tokens_revoked(w.tenant("A"), run.run_id)

    assert (await w.broker_call(run)).code == "broker.token_invalid"


async def test_close_and_drain_drop_the_runs_entries(w: World) -> None:
    a = await w.broker_run(routes=ROUTES)
    b = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(a)).code is None
    assert (await w.broker_call(b)).code is None

    await w.broker.drain_run(w.tenant("A"), a.run_id)
    assert w.broker.token_cache.runs() == {(w.tenant("A"), b.run_id)}
    w.broker.close_run(w.tenant("A"), b.run_id)
    assert w.broker.token_cache.runs() == set()


async def test_a_refusal_is_never_cached(w: World) -> None:
    """An unbound token is asked again on every call, so its binding is honoured the moment it
    is recorded and not a TTL later."""
    run = await w.broker_run(routes=ROUTES, bind=False)
    assert (await w.broker_call(run)).code == "broker.token_invalid"
    assert len(w.broker.token_cache) == 0

    await w.bind_broker_token(run)

    assert (await w.broker_call(run)).code is None


async def test_the_cache_keeps_hashes_only(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run)).code is None

    kept = w.broker.token_cache.keys()

    assert kept and all(run.token not in k and run.token.lower() not in k for k in kept)


def test_the_ttl_is_at_most_sixty_seconds_and_entries_expire() -> None:
    with pytest.raises(ValueError):
        TokenCache(TOKEN_CACHE_TTL_S + 0.001)
    with pytest.raises(ValueError):
        TokenCache(0)
    now = [0.0]
    cache = TokenCache(clock=lambda: now[0])
    grant = _expiring("ten_a", "run_a")
    cache.put("h", BOX_ADDRESS, grant)

    now[0] = TOKEN_CACHE_TTL_S - 0.01
    assert cache.get("h", BOX_ADDRESS) is grant
    now[0] = TOKEN_CACHE_TTL_S
    assert cache.get("h", BOX_ADDRESS) is None
    assert len(cache) == 0


def test_a_rewritten_entry_gets_a_fresh_ttl_and_the_table_is_bounded() -> None:
    now = [0.0]
    cache = TokenCache(max_entries=2, clock=lambda: now[0])
    cache.put("h1", BOX_ADDRESS, _expiring("ten_a", "run_1"))
    cache.put("h2", BOX_ADDRESS, _expiring("ten_a", "run_2"))
    cache.put("h3", BOX_ADDRESS, _expiring("ten_a", "run_3"))

    assert cache.get("h1", BOX_ADDRESS) is None  # the oldest went
    assert cache.get("h2", BOX_ADDRESS) is not None
    assert len(cache) == 2


def _expiring(tenant: str, run: str) -> BrokerGrant:
    return _grant(tenant, run).model_copy(update={"expires_at": utcnow() + timedelta(hours=1)})


def _grant(tenant: str, run: str) -> BrokerGrant:
    return BrokerGrant(
        tenant_id=tenant,
        run_id=run,
        version_ref="ver_planted",
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        run_credential_hash=SecretStr("planted-hash"),
    )


# --- review round 1 -----------------------------------------------------------------------------


class Outbox:
    """M01's outbox for the consumer: empty, or failing when ``down``."""

    def __init__(self) -> None:
        self.down = False

    async def start_cursor(self) -> int:
        return 0

    async def read(self, after: int, limit: int) -> list[Revocation]:
        if self.down:
            raise ConnectionError("database unavailable")
        return []


async def test_a_stalled_revocation_consumer_turns_the_cache_off(w: World) -> None:
    """A token-only revocation whose event never arrives is refused within the freshness bound,
    because past it the cache answers nothing and M01 is asked on every call."""
    now = [100.0]
    w.broker.token_cache = TokenCache(
        fresh_within_s=REVOCATION_FRESHNESS_S, clock=lambda: now[0], wall=w.identity.now
    )
    outbox = Outbox()
    consumer = RevocationConsumer(outbox, w.broker)
    run = await w.broker_run(routes=ROUTES)

    assert (await w.broker_call(run)).code is None  # never read yet: no answer from the cache
    assert (await w.broker_call(run)).code is None
    assert _counting(w).resolves == 2

    await consumer.poll()  # caught up at t=100
    assert (await w.broker_call(run)).code is None
    assert (await w.broker_call(run)).code is None
    assert _counting(w).resolves == 3  # one lookup, then a hit

    outbox.down = True  # the consumer stalls; M01 revokes the tokens alone, no event delivered
    w.tokens.revoke(run.run_id)
    with pytest.raises(ConnectionError):
        await consumer.poll()

    now[0] += REVOCATION_FRESHNESS_S + 0.001
    assert (await w.broker_call(run)).code == "broker.token_invalid"
    assert len(await w.forwarded("llm")) == 4


async def test_a_lookup_in_flight_during_a_revocation_is_not_cached(w: World) -> None:
    """The epoch: a lookup that started before a revocation was applied cannot put its (now
    revoked) grant back into the cache."""
    run = await w.broker_run(routes=ROUTES)
    gate = asyncio.Event()
    counting = _counting(w)
    real = counting.resolve_broker_token

    async def answered_then_delayed(token_hash: str, source: BrokerBinding) -> BrokerGrant:
        grant = await real(token_hash, source)  # M01 answered while the token was live
        await gate.wait()
        return grant

    counting.resolve_broker_token = answered_then_delayed  # type: ignore[method-assign]
    call = asyncio.ensure_future(w.broker_call(run))
    await asyncio.sleep(0.01)
    await w.end_run(run)  # M01 revokes; the event is applied while the lookup is in flight
    gate.set()
    assert (await call).code is None  # answered from the stale grant, once

    counting.resolve_broker_token = real  # type: ignore[method-assign]
    assert len(w.broker.token_cache) == 0
    assert (await w.broker_call(run)).code == "broker.token_invalid"


async def test_a_cached_token_past_its_expiry_is_refused(w: World) -> None:
    """Token and run credential expire together (30 minutes): the entry ends at the token's own
    expiry, and M01 then refuses the expired token."""
    run = await w.broker_run(routes=ROUTES)  # run credential and token: 30 minutes
    assert (await w.broker_call(run)).code is None

    await w.advance(timedelta(minutes=29, seconds=59))
    assert (await w.broker_call(run)).code is None  # still cached, still live
    await w.advance(timedelta(seconds=2))

    assert (await w.broker_call(run)).code == "broker.token_invalid"
    assert len(await w.forwarded("llm")) == 2


# --- review round 2 -----------------------------------------------------------------------------


async def test_a_cached_token_stops_at_its_own_expiry_though_its_credential_lives_on(
    w: World,
) -> None:
    """The run credential is renewed, the token is not extended: the cached token stops at its
    own expiry, not 60 s after it was cached and not when the credential ends."""
    run = await w.broker_run(routes=ROUTES)
    row = next(r for r in w.tokens.rows.values() if r["run_id"] == run.run_id)
    row["expires_at"] = w.identity.now() + timedelta(seconds=10)  # the credential has 30 minutes
    assert (await w.broker_call(run)).code is None
    assert (await w.broker_call(run)).code is None
    assert _counting(w).resolves == 1  # cached

    await w.advance(timedelta(seconds=10))

    assert (await w.broker_call(run)).code == "broker.token_invalid"
    assert len(await w.forwarded("llm")) == 2


def test_a_grant_that_names_no_expiry_is_never_cached() -> None:
    """The kernel's ``BrokerGrant`` today: no ``expires_at``, so nothing is cached and every call
    asks M01."""
    cache = TokenCache()

    assert not cache.put("h", BOX_ADDRESS, _grant("ten_a", "run_a"))
    assert cache.get("h", BOX_ADDRESS) is None and len(cache) == 0
