# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's token-lookup cache (contract M10 section 3 *Budget*; ADR 0019 Decision 7).

``M01.resolve_broker_token`` is the broker's per-call miss. This cache keeps its **positive**
answers for at most :data:`TOKEN_CACHE_TTL_S` seconds, so a call on a hit makes no M01 lookup.

**What a hit still checks.** Only the token lookup is cached. The run credential the grant names is
checked live through ``M01.is_credential_live`` on **every** call, hit or miss (worker ruling, see
below), so every way a run ends -- a terminal state, a new claim (A13 revokes the previous claim's
run credential and broker tokens together), an expired lease -- is refused on the next call, not
after the TTL.

**The key is the token's hash and the box's source address, together.** A grant is only ever
served to the exact token M01 resolved, presented from the exact source M01 checked it against:

* a different token, from any tenant, never reads another token's entry (the hash is the key), so
  two tenants' runs whose boxes share an address on their separate per-run networks never meet
  here (ADR 0014's open bug class, broker row; audit G28);
* the same token from another source is a miss, so M01's source binding is asked again and refuses
  it (``broker.source_mismatch``): a cached grant never widens the binding.

**What is never cached:** a refusal (an unbound, forged or revoked token is asked again every time,
which the per-source refusal limit bounds), the token itself (only its sha256, which M01 already
keys by), and anything about a secret.

**Fail safe when revocations are not being read.** A cache built with ``fresh_within_s`` (the
broker process's: :data:`REVOCATION_FRESHNESS_S`, three poll intervals) answers nothing -- every
call goes to M01 -- unless the revocation consumer has finished a successful read of M01's outbox
within that bound (``mark_fresh``). A stalled or failing consumer therefore costs latency, never a
revoked token's admission past the bound. The broker test harness delivers revocations
synchronously and builds its cache without the bound.

**No stale re-insert.** Every drop moves a global epoch. A lookup reads the epoch before asking M01
and inserts only if the epoch has not moved since, so a lookup that was in flight while a
revocation was applied cannot put the revoked grant back.

**Expiry: never past the token's own.** An entry lives until the earlier of insert + TTL and the
broker token's own ``expires_at``, read from the lookup's answer (:func:`grant_expiry`). **A grant
that names no expiry is not cached at all**: a token whose run credential is renewed while the
token is not extended must stop at its own expiry, and only M01 knows it. ``BrokerGrant.expires_at``
is optional in the kernel (oaf-kernel#150, ruled on oaf-runner#4 and oaf-runner#53), so an M01
that leaves it out turns the cache off rather than letting an entry outlive the token.

**Dropped:** at its TTL; for the run on ``close_run`` and ``drain_run`` (``stop_box``); for the
run when the live check finds its credential dead (section 3: "the cache entry is dropped"); and
for the run on ``identity.broker_token.revoked`` (section 4 *Consumed*, ``broker.revocations``).
The table is bounded: past :data:`MAX_ENTRIES` the oldest entry goes first.

Worker ruling (the contract caches "lookups" and is silent on the live check):
``is_credential_live`` stays per call. It costs one M01 call on a hit, inside the 10 ms budget on
the platform network, and it is what makes revocation immediate rather than "within 60 s" on the
paths where M01 writes no event (A13's revocations write none: oaf-api ``0025_run_credentials``).
"""

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from oaf_kernel.contracts.m01_identity import BrokerGrant
from oaf_kernel.time import utcnow

__all__ = [
    "MAX_ENTRIES",
    "REVOCATION_FRESHNESS_S",
    "TOKEN_CACHE_TTL_S",
    "TokenCache",
    "grant_expiry",
]

TOKEN_CACHE_TTL_S = 60.0  # section 3 *Budget*: cache TTL <= 60 s
# How recent the revocation consumer's last successful read must be for the cache to answer: three
# of its poll intervals (``broker.revocations.POLL_INTERVAL_S``, 1 s).
REVOCATION_FRESHNESS_S = 3.0
MAX_ENTRIES = 16384  # far above the boxes one broker serves; a bound, not a target


@dataclass(frozen=True, eq=False)
class _Entry:
    grant: BrokerGrant
    expires: float  # insert + TTL, on the monotonic clock
    token_expires: datetime  # the token's own expiry, on the wall clock


def grant_expiry(grant: BrokerGrant) -> datetime | None:
    """The broker token's own expiry as M01's lookup answered it (``BrokerGrant.expires_at``), or
    ``None`` when the answer names none or names a naive time: then the grant is not cached."""
    value = grant.expires_at
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value
    return None


class TokenCache:
    """Positive ``resolve_broker_token`` answers by ``(token hash, source)``, for at most
    ``ttl_s`` seconds. ``clock`` is monotonic; a test replaces it."""

    def __init__(
        self,
        ttl_s: float = TOKEN_CACHE_TTL_S,
        *,
        max_entries: int = MAX_ENTRIES,
        fresh_within_s: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], datetime] = utcnow,
    ) -> None:
        if not 0 < ttl_s <= TOKEN_CACHE_TTL_S:
            raise ValueError(f"the token cache TTL must be above 0 and at most {TOKEN_CACHE_TTL_S}")
        if max_entries < 1:
            raise ValueError("the token cache must hold at least one entry")
        self._ttl = ttl_s
        self._max = max_entries
        self._clock = clock
        self._wall = wall
        self._entries: OrderedDict[tuple[str, str], _Entry] = OrderedDict()
        if fresh_within_s is not None and fresh_within_s <= 0:
            raise ValueError("the revocation freshness bound must be above 0")
        self._fresh_within = fresh_within_s
        self._fresh_at: float | None = None
        self._epoch = 0

    @property
    def epoch(self) -> int:
        """Moves on every drop; a lookup inserts only under the epoch it started in."""
        return self._epoch

    def mark_fresh(self, at: float | None = None) -> None:
        """The revocation consumer finished a successful read that started at ``at``."""
        self._fresh_at = self._clock() if at is None else at

    def now(self) -> float:
        return self._clock()

    def answering(self) -> bool:
        """Whether the cache may answer: always without a freshness bound, else only while the
        revocation consumer's last successful read is within it."""
        if self._fresh_within is None:
            return True
        return self._fresh_at is not None and self._clock() - self._fresh_at <= self._fresh_within

    def __repr__(self) -> str:
        return f"TokenCache(entries={len(self._entries)})"

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, token_hash: str, source: str) -> BrokerGrant | None:
        if not self.answering():
            return None
        key = (token_hash, source)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if self._clock() >= entry.expires or self._wall() >= entry.token_expires:
            del self._entries[key]
            return None
        return entry.grant

    def put(
        self, token_hash: str, source: str, grant: BrokerGrant, *, epoch: int | None = None
    ) -> bool:
        """Keep ``grant`` until the earlier of the TTL and the token's own expiry, unless the grant
        names no expiry, the token has already expired, or a drop happened since ``epoch`` was
        read. Returns whether kept."""
        if (epoch is not None and epoch != self._epoch) or not self.answering():
            return False
        token_expires = grant_expiry(grant)
        if token_expires is None or self._wall() >= token_expires:
            return False
        key = (token_hash, source)
        self._entries.pop(key, None)
        self._entries[key] = _Entry(grant, self._clock() + self._ttl, token_expires)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)
        return True

    def drop_run(self, tenant_id: str, run_id: str) -> int:
        """Forget every entry for the run; returns how many went."""
        self._epoch += 1
        keys = [
            k
            for k, e in self._entries.items()
            if e.grant.run_id == run_id and e.grant.tenant_id == tenant_id
        ]
        for key in keys:
            del self._entries[key]
        return len(keys)

    def clear(self) -> None:
        self._epoch += 1
        self._entries.clear()

    def keys(self) -> list[str]:
        """What the cache keeps that derives from a token: its sha256 and the source, per entry."""
        return [f"{token_hash}@{source}" for token_hash, source in self._entries]

    def runs(self) -> set[tuple[str, str]]:
        """The ``(tenant, run)`` pairs with an entry: ids only, for tests and health."""
        return {(e.grant.tenant_id, e.grant.run_id) for e in self._entries.values()}
