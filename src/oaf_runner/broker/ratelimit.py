# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Refusals rate-limited per source (contract M10 section 3; ADR 0004 point 3; Gaps G55).

ADR 0004 point 3 names the broker's handling of unauthenticated requests as attack surface: every
forged or unbound token is an M01 lookup, so a box that sends them in a loop turns the broker into
a load generator against the platform. Section 3: "refusals are rate-limited per source and logged;
a source over its refusal rate gets 429 ``broker.rate_limited``".

**What a source is: the listener and the peer address together.** The broker binds its listeners
on its own address on each run's network, and every run has its own subnet, so the listener's
address names the run's network. Boxes on two runs' networks can hold the same address; keyed by
``(listener, peer)`` they still have separate budgets, so one tenant's box cannot spend another's.

**A token bucket, reserved before the work.** Each source starts with :data:`BURST` units and earns
:data:`REFILL_PER_S` back each second. Every request **takes** one unit before its token is looked
up or its body read; a request with no unit left is answered 429 ``broker.rate_limited`` at once.
The unit is **refunded** when the request ends in anything but a refusal of the box's own (an
answered call, ``broker.upstream_unreachable``), so a box that follows its routes nets zero while
concurrent forged-token requests cannot all slip past a check made before any of them was refused:
at most :data:`BURST` of them reach M01 at once. The 429 itself takes nothing, so a limited source
recovers at the refill rate whatever it sends. The broker and the API relay share each budget.

**Nothing shared, nothing kept.** A bucket holds a count and a time, no tenant data, no token. The
table is bounded: past :data:`MAX_SOURCES`, sources whose bucket has refilled are forgotten first
(nothing is lost: a full bucket is the starting state), then the least recently used.

Worker ruling (the contract names the limit, not its size): 30 at once, then one a second.
"""

import math
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

__all__ = ["BURST", "MAX_SOURCES", "REFILL_PER_S", "RefusalLimiter", "Source", "counts_as_refusal"]

BURST = 30.0
REFILL_PER_S = 1.0
MAX_SOURCES = 8192

Source = tuple[str, str]  # (the listener's address, the peer's address)

# OpenAgenticFramework#55: a card still open is the person's wait, not the box's mistake, so a box
# that sends its request again while it waits spends none of its refusal budget.
_NOT_THE_BOX = frozenset(
    {"broker.upstream_unreachable", "broker.rate_limited", "broker.host_access_pending"}
)


def counts_as_refusal(code: str, status: int) -> bool:
    """Whether a refusal keeps the unit it took: a 4xx refusal of the box's own request."""
    return 400 <= status < 500 and code not in _NOT_THE_BOX


@dataclass(eq=False)
class _Bucket:
    tokens: float
    at: float


class RefusalLimiter:
    """The refusal budget of each source. ``clock`` is monotonic; a test replaces it."""

    def __init__(
        self,
        *,
        burst: float = BURST,
        refill_per_s: float = REFILL_PER_S,
        max_sources: int = MAX_SOURCES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if burst < 1 or refill_per_s <= 0 or max_sources < 1:
            raise ValueError("the refusal limit needs a burst of 1 or more and a positive refill")
        self._burst = burst
        self._refill = refill_per_s
        self._max = max_sources
        self._clock = clock
        self._buckets: OrderedDict[Source, _Bucket] = OrderedDict()

    def __repr__(self) -> str:
        return f"RefusalLimiter(sources={len(self._buckets)})"

    def _level(self, bucket: _Bucket, now: float) -> float:
        return min(self._burst, bucket.tokens + (now - bucket.at) * self._refill)

    def take(self, source: Source) -> int | None:
        """Reserve one unit: ``None`` when taken, else the whole seconds until one is free."""
        now = self._clock()
        bucket = self._buckets.pop(source, None)
        level = self._burst if bucket is None else self._level(bucket, now)
        if level < 1:
            self._buckets[source] = _Bucket(level, now)
            return max(1, math.ceil((1 - level) / self._refill))
        self._buckets[source] = _Bucket(level - 1, now)
        if len(self._buckets) > self._max:
            self._forget(now)
        return None

    def refund(self, source: Source) -> None:
        """Give back the unit a request took, when it ended in no refusal of the box's own."""
        bucket = self._buckets.get(source)
        if bucket is not None:
            now = self._clock()
            bucket.tokens = min(self._burst, self._level(bucket, now) + 1)
            bucket.at = now

    def _forget(self, now: float) -> None:
        for source in [s for s, b in self._buckets.items() if self._level(b, now) >= self._burst]:
            del self._buckets[source]
        while len(self._buckets) > self._max:
            self._buckets.popitem(last=False)

    def __len__(self) -> int:
        return len(self._buckets)
