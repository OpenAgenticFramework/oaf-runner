# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenancy consumer: a suspended or deleted tenant's boxes are stopped (M10 section 4).

``tenancy.tenant.suspended`` and ``tenancy.tenant.deleted`` reach M10 as installation maintenance
(ruling R6): for each, A86 ``m10_runner.on_tenant_lifecycle(event_id)`` marks the tenant's live
boxes ``stopping``, and the sweeper's row pass destroys them on its next pass. The tenant is taken
from M2's event row inside A86; this loop never learns which tenant an event was about.

**Two logins, each for one call.** M2's outbox is read through M2's own reader A76
(``m02_tenancy.read_outbox``), executable by ``oaf_worker``, which sees the event's id and type
and no payload. A86 is executable by ``oaf_runner_maintenance`` alone (oaf-api#406). Neither
login is given the other's call.

**Where the cursor starts.** At a watermark taken once when the loop starts -- the oldest
transaction still in flight then, minus one -- and in memory after that. Every event of a
transaction older than the watermark had finished before the loop started and is history; every
event of a transaction at or after it (one committing while the loop starts, or later) is applied.
No scan to the end is involved, so nothing committed during priming is skipped.
Replaying from the beginning would re-apply a suspension the tenant has since been reactivated
from, stopping boxes started after the reactivation -- and A86 is told only the event, not when the
box started. An event committed while the runner was down is not lost to the run, only to this
fast path: suspending a tenant cancels its queued and running runs (M9), a cancelled run's claim
is no longer current, and the sweeper's stale-claim pass removes the box. The cursor is the reader's
``xact`` (whole finished transactions, in commit order; oaf-api#185), so an event committed out of
order is not skipped.
"""

import asyncio
import logging
import uuid
from typing import Protocol

from oaf_kernel.db import no_tenant_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = ["CONSUMED_TYPES", "LifecycleRows", "TenancyConsumer", "TenancyEvents"]

logger = logging.getLogger("oaf_runner.consumers")

#: The two events this consumer acts on (M10 section 4, *Consumed*).
CONSUMED_TYPES = frozenset({"tenancy.tenant.suspended", "tenancy.tenant.deleted"})
POLL_INTERVAL_S = 2.0
_BATCH = 500

# A76: M2's events after a transaction cursor, whole finished transactions only; no payload.
# The watermark: every transaction below the current snapshot's xmin has finished (the same measure
# A76 reads with), so the cursor one below it skips only finished history.
_START = text("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint - 1")
_READ = text(
    "SELECT xact, event_id, event_type FROM m02_tenancy.read_outbox(:after, :n) ORDER BY xact, seq"
)


class TenancyEvents(Protocol):
    async def start_cursor(self) -> int: ...
    async def read(self, after: int, limit: int) -> list[tuple[int, uuid.UUID, str]]: ...


class LifecycleRows(Protocol):
    async def on_tenant_lifecycle(self, event_id: uuid.UUID) -> None: ...


class M02Outbox:
    """A76 under the worker login, with no credential (the reader takes none)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    def __repr__(self) -> str:
        return "M02Outbox()"

    async def start_cursor(self) -> int:
        async with no_tenant_transaction(self._engine) as conn:
            return int((await conn.execute(_START)).scalar_one())

    async def read(self, after: int, limit: int) -> list[tuple[int, uuid.UUID, str]]:
        async with no_tenant_transaction(self._engine) as conn:
            rows = (await conn.execute(_READ, {"after": after, "n": limit})).all()
        return [(int(r.xact), r.event_id, str(r.event_type)) for r in rows]


class TenancyConsumer:
    """One cursor over M2's outbox; A86 for each suspension and deletion after it."""

    def __init__(
        self,
        events: TenancyEvents,
        rows: LifecycleRows,
        *,
        interval_s: float = POLL_INTERVAL_S,
    ) -> None:
        self.events = events
        self.rows = rows
        self.interval_s = interval_s
        self._cursor: int | None = None
        self._task: asyncio.Task[None] | None = None

    def __repr__(self) -> str:
        return f"TenancyConsumer(primed={self._cursor is not None})"

    async def prime(self) -> None:
        """Set the cursor to the start watermark without acting (see the module docstring)."""
        self._cursor = await self.events.start_cursor()

    async def poll(self) -> int:
        """One read forward; returns the lifecycle events acted on.

        The cursor moves past an event only once A86 has answered for it: a failed call leaves the
        cursor before the event, and the next poll tries it again. A86 is idempotent (a box already
        ``stopping`` or ``gone`` is not touched), so a retry repeats nothing.
        """
        if self._cursor is None:
            await self.prime()
        assert self._cursor is not None
        acted = 0
        # The cursor is a transaction, and one transaction can hold several events: it moves past
        # a transaction only once every event in it has been answered for.
        current: int | None = None
        for xact, event_id, event_type in await self.events.read(self._cursor, _BATCH):
            if current is not None and xact != current:
                self._cursor = current
            current = xact
            if event_type in CONSUMED_TYPES:
                await self.rows.on_tenant_lifecycle(event_id)
                acted += 1
        if current is not None:
            self._cursor = current
        return acted

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.ensure_future(self._loop())

    async def _loop(self) -> None:
        while True:
            try:
                await self.poll()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one failed poll must not end the loop
                # The type only: never the event id, nothing tenant-shaped (rule 6).
                logger.warning("tenancy consumer poll failed: %s", type(exc).__name__)
            await asyncio.sleep(self.interval_s)

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
