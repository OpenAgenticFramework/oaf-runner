# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``identity.broker_token.revoked`` drops the run's cached token lookups (M10 section 4).

M01 writes ``identity.broker_token.revoked`` with ``{run_id}`` when ``revoke_broker_tokens`` revokes
a run's tokens (M01 section 4). The broker reads M01's outbox through M01's own reader
(``m01_identity.read_outbox``, executable by ``oaf_worker``, the broker's login), which answers the
row's tenant, type and id fields only -- never a payload beyond its listed ids -- and for each such
event calls ``Broker.tokens_revoked(tenant, run)``.

**Credential (event-consumer rule).** None: the consumer changes no rows and reads only the ids the
reader returns. What it does with them is forget, so a wrong or replayed event costs one extra M01
lookup on the run's next call, never an admission.

**Where the cursor starts.** At a watermark taken when the loop starts: the cache is empty then, so
an earlier event has nothing to drop. In memory after that, a transaction at a time (the reader's
``xact``), as the tenancy consumer reads M2's outbox.

**The cache depends on it.** After each read that reaches the end of the outbox the consumer tells
the broker so (``revocations_read``); the broker's token cache answers only within a few poll
intervals of that, so a consumer that stalls or fails turns the cache off rather than leaving a
revoked token usable.

**Why this is a backstop, not the guarantee.** The broker checks the run credential live on every
call (``broker.tokens``), and the paths that end a run revoke that credential too; a revocation
that writes no event (A13's) is refused by that check at once. This consumer makes the cache agree
with M01 on the one path that revokes tokens alone.
"""

import asyncio
import logging
import uuid
from typing import Protocol

from oaf_kernel.db import no_tenant_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = ["REVOKED", "M01Outbox", "Revocation", "RevocationConsumer", "RevokedTokens"]

logger = logging.getLogger("oaf_runner.broker.revocations")

REVOKED = "identity.broker_token.revoked"
POLL_INTERVAL_S = 1.0
_BATCH = 500

_START = text("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint - 1")
_READ = text(
    "SELECT xact, tenant_id, type, ids ->> 'run_id' AS run_id "
    "FROM m01_identity.read_outbox(:after, :n) ORDER BY xact, id"
)

# (xact, tenant id, event type, run id or None)
Revocation = tuple[int, uuid.UUID | None, str, str | None]


class RevocationEvents(Protocol):
    async def start_cursor(self) -> int: ...
    async def read(self, after: int, limit: int) -> list[Revocation]: ...


class RevokedTokens(Protocol):
    def tokens_revoked(self, tenant_id: str, run_id: str) -> int: ...
    def revocations_read(self, started_at: float) -> None: ...
    @property
    def token_cache(self) -> "_Clock": ...


class _Clock(Protocol):
    def now(self) -> float: ...


class M01Outbox:
    """M01's reader under the broker's own login, with no credential (the reader takes none)."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    def __repr__(self) -> str:
        return "M01Outbox()"

    async def start_cursor(self) -> int:
        async with no_tenant_transaction(self._engine) as conn:
            return int((await conn.execute(_START)).scalar_one())

    async def read(self, after: int, limit: int) -> list[Revocation]:
        async with no_tenant_transaction(self._engine) as conn:
            rows = (await conn.execute(_READ, {"after": after, "n": limit})).all()
        return [(int(r.xact), r.tenant_id, str(r.type), r.run_id) for r in rows]


def _run_id(value: str) -> str | None:
    """The run id as the broker's grants carry it (``run_<hex>``), from either spelling."""
    if value.startswith("run_"):
        return value
    try:
        return from_uuid(uuid.UUID(value), "run")
    except ValueError:
        return None


class RevocationConsumer:
    """One cursor over M01's outbox; ``tokens_revoked`` for each revocation after it."""

    def __init__(
        self,
        events: RevocationEvents,
        broker: RevokedTokens,
        *,
        interval_s: float = POLL_INTERVAL_S,
    ) -> None:
        self.events = events
        self.broker = broker
        self.interval_s = interval_s
        self._cursor: int | None = None
        self._task: asyncio.Task[None] | None = None

    def __repr__(self) -> str:
        return f"RevocationConsumer(primed={self._cursor is not None})"

    async def prime(self) -> None:
        self._cursor = await self.events.start_cursor()

    async def poll(self) -> int:
        """One read forward; returns how many revocations were applied."""
        if self._cursor is None:
            await self.prime()
        assert self._cursor is not None
        applied = 0
        started = self.broker.token_cache.now()  # what the read below sees was committed by then
        rows = await self.events.read(self._cursor, _BATCH)
        for _xact, tenant, event_type, run in rows:
            if event_type != REVOKED or tenant is None or run is None:
                continue
            run_id = _run_id(run)
            if run_id is None:
                continue
            self.broker.tokens_revoked(from_uuid(tenant, "ten"), run_id)
            applied += 1
        if rows:
            self._cursor = rows[-1][0]  # forgetting cannot fail, so whole batches move at once
        if len(rows) < _BATCH:
            # Caught up: every revocation committed before ``started`` is applied, so the token
            # cache may answer again (``broker.tokens``, fail safe).
            self.broker.revocations_read(started)
        return applied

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
                logger.warning("revocation consumer poll failed: %s", type(exc).__name__)
            await asyncio.sleep(self.interval_s)

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
