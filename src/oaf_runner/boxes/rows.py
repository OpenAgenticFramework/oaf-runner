# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m10_runner.boxes``: the durable record of a box (M10 section 1; ``0003_boxes``).

Two doors, one per kind of caller, and neither crosses the other's:

* :class:`PgBoxRows` -- the box operations, under the caller's run credential. It writes on the
  connection of the transaction the internal adapter opened for the call (``current_connection``),
  so a row is committed with the call that made it and rolled back with a call that failed, and
  the tenant wall decides which rows the statement can see. It never names a tenant in a
  ``WHERE``: the wall is the tenant check, and a second one here would be one a test could pass
  with the wall gone. It does name the run, because the wall admits every run of the tenant and a
  run credential reaches only its own run's boxes (``BoxService``).
* :class:`MaintenanceRows` -- the sweeper and the tenancy consumer, with **no credential**, through
  M10's own definers A86-A88 under the maintenance login (ruling R6). They return
  ``(box_id, backend_ref, reason)`` and nothing else: no tenant, no run, no address (rule 6).
"""

import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from oaf_kernel.contracts.m10_runner import BackendBox, Box, BoxStatus, Limits
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal.http import current_connection
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = [
    "BoxRow",
    "BoxRows",
    "MaintenanceRows",
    "PgBoxRows",
    "SweepRow",
]

logger = logging.getLogger("oaf_runner.boxes")

# (box_id, backend_ref, reason): the contract's sweeper row. No tenant data.
SweepRow = tuple[str, str, str]

_COLUMNS = (
    "id, run_id, fencing, backend, runner_id, status, backend_ref, network_id, "
    "host(address) AS address, exit_reason, created_at"
)
_INSERT = text(
    "INSERT INTO m10_runner.boxes (id, tenant_id, run_id, fencing, backend, runner_id, image, "
    "limits, status, backend_ref, network_id, address, created_at) VALUES (:id, :tenant, :run, "
    ":fencing, :backend, NULL, :image, CAST(:limits AS jsonb), :status, :ref, :network, "
    "CAST(:address AS inet), :created)"
)
_GET = text(f"SELECT {_COLUMNS} FROM m10_runner.boxes WHERE id = :id")
_FOR_RUN = text(
    f"SELECT {_COLUMNS} FROM m10_runner.boxes WHERE run_id = :run AND status <> 'gone' "
    "ORDER BY fencing DESC, created_at DESC"
)
_HIGHEST = text("SELECT max(fencing) FROM m10_runner.boxes WHERE run_id = :run")
_SET_STATUS = text(
    "UPDATE m10_runner.boxes SET status = :status, exit_reason = COALESCE(:reason, exit_reason), "
    "updated_at = now() WHERE id = :id AND status <> 'gone'"
)
_CLAIM = text("SELECT box_id, backend_ref, reason FROM m10_runner.claim_box_sweep(:n)")
_CHECK = text("SELECT box_id, backend_ref FROM m10_runner.claim_box_check(:n)")
_COMPLETE = text("SELECT m10_runner.complete_box_sweep(:id)")
_LIFECYCLE = text("SELECT m10_runner.on_tenant_lifecycle(:event)")


@dataclass(frozen=True)
class BoxRow:
    """One ``boxes`` row as the box operations read it: the box, its backend object, its network,
    and why it stopped. No tenant: the wall chose the row, and the caller's credential names it."""

    box: Box
    backend: BackendBox
    network_id: str | None
    exit_reason: str | None


class BoxRows(Protocol):
    """What ``BoxService`` needs of the table, under the caller's credential."""

    async def insert(
        self,
        tenant_id: str,
        box: Box,
        backend: BackendBox,
        *,
        network_id: str,
        image: str,
        limits: Limits,
    ) -> None: ...

    async def get(self, box_id: str) -> BoxRow | None: ...

    async def for_run(self, run_id: str) -> list[BoxRow]: ...

    async def highest_fencing(self, run_id: str) -> int: ...

    async def set_status(
        self, box_id: str, status: BoxStatus, reason: str | None = None
    ) -> None: ...


def _uuid(value: str, prefix: str) -> uuid.UUID | None:
    """The UUID of a prefixed id, or None for one in another shape: a malformed id names no row."""
    try:
        return to_uuid(value, prefix)
    except ApiError:
        return None


def _row(r: Any) -> BoxRow:
    run_id = from_uuid(r.run_id, "run")
    fencing = int(r.fencing)
    return BoxRow(
        box=Box(
            id=from_uuid(r.id, "box"),
            run_id=run_id,
            fencing=fencing,
            backend=r.backend,
            runner_id=r.runner_id,
            status=r.status,
            created_at=r.created_at,
        ),
        backend=BackendBox(
            ref=str(r.backend_ref), run_id=run_id, fencing=fencing, address=r.address
        ),
        network_id=r.network_id,
        exit_reason=r.exit_reason,
    )


class PgBoxRows:
    """The box operations' rows, on the internal call's own scoped transaction.

    ``connection`` returns that transaction's connection; by default the kernel adapter's
    ``current_connection``. Outside an adapter call there is no credential to scope a statement
    to, so every method refuses rather than open a transaction of its own.
    """

    def __init__(
        self, connection: Callable[[], AsyncConnection | None] = current_connection.get
    ) -> None:
        self._connection = connection

    def __repr__(self) -> str:
        return "PgBoxRows()"

    def _conn(self) -> AsyncConnection:
        conn = self._connection()
        if conn is None:
            raise RuntimeError("box rows are written only inside a scoped internal call")
        return conn

    async def insert(
        self,
        tenant_id: str,
        box: Box,
        backend: BackendBox,
        *,
        network_id: str,
        image: str,
        limits: Limits,
    ) -> None:
        await self._conn().execute(
            _INSERT,
            {
                "id": to_uuid(box.id, "box"),
                "tenant": to_uuid(tenant_id, "ten"),
                "run": to_uuid(box.run_id, "run"),
                "fencing": box.fencing,
                "backend": box.backend,
                "image": image,
                "limits": json.dumps(limits.model_dump(mode="json")),
                "status": box.status,
                "ref": backend.ref,
                "network": network_id or None,
                "address": backend.address,
                "created": box.created_at,
            },
        )

    async def get(self, box_id: str) -> BoxRow | None:
        key = _uuid(box_id, "box")
        if key is None:
            return None
        found = (await self._conn().execute(_GET, {"id": key})).one_or_none()
        return None if found is None else _row(found)

    async def for_run(self, run_id: str) -> list[BoxRow]:
        key = _uuid(run_id, "run")
        if key is None:
            return []
        return [_row(r) for r in (await self._conn().execute(_FOR_RUN, {"run": key})).all()]

    async def highest_fencing(self, run_id: str) -> int:
        key = _uuid(run_id, "run")
        if key is None:
            return 0
        found = (await self._conn().execute(_HIGHEST, {"run": key})).scalar_one()
        return int(found or 0)

    async def set_status(self, box_id: str, status: BoxStatus, reason: str | None = None) -> None:
        key = _uuid(box_id, "box")
        if key is None:
            return
        await self._conn().execute(_SET_STATUS, {"id": key, "status": status, "reason": reason})


class MaintenanceRows:
    """A86-A88 under the maintenance login (ruling R6), each in its own short transaction.

    ``engine`` logs in as ``oaf_runner_maintenance`` (oaf-api#406): each definer refuses any other
    session user. Nothing it
    returns names a tenant or a run.
    """

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    def __repr__(self) -> str:
        return "MaintenanceRows()"

    async def claim(self, limit: int) -> list[SweepRow]:
        """A87: up to ``limit`` ``stopping`` rows, leased to this pass for 60 s."""
        async with maintenance_transaction(self._engine) as conn:
            found = (await conn.execute(_CLAIM, {"n": limit})).all()
        return [(from_uuid(r.box_id, "box"), str(r.backend_ref), str(r.reason)) for r in found]

    async def check(self, limit: int) -> list[tuple[str, str]]:
        """Up to ``limit`` rows still ``creating`` or ``running``, leased for 60 s, rotating: for
        the sweeper to complete one whose container the daemon no longer holds."""
        async with maintenance_transaction(self._engine) as conn:
            found = (await conn.execute(_CHECK, {"n": limit})).all()
        return [(from_uuid(r.box_id, "box"), str(r.backend_ref)) for r in found]

    async def complete(self, box_id: str) -> None:
        """A88: the backend object is destroyed, so the row is ``gone``. Raises for a live row not
        under a lease of ``claim`` or ``check`` (``0007_sweep_needs_claim``)."""
        key = _uuid(box_id, "box")
        if key is None:
            return
        async with maintenance_transaction(self._engine) as conn:
            await conn.execute(_COMPLETE, {"id": key})

    async def on_tenant_lifecycle(self, event_id: uuid.UUID) -> None:
        """A86: the tenant named by M2's event row has its live boxes marked ``stopping``."""
        async with maintenance_transaction(self._engine) as conn:
            await conn.execute(_LIFECYCLE, {"event": event_id})
