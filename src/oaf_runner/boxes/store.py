# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Where a started box is remembered, in this process.

**Three records, and which one is durable.** This store is process-local: the boxes this process
started or has looked up, with the context each was started under. The durable record is the
``m10_runner.boxes`` row (``0003_boxes``, :mod:`oaf_runner.boxes.rows`), written in the same
transaction as the call that starts or stops the box; after a restart ``BoxService`` answers
``get_box``, ``stop_box`` and ``attach_box`` from the row, without asking the daemon. The daemon is
the third record: a container outlives the runner process and carries the labels this runner wrote
(box id, run, fencing generation), which the sweeper reads. ``BoxService`` never answers a caller
from them: they carry no tenant, so a box with no row is not found (oaf-runner#67 review).

A box's tenant comes from the row's tenant wall, never from labels: labels carry no tenant id
(rule 6), so a box found only on the daemon is answered to nobody.

One object per box, holding everything about that box including the context it was started under,
dropped whole when the box ends (rule 6: per-run state in one object dropped at its end).
"""

from dataclasses import dataclass, field

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import BackendBox, Box, BoxStatus

__all__ = ["BoxRecord", "BoxStore"]


@dataclass
class BoxRecord:
    """One box: its row, the tenant that owns it, and the backend object behind it."""

    box: Box
    tenant_id: str
    backend: BackendBox
    network_id: str
    # The run credential the box was started under. Kept because ``report_box_state`` is a tenant
    # call and the Docker event that triggers it carries no credential: a `die` arrives with a
    # container id and nothing else, and M9 will not take a box fact without a context. Dropped
    # with the record.
    ctx: TenantContext = field(repr=False)
    # Set by ``stop_box`` when the box, its network and its token are gone but the broker could
    # not be told to close the run: the record stays ``stopping`` so M9's retry closes it rather
    # than finding the box gone and leaving the run's listeners open until the broker restarts.
    close_pending: bool = False
    # The start attempt's order stamp (``BoxService``), sent with the broker close. 0 for a box
    # recovered after a restart, whose stamp died with the process that started it.
    attempt_stamp: int = 0

    def with_status(self, status: BoxStatus) -> None:
        self.box = self.box.model_copy(update={"status": status})


class BoxStore:
    """The boxes this runner process has started."""

    def __init__(self) -> None:
        self._rows: dict[str, BoxRecord] = {}
        # (tenant, run) -> the highest fencing generation started, for ``box.stale_fencing``.
        self._fencing: dict[tuple[str, str], int] = {}

    def __repr__(self) -> str:
        live = sum(1 for r in self._rows.values() if r.box.status != "gone")
        return f"BoxStore(live={live}, rows={len(self._rows)})"

    def add(self, record: BoxRecord) -> None:
        self._rows[record.box.id] = record
        key = (record.tenant_id, record.box.run_id)
        self._fencing[key] = max(self._fencing.get(key, 0), record.box.fencing)

    def highest_fencing(self, tenant_id: str, run_id: str) -> int:
        return self._fencing.get((tenant_id, run_id), 0)

    def note_fencing(self, tenant_id: str, run_id: str, fencing: int) -> None:
        key = (tenant_id, run_id)
        self._fencing[key] = max(self._fencing.get(key, 0), fencing)

    def owned(self, tenant_id: str, box_id: str) -> BoxRecord | None:
        """The box, only if ``tenant_id`` owns it.

        A box of another tenant is reported as absent, not as forbidden: "not found" and "not
        yours" must read the same, or ``get_box`` becomes an oracle for which box ids exist in
        other tenants (rule 6).
        """
        record = self._rows.get(box_id)
        if record is None or record.tenant_id != tenant_id:
            return None
        return record

    def by_ref(self, ref: str) -> BoxRecord | None:
        """The box whose backend object is ``ref``: what a Docker event names."""
        for record in self._rows.values():
            if record.backend.ref == ref:
                return record
        return None

    def live(self) -> list[BoxRecord]:
        return [record for record in self._rows.values() if record.box.status != "gone"]

    def all(self) -> list[BoxRecord]:
        """Every record, ``gone`` ones included."""
        return list(self._rows.values())
