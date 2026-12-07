# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The sweeper's row pass: ``stopping`` rows leased through A87 are destroyed and completed (A88).

The real ``BoxService``, ``DockerBackend`` and sweeper over a planted daemon (the harness of
``tests.test_sweeper``), with ``m10_runner.boxes`` as ``MemoryBoxRows``: its maintenance half
stands in for A86-A88, which are tested on Postgres in ``tests/test_box_rows_db.py``.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m10_runner import Box

from oaf_runner.backends.docker import LABEL_INSTALL
from tests.boxes.doubles import MemoryBoxRows
from tests.test_sweeper import OTHER_INSTALL, Harness


class RowHarness(Harness):
    def __init__(self) -> None:
        super().__init__()
        self.rows = MemoryBoxRows()
        self._wire()

    def _wire(self) -> None:
        self.process.service.rows = self.rows
        self.process.sweeper.rows = self.rows

    async def start(self, *, run_id: str | None = None, fencing: int = 1):  # type: ignore[no-untyped-def]
        from tests.boxes.doubles import run_context, spec

        ctx = run_context(run_id=run_id)
        self.rows.scope(ctx)
        box = await self.process.service.start_box(
            ctx, spec(run_id=str(ctx.actor.id), fencing=fencing)
        )
        self.claims.current.add((box.run_id, fencing))
        return box, ctx


@pytest.fixture
async def harness() -> AsyncIterator[RowHarness]:
    built = RowHarness()
    try:
        yield built
    finally:
        await built.process.service.aclose()
        await built.api.aclose()


async def test_suspended_tenant_boxes_destroyed_by_sweeper(harness: RowHarness) -> None:
    a, a_ctx = await harness.start()
    b, b_ctx = await harness.start()

    await harness.rows.suspend(a_ctx.tenant_id)
    swept = await harness.process.sweeper.sweep_once()

    assert harness.containers_of(a.run_id) == [] and harness.networks_of(a.run_id) == []
    assert harness.rows.status(a.id) == "gone"
    harness.rows.scope(a_ctx)
    assert (await harness.process.service.get_box(a_ctx, a.id)).status == "gone"
    # Control: the other tenant's box, row and network are untouched.
    assert len(harness.containers_of(b.run_id)) == 1
    assert harness.rows.status(b.id) == "running"
    # One box row, and one network row for its network (no box id: a network is not a box).
    assert [(row[0], row[2]) for row in swept] == [(a.id, "tenant_suspended"), (None, "no_box")]


async def test_the_row_pass_returns_no_tenant_data(harness: RowHarness) -> None:
    a, a_ctx = await harness.start()
    await harness.rows.suspend(a_ctx.tenant_id)

    swept = await harness.process.sweeper.sweep_once()

    (row,) = [r for r in swept if r[0] == a.id]
    assert type(row) is tuple and len(row) == 3 and row[2] == "tenant_suspended"
    for value in (a_ctx.tenant_id, a.run_id):
        assert value not in repr(swept)


async def test_a_leased_row_whose_box_is_not_this_runners_is_neither_removed_nor_completed(
    harness: RowHarness,
) -> None:
    a, a_ctx = await harness.start()
    container = harness.containers_of(a.run_id)[0]
    # The same reference now names another installation's container on a shared daemon.
    container["Config"]["Labels"][LABEL_INSTALL] = OTHER_INSTALL
    await harness.rows.suspend(a_ctx.tenant_id)

    swept = await harness.process.sweeper.sweep_once()

    assert len(harness.containers_of(a.run_id)) == 1
    assert harness.rows.status(a.id) == "stopping"
    assert a.id not in [row[0] for row in swept]


async def test_a_failed_removal_leaves_the_row_stopping_for_a_later_pass(
    harness: RowHarness,
) -> None:
    a, a_ctx = await harness.start()
    await harness.rows.suspend(a_ctx.tenant_id)
    harness.daemon.fail_container_remove = 500

    swept = await harness.process.sweeper.sweep_once()

    assert harness.rows.status(a.id) == "stopping"
    assert a.id not in [row[0] for row in swept]


async def test_a_stale_claim_box_the_daemon_pass_removes_has_its_row_completed(
    harness: RowHarness,
) -> None:
    box, _ = await harness.start()
    harness.claims.current.clear()

    swept = await harness.process.sweeper.sweep_once()

    assert harness.containers_of(box.run_id) == []
    assert harness.rows.status(box.id) == "gone"
    assert (box.id, "stale_claim") in [(row[0], row[2]) for row in swept]


async def test_after_a_restart_the_stale_claim_row_is_completed_by_the_containers_box_id(
    harness: RowHarness,
) -> None:
    box: Box
    box, _ = await harness.start()
    harness.restart()
    harness._wire()  # noqa: SLF001 - the new process gets the same rows
    harness.claims.current.clear()

    await harness.process.sweeper.sweep_once()

    assert harness.rows.status(box.id) == "gone"


async def test_a_row_left_running_when_completion_failed_is_reconciled_on_a_later_pass(
    harness: RowHarness,
) -> None:
    """The daemon pass removes a stale box and A88 fails: the row says ``running`` with no
    container, which neither the daemon pass (no container) nor A87 (not ``stopping``) would ever
    reach again. The live-row check completes it on the next pass."""
    box, _ = await harness.start()
    harness.claims.current.clear()
    real = harness.rows.complete
    failing = True

    async def complete(box_id: str) -> None:
        if failing:
            raise ConnectionError("database unavailable")
        await real(box_id)

    harness.rows.complete = complete  # type: ignore[method-assign]
    await harness.process.sweeper.sweep_once()
    assert harness.containers_of(box.run_id) == []
    assert harness.rows.status(box.id) == "running"

    failing = False
    swept = await harness.process.sweeper.sweep_once()

    assert harness.rows.status(box.id) == "gone"
    assert (box.id, "container_gone") in [(row[0], row[2]) for row in swept]
    # Idempotent: nothing more to do on the pass after.
    assert box.id not in [row[0] for row in await harness.process.sweeper.sweep_once()]


async def test_a_live_row_whose_container_exists_is_never_completed(harness: RowHarness) -> None:
    box, _ = await harness.start()  # claim current: the daemon pass keeps it
    container = harness.containers_of(box.run_id)[0]
    container["State"]["Running"] = False  # stopped, but still on the daemon

    await harness.process.sweeper.sweep_once()

    assert harness.rows.status(box.id) == "running"
