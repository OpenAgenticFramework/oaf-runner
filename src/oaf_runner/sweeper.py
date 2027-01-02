# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The box sweeper: teardown with no run credential, and the reconciliation after a restart.

M10 section 2 (*The box sweeper and lost boxes*): a box whose claim is no longer current, and any
backend object no live box accounts for, is removed by the sweeper under no credential. The first
pass runs as soon as the runner starts -- that pass **is** the restart reconciliation -- and then
one every ``SWEEP_INTERVAL_S`` (10 s, the plan's value).

**What it keys on.** Two passes over two records. The **row pass** leases ``stopping`` rows of
``m10_runner.boxes`` through M10's own definer A87 ``claim_box_sweep`` under the maintenance login
(ruling R6) -- what A86 marks for a suspended or deleted tenant, and what ``attach_box`` marks for a
superseded or dead box -- removes each row's container if it is this runner's, and marks the row
``gone`` through A88 ``complete_box_sweep``. The **daemon pass** reads the labels this runner wrote
-- run id and fencing generation, never a tenant (rule 6) -- and asks M9
``claim_is_current(run_id, fencing)`` over the internal call that takes no credential; a stale box
it removes has its row completed through A88 too, by the box id on the container. A87 does not ask
``oaf.claim_is_current`` itself (see ``0003_boxes``), so the stale-claim question stays here. With
no maintenance login configured only the daemon pass runs.

**Only this installation's objects, and this runner's.** The backend selects by the managed
label, this runner's id (``OAF_RUNNER_ID``) **and** this installation's id
(``Settings.install_id``), so a box or network another runner, another installation or a test
suite made on the same daemon is never listed, swept or removed. Several installations can share
one daemon, and every runner defaults to the same runner id, so the runner id alone proves
nothing about whose an object is. An object with no installation label -- made before the label
existed -- is not adopted, and nor is one whose run M9 does not know: M9's ``claim_is_current``
answers "not current" alike for an ended run and for a run this installation never had (one
boolean, kernel ``ClaimCurrent``), so it cannot prove membership, and the label is the proof. A
runner with no installation id runs no sweeper at all (``local_boxes``).

A pass, in order:

*  **Dead boxes M9 has not heard about** (``BoxEventWatcher.reconcile``, oaf-runner#47). A box whose
   container has exited keeps its claim and its container, so no step below touches it, and only
   M9 can end its run. First, so a box is reported before anything here can remove it.
0. **Rows.** Every ``stopping`` row A87 leases: its container removed (only if this runner's), then
   A88. A removal that failed leaves the row leased; the lease lapses and a later pass retries.
   Then the live-row check, and then A88 again for each box in ``unwritten``: its container is
   gone and its row may not say so (a stop whose row write was lost, an A88 that failed or was
   refused). A88 needs a live lease (``0007_sweep_needs_claim``), which the check has just given
   the row or gave it less than 60 s ago, so the row is written on this pass and not after the
   lease. The set is in memory: after a restart the check finds the row once its lease lapses.
1. **Box containers.** For each, unless its run has a start (or a runner check) in progress in
   this process: if M9 answers that its claim is not current, the container is removed
   (``stale_claim``). A claim M9 could not be asked about is **kept** -- "could not look" is not
   "stale", and a sweeper that read a failed call as a stale claim would destroy every live box
   the first time M9 is slow.
2. **Networks.** A per-run network whose run has no box container left and no start in progress
   -- both asked again immediately before that network is removed -- is removed (``no_box``):
   what a start that died between its network and its box (a crash, a kill) leaves behind.
   Judged by run, not by endpoints: a run that already holds a newer box keeps its older network
   until that box goes too, rather than risk taking the newer box's network.

Each removal is one row ``(box_id, backend_ref, reason)`` -- the contract's sweeper row, with
``box_id`` ``None`` for an object no box record names -- and no tenant id, run id or address.

**Why a stale claim's broker token is not revoked here.** ``M01.revoke_broker_tokens`` takes the
run's own run credential (kinds ``run``, ``run_id`` must be the credential's run), and a runner
that restarted holds none: credentials are never stored. A stale claim's tokens are revoked by M1
itself -- the next claim's mint (A13) revokes the run's earlier credentials and broker tokens --
and an ended run's by M9's run end. The one token this leaves is a token whose issue answer was
lost and whose late revoke died with a crashed process (``oaf_runner.boxes.service``): unbound, so
the broker refuses it (``auth.broker_token_unbound``), its value never received by anyone, and
revoked by the run's next claim or its end. Revoking it from here needs a credential-free M01
operation keyed on runs with no live box, which is a contract change, not something to work
around in this repository.

**In the runner process, not beside it.** The sweeper shares ``BoxService``'s set of starts in
progress, which is what keeps it off a network whose box is still being created. A sweeper in a
process of its own could not see that set and would need an age threshold instead -- a guess.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Iterable
from typing import Protocol

from oaf_kernel.contracts.m10_runner import BackendBox

from oaf_runner.backends.docker import HeldBox

__all__ = [
    "SWEEP_BATCH",
    "SWEEP_INTERVAL_S",
    "BoxSweeper",
    "ClaimCheck",
    "SweepBackend",
    "SweepRows",
    "SweptRow",
]

logger = logging.getLogger("oaf_runner.sweeper")

# The plan's value (M10; global constraints): every 10 seconds.
SWEEP_INTERVAL_S = 10.0
# Rows leased per pass (A87's ``max``). A pass that leases more than it can destroy in its
# 60-second lease would hand rows to the next pass while this one still holds them.
SWEEP_BATCH = 50

# The contract's sweeper row: (box_id, backend_ref, reason). No tenant data.
SweptRow = tuple[str | None, str, str]


class ClaimCheck(Protocol):
    """M9's ``claim_is_current`` (no credential): :class:`oaf_runner.clients.RemoteBoxReports`."""

    async def claim_is_current(self, run_id: str, fencing: int) -> bool: ...


class SweepRows(Protocol):
    """A87 and A88 under the maintenance login: :class:`oaf_runner.boxes.rows.MaintenanceRows`."""

    async def claim(self, limit: int) -> list[tuple[str, str, str]]: ...
    async def check(self, limit: int) -> list[tuple[str, str]]: ...
    async def complete(self, box_id: str) -> None: ...


class SweepBackend(Protocol):
    async def held_boxes(self) -> list[HeldBox]: ...
    async def remove_box(self, ref: str) -> None: ...
    async def remove_box_if_mine(self, ref: str) -> bool: ...
    async def box_absent(self, ref: str) -> bool: ...
    async def run_has_box(self, run_id: str) -> bool: ...
    async def run_networks(self) -> list[tuple[str, str]]: ...
    async def remove_network(self, network_id: str) -> None: ...
    async def remove_stale_captures(self) -> int: ...
    async def remove_orphan_workflow_parts(
        self,
        *,
        run_id: str | None = None,
        fencing: int | None = None,
        busy: Callable[[], Iterable[str]] | None = None,
    ) -> int: ...


class BoxSweeper:
    """One pass at a time over this host's boxes and networks."""

    def __init__(
        self,
        backend: SweepBackend,
        claims: ClaimCheck,
        *,
        busy: Callable[[], Iterable[str]] = frozenset,
        box_id_of: Callable[[str], str | None] = lambda _ref: None,
        on_swept: Callable[[str], Awaitable[None]] | None = None,
        interval_s: float = SWEEP_INTERVAL_S,
        rows: SweepRows | None = None,
        unwritten: set[str] | None = None,
        report_dead: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self.backend = backend
        self.claims = claims
        # Runs this process is starting or checking right now: never swept mid-way.
        self.busy = busy
        # The box id a container's record names, if this process holds one (for the row only).
        self.box_id_of = box_id_of
        self.on_swept = on_swept
        self.interval_s = interval_s
        # ``m10_runner.boxes`` through A87 and A88, or None where no maintenance login is
        # configured: then only the daemon-keyed passes below run.
        self.rows = rows
        # Boxes whose container is gone and whose row may not say so yet: ``BoxService`` adds each
        # box it stopped, ``_complete`` each one A88 could not be told about.
        self.unwritten = unwritten if unwritten is not None else set()
        # ``BoxEventWatcher.reconcile``: tells M9 of every dead box it has not heard about.
        self.report_dead = report_dead
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self.passes = 0

    def __repr__(self) -> str:
        return f"BoxSweeper(passes={self.passes})"

    async def sweep_once(self) -> list[SweptRow]:
        """One pass: stale-claim boxes, then networks with no box. What it removed."""
        async with self._lock:
            if self.report_dead is not None:
                try:
                    await self.report_dead()
                except Exception as exc:  # noqa: BLE001 - the pass is not lost over the reports
                    logger.warning("sweeper box reports failed: %s", type(exc).__name__)
            swept: list[SweptRow] = await self._sweep_rows()
            held = await self.backend.held_boxes()
            remaining: set[str] = set()
            unanswered = 0
            for box in held:
                if box.backend.run_id in set(self.busy()):
                    remaining.add(box.backend.run_id)
                    continue
                try:
                    current = await self.claims.claim_is_current(
                        box.backend.run_id, box.backend.fencing
                    )
                except Exception:  # noqa: BLE001 - could not look is not "stale"
                    unanswered += 1
                    remaining.add(box.backend.run_id)
                    continue
                if current:
                    remaining.add(box.backend.run_id)
                    continue
                if await self._remove_box(box.backend):
                    box_id = self.box_id_of(box.backend.ref) or box.box_id
                    await self._complete(box_id)
                    swept.append((box_id, box.backend.ref, "stale_claim"))
                else:
                    remaining.add(box.backend.run_id)
            try:
                # A workflow box's code container and scratch volume whose executor is gone
                # (P4-4d), before the network pass, so their run's network can go in this pass.
                # A start in progress has its code container before its executor: busy runs stay.
                orphans = await self.backend.remove_orphan_workflow_parts(busy=self.busy)
                if orphans:
                    logger.info("sweeper removed %d workflow box leftovers", orphans)
            except Exception as exc:  # noqa: BLE001 - the pass is not lost over one leftover
                logger.warning("sweeper workflow leftover removal failed: %s", type(exc).__name__)
            for network_id, run_id in await self.backend.run_networks():
                if run_id in remaining:
                    continue
                # Asked again for this network, immediately before removing it, not taken from
                # the snapshot above: a start that began since then holds a network with no box
                # yet (busy), and one that finished since then has its box on the daemon.
                if run_id in set(self.busy()):
                    continue
                try:
                    if await self.backend.run_has_box(run_id):
                        continue
                except Exception as exc:  # noqa: BLE001 - could not look: keep the network
                    logger.warning("sweeper box lookup failed: %s", type(exc).__name__)
                    continue
                if run_id in set(self.busy()):
                    continue
                try:
                    await self.backend.remove_network(network_id)
                except Exception as exc:  # noqa: BLE001 - the next object must still be tried
                    logger.warning("sweeper network removal failed: %s", type(exc).__name__)
                    continue
                swept.append((None, network_id, "no_box"))
            try:
                # Capture containers a runner that died mid-snapshot left (oaf-runner#67).
                leftovers = await self.backend.remove_stale_captures()
                if leftovers:
                    logger.info("sweeper removed %d leftover capture containers", leftovers)
            except Exception as exc:  # noqa: BLE001 - the pass is not lost over one leftover
                logger.warning("sweeper capture removal failed: %s", type(exc).__name__)
            self.passes += 1
            if unanswered:
                # A count, never the runs: nothing tenant-shaped in the log (rule 6).
                logger.warning("sweeper kept %d boxes whose claim M9 did not answer", unanswered)
            return swept

    async def _sweep_rows(self) -> list[SweptRow]:
        """The row-keyed pass: every ``stopping`` row A87 leases is destroyed, then completed.

        ``stopping`` is what A86 writes for a suspended or deleted tenant and what ``attach_box``
        writes for a superseded or dead box. The container is removed by the reference its row
        holds, only if it is this runner's (``remove_box_if_mine``), and the row is ``gone`` only
        once the container is: a removal that failed leaves the lease to lapse and the next pass
        to try again. Its network goes with the network pass below, once no box of its run is left.
        """
        if self.rows is None:
            self.unwritten.clear()
            return []
        try:
            leased = await self.rows.claim(SWEEP_BATCH)
        except Exception as exc:  # noqa: BLE001 - could not look: the daemon passes still run
            logger.warning("sweeper row claim failed: %s", type(exc).__name__)
            return []
        swept: list[SweptRow] = []
        for box_id, ref, reason in leased:
            try:
                gone = await self.backend.remove_box_if_mine(ref)
            except Exception as exc:  # noqa: BLE001 - the next row must still be tried
                logger.warning("sweeper row removal failed: %s", type(exc).__name__)
                continue
            if not gone:
                # Not this runner's container: never removed, and the row is not called gone.
                logger.warning("sweeper left a leased row whose box is not this runner's")
                continue
            if self.on_swept is not None:
                try:
                    await self.on_swept(ref)
                except Exception as exc:  # noqa: BLE001 - the box is gone either way
                    logger.warning("sweeper bookkeeping failed: %s", type(exc).__name__)
            if await self._complete(box_id):
                swept.append((box_id, ref, reason))
        swept.extend(await self._reconcile_live_rows())
        # After the check, which leases the rows A88 will only complete under a lease.
        for box_id in sorted(self.unwritten):
            await self._complete(box_id)
        return swept

    async def _reconcile_live_rows(self) -> list[SweptRow]:
        """Rows still ``creating`` or ``running`` whose container the daemon no longer holds are
        completed (A88): what is left when a box was removed -- by the daemon pass, a daemon
        reset, a host replaced -- and A88 could not be told then. Only a 404 counts; a container
        that exists is left whatever its state or owner. Idempotent: a row already ``gone`` is not
        offered, and A88 on one changes nothing."""
        assert self.rows is not None
        try:
            leased = await self.rows.check(SWEEP_BATCH)
        except Exception as exc:  # noqa: BLE001 - could not look: nothing is completed
            logger.warning("sweeper row check failed: %s", type(exc).__name__)
            return []
        swept: list[SweptRow] = []
        for box_id, ref in leased:
            try:
                absent = await self.backend.box_absent(ref)
            except Exception as exc:  # noqa: BLE001 - could not look is not "absent"
                logger.warning("sweeper box lookup failed: %s", type(exc).__name__)
                continue
            if absent and await self._complete(box_id):
                swept.append((box_id, ref, "container_gone"))
        return swept

    async def _complete(self, box_id: str | None) -> bool:
        """A88 for a box whose container is gone; False if the row could not be told, which a
        later pass tries again (``unwritten``)."""
        if self.rows is None or box_id is None:
            return True
        try:
            await self.rows.complete(box_id)
        except Exception as exc:  # noqa: BLE001 - a later pass retries
            logger.warning("sweeper row completion failed: %s", type(exc).__name__)
            self.unwritten.add(box_id)
            return False
        self.unwritten.discard(box_id)
        return True

    async def _remove_box(self, box: BackendBox) -> bool:
        try:
            await self.backend.remove_box(box.ref)
        except Exception as exc:  # noqa: BLE001 - the next box must still be tried
            logger.warning("sweeper box removal failed: %s", type(exc).__name__)
            return False
        if self.on_swept is not None:
            try:
                await self.on_swept(box.ref)
            except Exception as exc:  # noqa: BLE001 - the box is gone either way
                logger.warning("sweeper bookkeeping failed: %s", type(exc).__name__)
        return True

    # --- the loop -------------------------------------------------------------------------------

    def start(self) -> None:
        """The first pass now (the restart reconciliation), then one every ``interval_s``.

        In a task, so the listener does not wait on M9 to come up before it serves.
        """
        if self._task is None:
            self._task = asyncio.ensure_future(self._loop())

    async def _loop(self) -> None:
        while True:
            try:
                await self.sweep_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one failed pass must not end the loop
                logger.warning("sweeper pass failed: %s", type(exc).__name__)
            await asyncio.sleep(self.interval_s)

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
