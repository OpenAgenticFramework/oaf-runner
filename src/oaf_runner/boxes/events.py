# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Docker ``die`` events, reported to M9 as ``exited`` or ``lost`` (M10 section 2).

Which of the two, and why that way round. ``BoxState`` offers ``exited`` and ``lost``, and the
difference is **what the platform knows**, not whether the box was healthy:

* a ``die`` event *is* knowledge -- the daemon says this container stopped and with what code --
  so it is ``exited``, whatever the code was. The reason carries the code (``exit_0``, ``exit_137``,
  ``oom_killed``) so M9 can tell a finished run from a killed one without this having to guess
  which it was;
* ``lost`` is for a box the runner can no longer account for: the event stream named a container
  this runner owns and the daemon then has no such container, or a ``destroy`` arrived for a box
  that was still running -- somebody removed it out from under us. Nothing says how it ended.

**A box that dies before its death can be heard.** ``start_box`` records the box the moment it has
an address, before its files are written, so a ``die`` from then on finds it. The window before
that -- between the daemon starting the container and the runner reading its address -- is closed by
:meth:`BoxEventWatcher.observe`, which ``start_box`` calls on every box it returns: it asks the
daemon whether the container is still running and reports it as ``handle`` would if not.

**A report M9 does not take.** A box often dies because something else broke, and the same fault can
keep M9 from answering (oaf-runner#47: a database restart killed the box and refused the report, and
the run said ``running`` for hours). A failed report is kept, and :meth:`BoxEventWatcher.reconcile`,
which every sweeper pass calls, sends it again until M9 takes it or the box is ``gone``. The same
call looks at every box still held as running, so a death the event stream missed while it was
reconnecting is found on the next pass.

What this does **not** claim: a box that died while no runner process was up is not reported here.
A report needs the run credential the box was started under, which is held in memory only, so after
a restart there is nothing to report it with.

A box the store does not know is ignored rather than reported: it is another process's box, or one
from before this process started, and reporting it would be reporting a run this runner has no
context for -- and ``report_box_state`` is a tenant call that needs one.
"""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import BoxState

from oaf_runner.backends.docker import MANAGED_LABEL
from oaf_runner.backends.docker_api import DockerApi, NotFound
from oaf_runner.boxes.store import BoxRecord, BoxStore

__all__ = ["BoxEventWatcher", "exit_reason"]

logger = logging.getLogger("oaf_runner.boxes.events")

Reporter = Callable[[TenantContext, str, int, BoxState, str | None], Awaitable[None]]

# The box harness's exit status (EX_UNAVAILABLE) when its files did not all arrive within its
# readiness deadline (oaf-engines#12).
BOX_FILES_NEVER_ARRIVED = 69

# How long to wait before reading the stream again after it ends or fails. The daemon closes an
# event stream on restart, so this is the normal path, not only the error one.
RECONNECT_SECONDS = 2.0


def exit_reason(attributes: dict[str, Any]) -> str:
    """The reason string for a ``die``: the exit code, or the OOM kill that caused it.

    Only the code and that one flag. Not the container name, not the image, not the error text
    the daemon may attach -- a reason goes to M9 and into telemetry, which carries ids, timings
    and counts only (rule 7).
    """
    if str(attributes.get("exitCode")) == "137" and attributes.get("oomKilled") in (
        "true",
        True,
    ):
        return "oom_killed"
    code = attributes.get("exitCode")
    if code is None or not str(code).lstrip("-").isdigit():
        return "exit_unknown"
    if str(code) == str(BOX_FILES_NEVER_ARRIVED):
        # The box waited for its files and they never came: the runner failed to start it, which
        # is not the engine's failure and must not read as one.
        return "box_start_failed"
    return f"exit_{code}"


class BoxEventWatcher:
    """Watches the daemon for the death of a box this runner started."""

    def __init__(
        self, api: DockerApi, store: BoxStore, reporter: Reporter, *, label: str = MANAGED_LABEL
    ) -> None:
        self._api = api
        self._store = store
        self._reporter = reporter
        self._label = label
        self._task: asyncio.Task[None] | None = None
        # By box id, the reports M9 has not taken: one per box, since a box dies once.
        self._unreported: dict[str, tuple[BoxRecord, BoxState, str]] = {}

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="oaf-runner-box-events")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def _run(self) -> None:
        while True:
            try:
                async for event in self._api.events(self._label):
                    await self.handle(event)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the watcher outlives one failed stream
                logger.warning("box event stream failed: %s", type(exc).__name__)
            await asyncio.sleep(RECONNECT_SECONDS)

    async def handle(self, event: dict[str, Any]) -> None:
        """One event. Public so a test drives it without a daemon and without a timer."""
        action = str(event.get("Action") or event.get("status") or "")
        ref = str(event.get("id") or event.get("Actor", {}).get("ID") or "")
        if not ref or action not in ("die", "destroy"):
            return
        record = self._store.by_ref(ref)
        if record is None or record.box.status != "running":
            # Not ours; or already reported (a ``die`` is followed by a ``destroy`` when the
            # container is removed, and the first one already told M9); or being torn down by
            # ``stop_box``, whose own removal is what raised this event.
            return
        attributes = dict((event.get("Actor") or {}).get("Attributes") or {})
        if action == "destroy":
            state: BoxState = "lost"
            reason = "container_destroyed"
        elif await self._gone(ref):
            # The daemon told us it died and then has no record of it: we cannot say how it ended.
            state, reason = "lost", "container_absent"
        else:
            state, reason = "exited", exit_reason(attributes)
        record.with_status("stopping")
        await self._report(record, state, reason)

    async def observe(self, record: BoxRecord) -> None:
        """Report ``record``'s box now if it is already not running (see the module docstring)."""
        if record.box.status != "running":
            return
        try:
            inspected = await self._api.inspect_container(record.backend.ref)
        except NotFound:
            state: BoxState = "lost"
            reason = "container_absent"
        except Exception:  # noqa: BLE001 - "could not look" is not "it is gone"
            return
        else:
            container_state = inspected.get("State") or {}
            if container_state.get("Running", True):
                return
            state = "exited"
            reason = exit_reason(
                {
                    "exitCode": container_state.get("ExitCode"),
                    "oomKilled": bool(container_state.get("OOMKilled")),
                }
            )
        if record.box.status != "running":
            return  # its event arrived while we looked, and has been reported
        record.with_status("stopping")
        await self._report(record, state, reason)

    async def reconcile(self) -> None:
        """Send every report M9 has not taken again, and report any box found dead since.

        Called by each sweeper pass. Together rather than in turn, so one report that hangs until
        its timeout does not hold up the others. A box that is ``gone`` needs no report: M9 stopped
        it, or the sweeper removed it for a claim M9 has moved past. That is also what ends the
        retries for a run that is over and whose credential no longer works.
        """
        pending = list(self._unreported.items())
        running = [r for r in self._store.live() if r.box.status == "running"]
        for box_id, (record, _, _) in pending:
            if record.box.status == "gone":
                del self._unreported[box_id]
        await asyncio.gather(
            *(self._report(*report) for box_id, report in pending if box_id in self._unreported),
            *(self.observe(record) for record in running),
        )

    async def _report(self, record: BoxRecord, state: BoxState, reason: str) -> None:
        """One report to M9; a failure is logged and kept for :meth:`reconcile`, never raised into
        the stream.

        Raised, it would end the event stream, and the reconnect reads from "now": every death in
        the gap would wait for the next sweeper pass.
        """
        box_id = record.box.id
        try:
            await self._reporter(record.ctx, record.box.run_id, record.box.fencing, state, reason)
        except Exception as exc:  # noqa: BLE001 - the stream outlives one failed report
            if box_id not in self._unreported:  # once per box, not once per retry
                logger.warning("box state report failed, will retry: %s", type(exc).__name__)
            self._unreported[box_id] = (record, state, reason)
            return
        if self._unreported.pop(box_id, None) is not None:
            logger.info("box state report delivered on a retry")

    async def _gone(self, ref: str) -> bool:
        try:
            await self._api.inspect_container(ref)
        except NotFound:
            return True
        except Exception:  # noqa: BLE001 - "could not look" is not "it is gone"
            # A failed look is a statement about the look. Treating it as absence would turn
            # every daemon hiccup into a ``lost`` report for a box that is merely finished.
            return False
        return False
