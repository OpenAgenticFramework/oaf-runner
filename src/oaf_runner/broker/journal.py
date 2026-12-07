# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's spend journal: a limited run's in-flight reservations, kept across a restart
(oaf-runner#74, item 2).

A run with a ``max_spend`` reserves each model call's most it can cost before the call is forwarded
(``broker.spend``). The reservation is released, or replaced by the cost M04 worked out, when the
call's usage row is written. Held only in memory, a broker restart after forwarding forgets it:
the provider still bills the call, its row is never written, and the restarted broker's total from
M04 (``get_run_spend``) leaves it out, so it admits another call against the same budget.

So each reservation is written here first, and the call is forwarded only once that write has
reached the disk (``fsync``). When the call's row is stored, or the call is never sent, the entry is
dropped. When the row's outcome is unknown the entry is marked uncertain. A broker that starts
reads the journal back, and every entry still in it -- a call in flight when the old process ended,
or one whose row was lost -- is **uncertain**: counted on top of the run's total from M04 whenever
the run is opened again, in this process or a later one. If that row did land, the call is counted
twice, which is the safe side of a limit.

**Fail closed.** A reservation that cannot be written (no directory, a full disk, a journal that
could not be read at start) is refused (``SpendUnknown``), so the call is not forwarded: a limited
run is never admitted on a reservation that a restart would forget. Runs without a ``max_spend``
never touch the journal.

**What it holds.** One JSON line per change: the entry's random id and, for a reservation, the
tenant and run ids, the amount and the time. Never a body, a header, a model name or a secret.

**How long.** An uncertain entry is never dropped by age. It goes only when its call's row is
confirmed: the broker sends the same usage record again (the same ``call_id``, M04's idempotency
key) before it next reads the run's total, and M04 answers it stored. A call that was in flight
when an earlier process ended has no record to send, so its entry stays (worker ruling: the runner
has no M9 operation that says a run is terminal -- ``get_run`` is ``api``'s -- so "terminal" is
never inferred). Disk is bounded by refusing, never by dropping: a run holding
:data:`MAX_UNCERTAIN_PER_RUN` uncertain entries, or a journal holding :data:`MAX_ENTRIES`, gets no
further limited call (``JournalUnavailable``).

**Writes.** Every line is written whole (``os.write`` is looped until each byte is out) and, for a
reservation, synced before it counts as durable. A write that fails part-way breaks the journal
(every later reservation is refused), so no later line is ever appended to a torn one. The file is
rewritten with the live entries only at start, and whenever the dropped lines outnumber them by
:data:`COMPACT_SLACK`: to a temporary file, synced, renamed over the journal, and the directory
synced.
"""

import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Protocol

__all__ = [
    "COMPACT_SLACK",
    "JOURNAL_NAME",
    "MAX_ENTRIES",
    "MAX_UNCERTAIN_PER_RUN",
    "FileJournal",
    "JournalUnavailable",
    "MemoryJournal",
    "SpendJournal",
]

logger = logging.getLogger("oaf_runner.broker")

JOURNAL_NAME = "spend-journal.jsonl"
MAX_UNCERTAIN_PER_RUN = 32
MAX_ENTRIES = 100_000
COMPACT_SLACK = 10_000


def _write_all(fd: int, data: bytes) -> None:
    """``os.write`` until every byte is written: one call may write fewer than it was given."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


class JournalUnavailable(Exception):
    """A reservation could not be made durable. ``cause`` is a rule, never a value."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


class SpendJournal(Protocol):
    def reserve(self, tenant_id: str, run_id: str, amount: Decimal) -> str:
        """Make the reservation durable before the call is forwarded; returns its entry id.
        Raises :class:`JournalUnavailable` when it cannot."""
        ...

    def drop(self, entry: str) -> None:
        """The call's row is stored, or the call was never sent: the entry goes."""
        ...

    def uncertain(self, entry: str) -> None:
        """The call's row's outcome is unknown: the entry stays, counted on every later total."""
        ...

    def carried(self, tenant_id: str, run_id: str) -> Decimal:
        """The run's uncertain entries' amounts: what a newly opened run adds to its total."""
        ...


@dataclass
class _Entry:
    tenant_id: str
    run_id: str
    amount: Decimal
    at: float
    uncertain: bool = False


class MemoryJournal:
    """The same bookkeeping with nothing on disk: for a broker built in a test, where a restart is
    a new ``Broker`` over the same journal object (:meth:`restarted`)."""

    def __init__(self) -> None:
        self._entries: dict[str, _Entry] = {}

    def reserve(self, tenant_id: str, run_id: str, amount: Decimal) -> str:
        entry = uuid.uuid4().hex
        self._entries[entry] = _Entry(tenant_id, run_id, amount, time.time())
        return entry

    def drop(self, entry: str) -> None:
        self._entries.pop(entry, None)

    def uncertain(self, entry: str) -> None:
        held = self._entries.get(entry)
        if held is not None:
            held.uncertain = True

    def carried(self, tenant_id: str, run_id: str) -> Decimal:
        return sum(
            (
                e.amount
                for e in self._entries.values()
                if e.uncertain and (e.tenant_id, e.run_id) == (tenant_id, run_id)
            ),
            Decimal(0),
        )

    def restarted(self) -> "MemoryJournal":
        """What a new process reads back: every entry left is uncertain."""
        again = MemoryJournal()
        for key, held in self._entries.items():
            again._entries[key] = _Entry(held.tenant_id, held.run_id, held.amount, held.at, True)
        return again


class FileJournal:
    """The journal in ``directory``/:data:`JOURNAL_NAME`. Read back and compacted when built; a
    journal that cannot be read or written refuses every reservation (fail closed), it never
    starts empty over a file it could not read."""

    def __init__(
        self,
        directory: Path,
        *,
        clock: Callable[[], float] = time.time,
        max_entries: int = MAX_ENTRIES,
        max_uncertain_per_run: int = MAX_UNCERTAIN_PER_RUN,
    ) -> None:
        self._path = Path(directory) / JOURNAL_NAME
        self._max_entries = max_entries
        self._max_uncertain = max_uncertain_per_run
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _Entry] = {}
        self._lines = 0
        self._file: int | None = None
        self.broken: str | None = None
        try:
            self._load()
            self._compact()
        except (OSError, ValueError) as exc:
            self.broken = type(exc).__name__
            logger.warning("broker spend journal unavailable: cause=%s", self.broken)

    def __repr__(self) -> str:
        return f"FileJournal(entries={len(self._entries)}, broken={self.broken})"

    # --- start: read back, then rewrite with the live entries only -----------------------------

    def _load(self) -> None:
        try:
            raw = self._path.read_bytes()
        except FileNotFoundError:
            return
        for line in raw.splitlines():
            try:
                change = json.loads(line)
            except ValueError:
                # The last line of a process that ended mid-write: its reservation never returned,
                # so its call was not forwarded.
                continue
            if not isinstance(change, dict):
                continue
            op, entry = change.get("op"), change.get("id")
            if not isinstance(entry, str):
                continue
            if op == "r":
                try:
                    held = _Entry(
                        str(change["t"]),
                        str(change["r"]),
                        Decimal(str(change["a"])),
                        float(change["at"]),
                    )
                except (KeyError, TypeError, ValueError, InvalidOperation):
                    continue
                self._entries[entry] = held
            elif op == "d":
                self._entries.pop(entry, None)
        # Whatever is left was in flight when the old process ended, or its row was lost.
        for held in self._entries.values():
            held.uncertain = True

    def _compact(self) -> None:
        directory = self._path.parent
        directory.mkdir(parents=True, exist_ok=True)
        fresh = self._path.with_suffix(".tmp")
        lines = [self._reservation_line(k, e) for k, e in self._entries.items()]
        fd = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            _write_all(fd, b"".join(lines))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(fresh, self._path)
        self._fsync_directory(directory)
        if self._file is not None:
            os.close(self._file)
        self._file = os.open(self._path, os.O_WRONLY | os.O_APPEND, 0o600)
        self._lines = len(lines)

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def _reservation_line(entry: str, held: _Entry) -> bytes:
        change = {
            "op": "r",
            "id": entry,
            "t": held.tenant_id,
            "r": held.run_id,
            "a": str(held.amount),
            "at": held.at,
        }
        return json.dumps(change, separators=(",", ":")).encode() + b"\n"

    # --- the request path ----------------------------------------------------------------------

    def _append(self, line: bytes, *, durable: bool) -> None:
        if self._file is None or self.broken is not None:
            raise OSError("journal not open")
        try:
            _write_all(self._file, line)
            if durable:
                os.fsync(self._file)
        except OSError as exc:
            # Part of the line may be on disk: nothing is appended after it, ever.
            self.broken = type(exc).__name__
            logger.warning("broker spend journal broken: cause=%s", self.broken)
            raise
        self._lines += 1

    def _full(self, tenant_id: str, run_id: str) -> str | None:
        if len(self._entries) >= self._max_entries:
            return "journal:full"
        held = sum(
            1
            for e in self._entries.values()
            if e.uncertain and (e.tenant_id, e.run_id) == (tenant_id, run_id)
        )
        if held >= self._max_uncertain:
            return "journal:run-uncertain-full"
        return None

    def reserve(self, tenant_id: str, run_id: str, amount: Decimal) -> str:
        if self.broken is not None:
            raise JournalUnavailable(f"journal:{self.broken}")
        entry = uuid.uuid4().hex
        held = _Entry(tenant_id, run_id, amount, self._clock())
        with self._lock:
            full = self._full(tenant_id, run_id)
            if full is not None:
                raise JournalUnavailable(full)
            try:
                self._append(self._reservation_line(entry, held), durable=True)
            except OSError as exc:
                raise JournalUnavailable(f"journal:{type(exc).__name__}") from None
            self._entries[entry] = held
        return entry

    def drop(self, entry: str) -> None:
        # Not synced: a drop lost to a crash leaves the entry uncertain, the safe side.
        with self._lock:
            if self._entries.pop(entry, None) is None:
                return
            try:
                self._append(b'{"op":"d","id":"%s"}\n' % entry.encode(), durable=False)
                if self._lines > len(self._entries) + COMPACT_SLACK:
                    self._compact()
            except OSError as exc:
                logger.warning("broker spend journal write failed: cause=%s", type(exc).__name__)

    def uncertain(self, entry: str) -> None:
        # Only in memory: a restarted broker reads every entry left as uncertain anyway.
        with self._lock:
            held = self._entries.get(entry)
            if held is not None:
                held.uncertain = True

    def carried(self, tenant_id: str, run_id: str) -> Decimal:
        with self._lock:
            return sum(
                (
                    e.amount
                    for e in self._entries.values()
                    if e.uncertain and (e.tenant_id, e.run_id) == (tenant_id, run_id)
                ),
                Decimal(0),
            )

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                os.close(self._file)
                self._file = None
