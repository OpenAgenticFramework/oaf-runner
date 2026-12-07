# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The tenancy consumer: A86 for each suspension and deletion after the cursor (M10 section 4).

M2's outbox is a list of ``(xact, event_id, event_type)`` the test appends to, read the way A76
answers (whole transactions after the cursor); A86 is a recorder. The definer itself is tested on
Postgres (``tests/test_box_rows_db.py``).
"""

import uuid

import pytest

from oaf_runner.consumers import TenancyConsumer


class Outbox:
    """M2's outbox as A76 reads it. ``in_flight`` is the oldest transaction still open when the
    watermark is taken (the snapshot's xmin); with none open it is one past the newest."""

    def __init__(self) -> None:
        self.rows: list[tuple[int, uuid.UUID, str]] = []
        self.in_flight: int | None = None

    async def start_cursor(self) -> int:
        if self.in_flight is not None:
            return self.in_flight - 1
        return max((r[0] for r in self.rows), default=0)

    def emit(self, xact: int, event_type: str) -> uuid.UUID:
        event = uuid.uuid4()
        self.rows.append((xact, event, event_type))
        return event

    async def read(self, after: int, limit: int) -> list[tuple[int, uuid.UUID, str]]:
        return [r for r in self.rows if r[0] > after][:limit]


class Lifecycle:
    def __init__(self) -> None:
        self.called: list[uuid.UUID] = []
        self.fail_on: uuid.UUID | None = None

    async def on_tenant_lifecycle(self, event_id: uuid.UUID) -> None:
        if event_id == self.fail_on:
            raise ConnectionError("database unavailable")
        self.called.append(event_id)


async def test_suspended_and_deleted_reach_a86_and_nothing_else_does() -> None:
    outbox, rows = Outbox(), Lifecycle()
    consumer = TenancyConsumer(outbox, rows)
    await consumer.poll()  # primes at the end

    suspended = outbox.emit(10, "tenancy.tenant.suspended")
    outbox.emit(11, "tenancy.tenant.created")
    outbox.emit(12, "tenancy.tenant.reactivated")
    deleted = outbox.emit(13, "tenancy.tenant.deleted")

    assert await consumer.poll() == 2
    assert rows.called == [suspended, deleted]
    assert await consumer.poll() == 0  # nothing read twice


async def test_events_before_the_consumer_started_are_not_replayed() -> None:
    """A suspension the tenant has since been reactivated from must not stop new boxes."""
    outbox, rows = Outbox(), Lifecycle()
    outbox.emit(1, "tenancy.tenant.suspended")
    outbox.emit(2, "tenancy.tenant.reactivated")
    consumer = TenancyConsumer(outbox, rows)

    await consumer.poll()
    await consumer.poll()

    assert rows.called == []


async def test_a_failed_call_is_retried_and_its_transaction_is_not_skipped() -> None:
    outbox, rows = Outbox(), Lifecycle()
    consumer = TenancyConsumer(outbox, rows)
    await consumer.poll()
    first = outbox.emit(5, "tenancy.tenant.suspended")
    # Two events of one transaction: the second fails.
    second = outbox.emit(6, "tenancy.tenant.suspended")
    third = outbox.emit(6, "tenancy.tenant.deleted")
    rows.fail_on = third

    with pytest.raises(ConnectionError):
        await consumer.poll()
    rows.fail_on = None
    await consumer.poll()

    # Transaction 6 is read again whole; transaction 5 is not.
    assert rows.called == [first, second, second, third]


async def test_a_suspension_committing_while_the_consumer_starts_is_applied() -> None:
    """Transaction 7 is open when the watermark is taken and commits during priming: it is at or
    after the watermark, so the first poll applies it rather than counting it as history."""
    outbox, rows = Outbox(), Lifecycle()
    outbox.emit(3, "tenancy.tenant.suspended")  # history: finished before the start
    outbox.in_flight = 7
    consumer = TenancyConsumer(outbox, rows)
    late = outbox.emit(7, "tenancy.tenant.suspended")  # commits while the consumer starts

    assert await consumer.poll() == 1
    assert rows.called == [late]
