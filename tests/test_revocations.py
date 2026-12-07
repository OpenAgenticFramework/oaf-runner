# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``identity.broker_token.revoked`` drops the run's cached token lookups (``broker.revocations``;
M10 section 4 *Consumed*). M01's outbox is a list the test appends to, read as M01's reader answers
(whole transactions after the cursor); the reader itself is read on Postgres in
``tests/test_revocations_db.py``."""

import uuid

import pytest
from oaf_kernel.ids import from_uuid

from oaf_runner.broker.revocations import REVOKED, Revocation, RevocationConsumer


class Outbox:
    def __init__(self) -> None:
        self.rows: list[Revocation] = []
        self.start = 0

    async def start_cursor(self) -> int:
        return self.start

    def emit(self, xact: int, tenant: uuid.UUID | None, event_type: str, run: str | None) -> None:
        self.rows.append((xact, tenant, event_type, run))

    async def read(self, after: int, limit: int) -> list[Revocation]:
        return [r for r in self.rows if r[0] > after][:limit]


class Broker:
    def __init__(self) -> None:
        self.dropped: list[tuple[str, str]] = []
        self.read_at: list[float] = []
        self.token_cache = self

    def now(self) -> float:
        return 7.0

    def revocations_read(self, started_at: float) -> None:
        self.read_at.append(started_at)

    def tokens_revoked(self, tenant_id: str, run_id: str) -> int:
        self.dropped.append((tenant_id, run_id))
        return 1


async def test_each_revocation_drops_its_own_tenant_and_run_and_nothing_else() -> None:
    outbox, broker = Outbox(), Broker()
    consumer = RevocationConsumer(outbox, broker)
    await consumer.poll()
    tenant, other = uuid.uuid4(), uuid.uuid4()
    run = uuid.uuid4()

    outbox.emit(5, tenant, REVOKED, from_uuid(run, "run"))
    outbox.emit(6, other, "identity.member.added", from_uuid(run, "run"))  # another type
    outbox.emit(7, other, REVOKED, str(run))  # the uuid spelling names the same run id
    outbox.emit(8, None, REVOKED, from_uuid(run, "run"))  # no tenant: nothing to name
    outbox.emit(9, tenant, REVOKED, "not-a-run")

    assert await consumer.poll() == 2
    assert broker.dropped == [
        (from_uuid(tenant, "ten"), from_uuid(run, "run")),
        (from_uuid(other, "ten"), from_uuid(run, "run")),
    ]
    assert await consumer.poll() == 0  # nothing read twice


async def test_history_before_the_start_is_not_read() -> None:
    outbox, broker = Outbox(), Broker()
    outbox.emit(3, uuid.uuid4(), REVOKED, from_uuid(uuid.uuid4(), "run"))
    outbox.start = 3

    await RevocationConsumer(outbox, broker).poll()

    assert broker.dropped == []


async def test_a_caught_up_read_is_reported_and_a_failed_one_is_not() -> None:
    outbox, broker = Outbox(), Broker()
    consumer = RevocationConsumer(outbox, broker)
    await consumer.poll()
    assert broker.read_at == [7.0]

    async def down(after: int, limit: int) -> list[Revocation]:
        raise ConnectionError("database unavailable")

    outbox.read = down  # type: ignore[method-assign]
    with pytest.raises(ConnectionError):
        await consumer.poll()
    assert broker.read_at == [7.0]
