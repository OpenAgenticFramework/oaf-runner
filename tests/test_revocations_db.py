# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M01's outbox reader as the broker reads it, on Postgres (``broker.revocations.M01Outbox``).

M01 writes ``identity.broker_token.revoked`` with ``{run_id}``; the broker's login (``oaf_worker``)
reads it through ``m01_identity.read_outbox`` and sees the tenant, the type and the run id only.
"""

import json
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from oaf_kernel.ids import from_uuid
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.broker.revocations import REVOKED, M01Outbox, RevocationConsumer

from .conftest import _require_database


@pytest.fixture
def su() -> Iterator[psycopg.Connection]:
    url, _ = _require_database()
    with psycopg.connect(url, autocommit=True) as conn:
        yield conn


def _emit(su: psycopg.Connection, tenant: uuid.UUID, event_type: str, payload: dict) -> int:
    row = su.execute(
        "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
        "VALUES (%s, %s, %s::jsonb, %s::jsonb) RETURNING id",
        (
            tenant,
            event_type,
            json.dumps({"kind": "run", "id": "run_planted"}),
            json.dumps(payload),
        ),
    ).fetchone()
    assert row is not None
    return int(row[0])


class Broker:
    def __init__(self) -> None:
        self.dropped: list[tuple[str, str]] = []
        self.token_cache = self

    def now(self) -> float:
        return 0.0

    def revocations_read(self, started_at: float) -> None:
        pass

    def tokens_revoked(self, tenant_id: str, run_id: str) -> int:
        self.dropped.append((tenant_id, run_id))
        return 1


async def test_broker_login_reads_revocations_with_tenant_and_run_only(
    engine: AsyncEngine, su: psycopg.Connection
) -> None:
    broker = Broker()
    consumer = RevocationConsumer(M01Outbox(engine), broker)
    await consumer.poll()  # primes at the watermark
    tenant = uuid.uuid4()
    run_id = from_uuid(uuid.uuid4(), "run")
    ids = [
        _emit(su, tenant, REVOKED, {"run_id": run_id, "secret": "planted-not-an-id"}),
        _emit(su, tenant, "identity.member.added", {"user_id": from_uuid(uuid.uuid4(), "usr")}),
    ]
    try:
        assert await consumer.poll() == 1
        assert broker.dropped == [(from_uuid(tenant, "ten"), run_id)]
        rows = await M01Outbox(engine).read(0, 1000)
        mine = [r for r in rows if r[1] == tenant]
        assert {r[2] for r in mine} == {REVOKED, "identity.member.added"}
        assert await consumer.poll() == 0
    finally:
        su.execute("DELETE FROM m01_identity.outbox WHERE id = ANY(%s)", (ids,))
