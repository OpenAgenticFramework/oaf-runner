# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A ``file_link`` credential sees no row of M10's (oaf-runner#55, ``0005_no_file_link_walls``).

Contract M18 section 1: "Under a ``file_link``, every other row of ``files``, every other outbox row
and every other tenant table is invisible at the database, whatever the application does." The
plain tenant wall decides on the tenant alone, so before ``0005`` a link read its tenant's boxes.
oaf-api#404 measured that on oaf-api's own tables and fixed them; this file is the same
measurement on this chain's.

**The tables come from the catalogue, not from a list.** Every relation in ``m10_runner`` with
row-level security on and a policy that calls ``oaf.current_tenant()`` is a tenant-wall table.
``PLANTS`` must name exactly that set, so a table a later revision adds (``box_routes``,
``outbox``) fails ``test_the_catalogue_finds_exactly_the_planted_tables`` by name until somebody
plants a row in it, and then the sweep below asks it the same question. A table cannot pass by
being empty: the run credential control shows a row in every one of them first.

**The credentials are real ones**, minted by M1's own ``oaf.mint_file_link_credential`` for an
upload (``PUT``) and a download (``GET``) link of tenant A's, on M18 rows planted for them.
``test_the_link_is_a_live_credential_of_the_tenant`` shows the database takes each as tenant A's
``file_link``, so the tenant term of the wall matches and each zero below is the new clause
refusing the kind, not a dead credential or a wrong tenant.

The reads run as ``oaf_worker``, the runner's login, which holds ``SELECT`` on every one of these
tables (asserted), so the answer is the policy's and not a missing privilege's.
"""

import hashlib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
from oaf_kernel.db import scope_transaction
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from .conftest import Rows

SCHEMA = "m10_runner"
IMAGE = "ghcr.io/openagenticframework/oaf-box@sha256:" + "ab" * 32

#: Every relation of this schema under row-level security with a policy that calls the tenant
#: wall's function, in its USING or, for an INSERT-only policy, its WITH CHECK.
CATALOGUE_TENANT_TABLES = """
SELECT DISTINCT n.nspname || '.' || c.relname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_policy p ON p.polrelid = c.oid
 WHERE n.nspname = %s
   AND c.relkind IN ('r', 'p')
   AND c.relrowsecurity
   AND (COALESCE(pg_get_expr(p.polqual, p.polrelid), '') LIKE '%%oaf.current_tenant()%%'
        OR COALESCE(pg_get_expr(p.polwithcheck, p.polrelid), '') LIKE '%%oaf.current_tenant()%%')
 ORDER BY 1
"""

#: One row of tenant A in each tenant-wall table, written by the superuser (outside the wall).
PLANTS: dict[str, str] = {
    f"{SCHEMA}.boxes": (
        f"INSERT INTO {SCHEMA}.boxes (id, tenant_id, run_id, fencing, backend, image, limits, "
        "status, backend_ref) VALUES (gen_random_uuid(), %(tenant)s, %(run)s, 1, 'docker', "
        "%(image)s, '{}'::jsonb, 'running', 'planted')"
    ),
}


@dataclass
class Linked:
    """Tenant A with a row in every wall table, a run credential, and a ``PUT`` and ``GET`` link."""

    tenant: uuid.UUID
    run: uuid.UUID
    tables: list[str]
    own: SecretStr = field(repr=False)
    links: dict[str, SecretStr] = field(repr=False)

    @property
    def tenant_id(self) -> str:
        return from_uuid(self.tenant, "ten")


def _hash(value: str) -> SecretStr:
    return SecretStr(hashlib.sha256(value.encode()).hexdigest())


@pytest.fixture
def linked(rows: Rows) -> Iterator[Linked]:
    su = rows.su
    tenant, run = uuid.uuid4(), uuid.uuid4()
    # The tenant's own credential, of the kind the wall exists for here: the run's.
    own = rows.credential("run", tenant, subject=run)
    issuing = rows.credential("session", tenant)
    issuer = su.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s", (issuing.hash,)
    ).fetchone()
    assert issuer is not None
    files = {"PUT": uuid.uuid4(), "GET": uuid.uuid4()}
    link_ids = {"PUT": uuid.uuid4(), "GET": uuid.uuid4()}
    links: dict[str, SecretStr] = {}
    try:
        for statement in PLANTS.values():
            su.execute(statement, {"tenant": tenant, "run": run, "image": IMAGE})
        for method, file_id in files.items():
            su.execute(
                "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, "
                "content_type, max_size) VALUES (%s, %s, 'run', 'run_planted', 'planted', "
                "'text/plain', 4)",
                (file_id, tenant),
            )
            su.execute(
                "INSERT INTO m18_files.file_links (id, tenant_id, file_id, method, max_size, "
                "issuing_credential_id, secret_hash) VALUES (%s, %s, %s, %s, %s, %s, "
                "repeat('a', 64))",
                (
                    link_ids[method],
                    tenant,
                    file_id,
                    method,
                    4 if method == "PUT" else None,
                    issuer[0],
                ),
            )
            minted = su.execute(
                "SELECT credential FROM oaf.mint_file_link_credential(%s, %s, %s, %s, %s, "
                "now() + interval '10 minutes')",
                (tenant, link_ids[method], issuer[0], file_id, method),
            ).fetchone()
            assert minted is not None
            links[method] = _hash(minted[0])
        found = [r[0] for r in su.execute(CATALOGUE_TENANT_TABLES, (SCHEMA,)).fetchall()]
        yield Linked(tenant, run, found, SecretStr(own.hash), links)
    finally:
        su.execute("DELETE FROM m10_runner.boxes WHERE tenant_id = %s", (tenant,))
        su.execute(
            "DELETE FROM oaf.credentials WHERE tenant_id = %s AND kind = 'file_link'", (tenant,)
        )
        su.execute("DELETE FROM m18_files.file_links WHERE tenant_id = %s", (tenant,))
        su.execute("DELETE FROM m18_files.outbox WHERE tenant_id = %s", (tenant,))
        su.execute("DELETE FROM m18_files.files WHERE tenant_id = %s", (tenant,))


async def _count(engine: AsyncEngine, credential: SecretStr, tenant_id: str, table: str) -> int:
    async with scope_transaction(engine, credential, tenant_id) as (conn, _kind):
        return int(
            (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one()  # noqa: S608
        )


def test_the_catalogue_finds_exactly_the_planted_tables(linked: Linked, rows: Rows) -> None:
    """The instrument's control: the catalogue query finds this schema's walls, and every one has
    a planted row, so a new tenant table cannot slip past the sweep, nor a query that matched
    nothing pass for a clean one."""
    assert set(linked.tables) == set(PLANTS), (
        f"catalogue {sorted(linked.tables)} != planted {sorted(PLANTS)}: plant a row in each "
        "new tenant table"
    )
    unreadable = []
    for table in linked.tables:
        granted = rows.su.execute(
            "SELECT has_table_privilege('oaf_worker', %s, 'SELECT')", (table,)
        ).fetchone()
        if not (granted and granted[0]):
            unreadable.append(table)
    assert unreadable == [], (
        f"oaf_worker cannot SELECT, so the sweep would ask the grant: {unreadable}"
    )


@pytest.mark.parametrize("method", ["PUT", "GET"])
async def test_the_link_is_a_live_credential_of_the_tenant(
    linked: Linked, engine: AsyncEngine, method: str
) -> None:
    """The database takes the link as tenant A's ``file_link``: the tenant term of the wall
    matches it, so only the kind clause can refuse it."""
    async with scope_transaction(engine, linked.links[method], linked.tenant_id) as (conn, kind):
        tenant = (await conn.execute(text("SELECT oaf.current_tenant()"))).scalar_one()
    assert (kind, tenant) == ("file_link", linked.tenant)


async def test_the_tenant_run_credential_sees_its_row_in_every_wall_table(
    linked: Linked, engine: AsyncEngine
) -> None:
    """The positive control: a normal tenant credential still reaches its own rows, so the zeros
    below are the clause refusing a link and not a wall that now refuses everyone."""
    blind = [
        table
        for table in linked.tables
        if await _count(engine, linked.own, linked.tenant_id, table) != 1
    ]
    assert blind == [], f"the tenant's run credential does not see its planted row: {blind}"


@pytest.mark.parametrize("method", ["PUT", "GET"])
async def test_a_file_link_sees_no_row_of_any_wall_table(
    linked: Linked, engine: AsyncEngine, method: str
) -> None:
    """oaf-runner#55: before ``0005`` ``boxes`` showed a link its tenant's rows."""
    admitted = [
        f"{table}: {seen} row(s)"
        for table in linked.tables
        if (seen := await _count(engine, linked.links[method], linked.tenant_id, table))
    ]
    assert admitted == [], f"a {method} file_link reads rows at the database: {admitted}"


async def test_a_file_link_cannot_write_a_box(linked: Linked, engine: AsyncEngine) -> None:
    """The WITH CHECK half: ``oaf_worker`` may insert a box for its tenant under the run
    credential, and may not under a link."""
    insert = text(
        f"INSERT INTO {SCHEMA}.boxes (id, tenant_id, run_id, fencing, backend, image, limits, "
        "status, backend_ref) VALUES (CAST(:id AS uuid), CAST(:tenant AS uuid), "
        "CAST(:run AS uuid), 1, 'docker', :image, '{}'::jsonb, 'creating', :ref)"
    )
    params = {"tenant": str(linked.tenant), "run": str(linked.run), "image": IMAGE}
    async with scope_transaction(engine, linked.own, linked.tenant_id) as (conn, _):
        await conn.execute(insert, {**params, "id": str(uuid.uuid4()), "ref": "by_run"})
    with pytest.raises(DBAPIError, match="row-level security"):
        async with scope_transaction(engine, linked.links["PUT"], linked.tenant_id) as (conn, _):
            await conn.execute(insert, {**params, "id": str(uuid.uuid4()), "ref": "by_link"})
