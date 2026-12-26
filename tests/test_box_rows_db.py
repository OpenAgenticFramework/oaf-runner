# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m10_runner.boxes`` and A86-A88 on a real database (``0003_boxes``; M10 sections 1, 2 and 7).

The box operations' rows are written by ``PgBoxRows`` as ``oaf_worker`` inside a transaction scoped
to a run credential, exactly as the internal adapter opens one; the definers are called by
``MaintenanceRows`` as ``oaf_runner_maintenance``, logged in with the password file bootstrap wrote
for it (oaf-api#406; ``0004_maintenance_login``), since the definers check ``session_user``. Rows
a test needs in another state are written by the superuser and removed after.

Every refusal is paired with a positive control: a refusal that also refuses the allowed caller
proves nothing.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import BackendBox, Box, Limits
from oaf_kernel.db import create_engine, scoped_transaction
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.time import utcnow
from psycopg import errors
from pydantic import SecretStr
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.boxes.rows import MaintenanceRows, PgBoxRows
from oaf_runner.settings import MAINTENANCE_LOGIN, Settings

from .conftest import Credential, Rows, _require_database

LIMITS = Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=3600)
IMAGE = "ghcr.io/openagenticframework/oaf-box@sha256:" + "ab" * 32


def _context(credential: Credential, run_id: str) -> TenantContext:
    return TenantContext(
        tenant_id=credential.tenant_id,
        actor=Actor(kind="run", id=run_id),
        credential="run",
        credential_hash=SecretStr(credential.hash),
        source="system",
        request_id=new_id("req"),
    )


class Boxes:
    """Superuser-side setup and inspection, and the cleanup of everything a test wrote."""

    def __init__(self, rows: Rows) -> None:
        self.rows = rows
        self.su = rows.su
        self.tenants: set[uuid.UUID] = set()
        self.events: list[uuid.UUID] = []

    def run(self, tenant: uuid.UUID | None = None) -> tuple[Credential, str]:
        """A live run credential of ``tenant`` whose subject is a fresh run: what M9 forwards."""
        run = uuid.uuid4()
        tenant = tenant or uuid.uuid4()
        self.tenants.add(tenant)
        return self.rows.credential("run", tenant, subject=run), from_uuid(run, "run")

    def plant(self, tenant: str, *, status: str = "running", run_id: str | None = None) -> str:
        """A row written as the superuser (outside the wall), for the maintenance tests."""
        box = uuid.uuid4()
        tenant_uuid = uuid.UUID(tenant.removeprefix("ten_"))
        self.tenants.add(tenant_uuid)
        self.su.execute(
            "INSERT INTO m10_runner.boxes (id, tenant_id, run_id, fencing, backend, image, limits, "
            "status, backend_ref) VALUES (%s, %s, %s, 1, 'docker', %s, '{}'::jsonb, %s, %s)",
            (
                box,
                tenant_uuid,
                uuid.UUID((run_id or new_id("run")).removeprefix("run_")),
                IMAGE,
                status,
                "c" * 64,
            ),
        )
        return from_uuid(box, "box")

    def status(self, box_id: str) -> str:
        row = self.su.execute(
            "SELECT status FROM m10_runner.boxes WHERE id = %s",
            (uuid.UUID(box_id.removeprefix("box_")),),
        ).fetchone()
        assert row is not None
        return str(row[0])

    def age_lease(self, box_id: str, seconds: int) -> None:
        """The sweeper's lease on the row was taken ``seconds`` ago."""
        self.su.execute(
            "UPDATE m10_runner.boxes SET sweep_claimed_at = now() - make_interval(secs => %s) "
            "WHERE id = %s",
            (seconds, uuid.UUID(box_id.removeprefix("box_"))),
        )

    def emit(self, tenant: str, event_type: str) -> uuid.UUID:
        """A row of M2's outbox, as M2 writes one in the transaction of the change."""
        event = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, %s, %s, 'system', 'test', '{}'::jsonb)",
            (event, uuid.UUID(tenant.removeprefix("ten_")), event_type),
        )
        self.events.append(event)
        return event

    def tenant_state(self, tenant: str, state: str) -> None:
        """M2's authority copy of the tenant's lifecycle state (``oaf.tenant_links``)."""
        tenant_uuid = uuid.UUID(tenant.removeprefix("ten_"))
        self.tenants.add(tenant_uuid)
        self.su.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, %s) "
            "ON CONFLICT (tenant_id) DO UPDATE SET state = EXCLUDED.state",
            (tenant_uuid, state),
        )

    def cleanup(self) -> None:
        if self.tenants:
            self.su.execute(
                "DELETE FROM oaf.tenant_links WHERE tenant_id = ANY(%s)", (list(self.tenants),)
            )
            self.su.execute(
                "DELETE FROM m10_runner.boxes WHERE tenant_id = ANY(%s)", (list(self.tenants),)
            )
        if self.events:
            self.su.execute("DELETE FROM m02_tenancy.outbox WHERE id = ANY(%s)", (self.events,))


@pytest.fixture
def boxes(rows: Rows) -> Iterator[Boxes]:
    found = Boxes(rows)
    try:
        yield found
    finally:
        found.cleanup()


def _superuser_as(role: str) -> psycopg.Connection:
    url, _ = _require_database()
    conn = psycopg.connect(url, autocommit=True)
    conn.execute(f"SET SESSION AUTHORIZATION {role}")
    return conn


def _login(role: str) -> psycopg.Connection:
    url, secrets_dir = _require_database()
    password = (Path(secrets_dir) / f"{role}.password").read_text().strip()
    return psycopg.connect(psycopg.conninfo.make_conninfo(url, user=role, password=password))


@pytest.fixture
async def maintenance() -> AsyncIterator[AsyncEngine]:
    """The runner's maintenance login, built the way the runner builds it: ``Settings`` with
    ``OAF_MAINTENANCE_PASSWORD_FILE`` naming the file bootstrap wrote."""
    url, secrets_dir = _require_database()
    settings = Settings(
        bind_address="127.0.0.1",
        egress_platform_networks=["172.30.0.0/16"],
        database_url=SecretStr(make_url(url).set(password=None).render_as_string()),
        maintenance_password_file=Path(secrets_dir) / f"{MAINTENANCE_LOGIN}.password",
    )
    maintenance_url = settings.maintenance_conninfo_url()
    assert maintenance_url is not None
    built = create_engine(
        make_url(maintenance_url)
        .set(drivername="postgresql+psycopg")
        .render_as_string(hide_password=False)
    )
    try:
        yield built
    finally:
        await built.dispose()


async def _insert(engine: AsyncEngine, credential: Credential, run_id: str) -> Box:
    ctx = _context(credential, run_id)
    box = Box(
        id=new_id("box"),
        run_id=run_id,
        fencing=1,
        backend="docker",
        runner_id=None,
        status="running",
        created_at=utcnow(),
    )
    async with scoped_transaction(engine, ctx) as conn:
        await PgBoxRows(lambda: conn).insert(
            ctx.tenant_id,
            box,
            BackendBox(ref="d" * 64, run_id=run_id, fencing=1, address="172.30.0.2"),
            network_id="n" * 64,
            image=IMAGE,
            limits=LIMITS,
        )
    return box


async def _as(engine: AsyncEngine, credential: Credential, run_id: str, call: Any) -> Any:
    async with scoped_transaction(engine, _context(credential, run_id)) as conn:
        return await call(PgBoxRows(lambda: conn))


# --- the table and its wall ---------------------------------------------------------------------


async def test_a_box_row_is_read_back_by_its_tenant_and_invisible_to_another(
    engine: AsyncEngine, boxes: Boxes
) -> None:
    a, a_run = boxes.run()
    box = await _insert(engine, a, a_run)

    async def read(rows: PgBoxRows) -> Any:
        return await rows.get(box.id), await rows.for_run(a_run), await rows.highest_fencing(a_run)

    found, listed, highest = await _as(engine, a, a_run, read)
    assert found is not None and found.box == box and found.backend.address == "172.30.0.2"
    assert [r.box.id for r in listed] == [box.id] and highest == 1

    # Another tenant's run credential, naming the same run and box: the wall shows nothing, and
    # its status write changes nothing.
    b, _ = boxes.run()
    found, listed, highest = await _as(engine, b, a_run, read)
    assert (found, listed, highest) == (None, [], 0)
    await _as(engine, b, a_run, lambda rows: rows.set_status(box.id, "stopping", "intruder"))
    assert boxes.status(box.id) == "running"
    # Positive control: the owner's status write lands.
    await _as(engine, a, a_run, lambda rows: rows.set_status(box.id, "gone", "stopped"))
    assert boxes.status(box.id) == "gone"


async def test_a_row_cannot_be_written_into_another_tenant(
    engine: AsyncEngine, boxes: Boxes
) -> None:
    a, a_run = boxes.run()
    b, _ = boxes.run()
    ctx = _context(a, a_run)
    with pytest.raises(DBAPIError) as refused:
        async with scoped_transaction(engine, ctx) as conn:
            await PgBoxRows(lambda: conn).insert(
                b.tenant_id,  # tenant B's id under tenant A's scope
                Box(
                    id=new_id("box"),
                    run_id=a_run,
                    fencing=1,
                    backend="docker",
                    runner_id=None,
                    status="running",
                    created_at=utcnow(),
                ),
                BackendBox(ref="d" * 64, run_id=a_run, fencing=1, address=None),
                network_id="",
                image=IMAGE,
                limits=LIMITS,
            )
    assert isinstance(refused.value.orig, errors.InsufficientPrivilege)


def test_the_worker_cannot_delete_rows_or_rewrite_ownership_and_oaf_app_holds_nothing(
    boxes: Boxes,
) -> None:
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    statements = (
        "DELETE FROM m10_runner.boxes",
        "UPDATE m10_runner.boxes SET tenant_id = gen_random_uuid()",
        "UPDATE m10_runner.boxes SET fencing = 9",
        "UPDATE m10_runner.boxes SET backend_ref = 'x'",
        "UPDATE m10_runner.boxes SET sweep_claimed_at = now()",
    )
    for statement in statements:
        with _login("oaf_worker") as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(statement)
    for statement in ("SELECT 1 FROM m10_runner.boxes", *statements):
        with _login("oaf_app") as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(statement)
    assert boxes.status(box) == "running"


# --- A86: the tenancy consumer's definer --------------------------------------------------------


async def test_lifecycle_definer_takes_tenant_from_event_row(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    a, _ = boxes.run()
    b, _ = boxes.run()
    a_box, a_stopped = boxes.plant(a.tenant_id), boxes.plant(a.tenant_id, status="gone")
    b_box = boxes.plant(b.tenant_id)
    boxes.tenant_state(a.tenant_id, "suspended")
    boxes.tenant_state(b.tenant_id, "active")
    event = boxes.emit(a.tenant_id, "tenancy.tenant.suspended")

    await MaintenanceRows(maintenance).on_tenant_lifecycle(event)

    assert boxes.status(a_box) == "stopping"
    assert boxes.status(a_stopped) == "gone"  # a gone box stays gone
    assert boxes.status(b_box) == "running"  # another tenant's box is untouched


async def test_lifecycle_definer_acts_on_suspended_and_deleted_only(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    boxes.tenant_state(a.tenant_id, "active")
    lifecycle = MaintenanceRows(maintenance)

    await lifecycle.on_tenant_lifecycle(boxes.emit(a.tenant_id, "tenancy.tenant.reactivated"))
    assert boxes.status(box) == "running"
    # Not a lifecycle event at all: A78 refuses it, so A86 does.
    with pytest.raises(DBAPIError) as refused:
        await lifecycle.on_tenant_lifecycle(boxes.emit(a.tenant_id, "tenancy.tenant.created"))
    assert isinstance(refused.value.orig, errors.InvalidParameterValue)
    with pytest.raises(DBAPIError):
        await lifecycle.on_tenant_lifecycle(uuid.uuid4())  # no such event
    assert boxes.status(box) == "running"

    boxes.tenant_state(a.tenant_id, "deleted")
    await lifecycle.on_tenant_lifecycle(boxes.emit(a.tenant_id, "tenancy.tenant.deleted"))
    assert boxes.status(box) == "stopping"


async def test_a_suspension_processed_after_the_tenant_was_reactivated_stops_nothing(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    """Suspend, reactivate, a new box, then the old suspension reaches A86 late: the box survives.
    A deletion processed late still applies: it is final."""
    a, _ = boxes.run()
    boxes.tenant_state(a.tenant_id, "suspended")
    suspended = boxes.emit(a.tenant_id, "tenancy.tenant.suspended")
    boxes.tenant_state(a.tenant_id, "active")
    boxes.emit(a.tenant_id, "tenancy.tenant.reactivated")
    box = boxes.plant(a.tenant_id)
    lifecycle = MaintenanceRows(maintenance)

    await lifecycle.on_tenant_lifecycle(suspended)
    assert boxes.status(box) == "running"

    # Control: the same late suspension while the tenant is still suspended does apply.
    boxes.tenant_state(a.tenant_id, "suspended")
    await lifecycle.on_tenant_lifecycle(suspended)
    assert boxes.status(box) == "stopping"

    # A deletion applies even when processed after the state moved on (deletion is final).
    later = boxes.plant(a.tenant_id)
    deleted = boxes.emit(a.tenant_id, "tenancy.tenant.deleted")
    boxes.tenant_state(a.tenant_id, "deleted")
    await lifecycle.on_tenant_lifecycle(deleted)
    assert boxes.status(later) == "stopping"


async def test_the_live_row_check_leases_creating_and_running_rows_only(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    a, _ = boxes.run()
    running = boxes.plant(a.tenant_id)
    stopping = boxes.plant(a.tenant_id, status="stopping")
    gone = boxes.plant(a.tenant_id, status="gone")
    sweep = MaintenanceRows(maintenance)

    leased = [row for row in await sweep.check(1000) if row[0] in (running, stopping, gone)]

    assert leased == [(running, "c" * 64)]
    assert a.tenant_id not in repr(leased)
    # Leased for 60 s: not offered again at once.
    assert running not in [row[0] for row in await sweep.check(1000)]


# --- A87 and A88: the sweeper's definers --------------------------------------------------------


async def test_sweeper_claims_rows_without_tenant_data(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    a, _ = boxes.run()
    stopping = boxes.plant(a.tenant_id, status="stopping")
    running = boxes.plant(a.tenant_id)
    sweep = MaintenanceRows(maintenance)

    leased = await sweep.claim(50)

    mine = [row for row in leased if row[0] in (stopping, running)]
    assert mine == [(stopping, "c" * 64, "stopping")]
    assert a.tenant_id not in repr(leased)
    # Leased: a second pass within the lease does not get it again.
    assert stopping not in [row[0] for row in await sweep.claim(50)]

    await sweep.complete(stopping)
    assert boxes.status(stopping) == "gone"
    assert boxes.status(running) == "running"


@pytest.mark.parametrize("status", ["creating", "running", "stopping"])
async def test_a_row_is_completed_only_under_a_live_lease(
    maintenance: AsyncEngine, boxes: Boxes, status: str
) -> None:
    """oaf-runner#31: A88 by id alone changed any box. The lease is ``claim_box_sweep``'s for a
    ``stopping`` row and ``claim_box_check``'s for a live one, for the 60 s each holds it."""
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id, status=status)
    sweep = MaintenanceRows(maintenance)

    with pytest.raises(DBAPIError) as never:
        await sweep.complete(box)
    assert getattr(never.value.orig, "sqlstate", None) == "55000"
    assert boxes.status(box) == status

    await (sweep.claim(1000) if status == "stopping" else sweep.check(1000))
    boxes.age_lease(box, 61)
    with pytest.raises(DBAPIError) as lapsed:
        await sweep.complete(box)
    assert getattr(lapsed.value.orig, "sqlstate", None) == "55000"
    assert boxes.status(box) == status

    # The refused row is offered again, and completes under the new lease.
    leased = await (sweep.claim(1000) if status == "stopping" else sweep.check(1000))
    assert box in [row[0] for row in leased]
    await sweep.complete(box)
    assert boxes.status(box) == "gone"
    # Idempotent, and no row at all is no error either.
    await sweep.complete(box)
    await sweep.complete(new_id("box"))
    assert boxes.status(box) == "gone"


async def test_completing_a_row_another_transaction_holds_is_refused_at_once(
    maintenance: AsyncEngine, boxes: Boxes
) -> None:
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    sweep = MaintenanceRows(maintenance)
    await sweep.check(1000)
    url, _ = _require_database()

    with psycopg.connect(url) as held:
        held.execute(
            "SELECT 1 FROM m10_runner.boxes WHERE id = %s FOR UPDATE",
            (uuid.UUID(box.removeprefix("box_")),),
        )
        with pytest.raises(DBAPIError) as locked:
            await asyncio.wait_for(sweep.complete(box), timeout=10)
        assert getattr(locked.value.orig, "sqlstate", None) == "55P03"

    await sweep.complete(box)
    assert boxes.status(box) == "gone"


async def test_a_stop_under_a_credential_revoked_meanwhile_leaves_the_row_running(
    engine: AsyncEngine, boxes: Boxes
) -> None:
    """Why the sweeper checks every stopped box (oaf-runner#40): the run ends and its credential
    is revoked while ``stop_box`` runs, the wall then shows the update no row, and nothing fails."""
    a, run = boxes.run()
    box = boxes.plant(a.tenant_id, run_id=run)

    async with scoped_transaction(engine, _context(a, run)) as conn:
        rows = PgBoxRows(lambda: conn)
        assert await rows.get(box) is not None
        boxes.su.execute("UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (a.hash,))
        await rows.set_status(box, "gone", "stopped")

    assert boxes.status(box) == "running"


def test_claim_box_sweep_returns_exactly_three_columns(boxes: Boxes) -> None:
    with _login(MAINTENANCE_LOGIN) as conn:
        cursor = conn.execute("SELECT * FROM m10_runner.claim_box_sweep(1)")
        assert [c.name for c in cursor.description or []] == ["box_id", "backend_ref", "reason"]


def test_every_m10_definer_refuses_any_session_but_maintenance(boxes: Boxes) -> None:
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id, status="stopping")
    event = boxes.emit(a.tenant_id, "tenancy.tenant.suspended")
    calls = (
        ("SELECT m10_runner.on_tenant_lifecycle(%s)", (event,)),
        ("SELECT * FROM m10_runner.claim_box_sweep(%s)", (10,)),
        ("SELECT * FROM m10_runner.claim_box_check(%s)", (10,)),
        ("SELECT m10_runner.complete_box_sweep(%s)", (uuid.UUID(box.removeprefix("box_")),)),
    )
    for role in ("oaf_worker", "oaf_app", "oaf_files_maintenance"):
        for sql, args in calls:
            with _login(role) as conn, pytest.raises(errors.InsufficientPrivilege):
                conn.execute(sql, args)
    # ``oaf_maint`` still holds EXECUTE (0003's grant and its owner membership); since 0004 the
    # body's first check refuses it, as it refuses every session but the runner's own login.
    for sql, args in calls:
        with _superuser_as("oaf_maint") as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(sql, args)
    # A session that passes every privilege check and is not maintenance (the superuser): the
    # body's own first check refuses it.
    url, _ = _require_database()
    with psycopg.connect(url, autocommit=True) as conn:
        for sql, args in calls:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(sql, args)
    assert boxes.status(box) == "stopping"
    # Positive control: the runner's maintenance login may, once it holds the row's lease.
    with _login(MAINTENANCE_LOGIN) as conn:
        conn.execute(*calls[1])
        conn.execute(*calls[3])
    assert boxes.status(box) == "gone"


def test_purge_tenant_rows_is_refused_unless_the_purge_is_claimed(boxes: Boxes) -> None:
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    with _superuser_as("oaf_maint") as conn, pytest.raises(errors.InsufficientPrivilege):
        conn.execute(
            "SELECT m10_runner.purge_tenant_rows(%s)",
            (uuid.UUID(a.tenant_id.removeprefix("ten_")),),
        )
    assert boxes.status(box) == "running"


def test_the_files_login_may_call_the_purge_and_the_runner_login_may_not(boxes: Boxes) -> None:
    """oaf-api's grace-end purge runs as ``oaf_files_maintenance`` (0004's grant); the runner's
    maintenance login holds no purge. The purge's own claim check answers the files login, which
    shows the call got past the grant; the runner login is stopped by the grant itself."""
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    tenant = uuid.UUID(a.tenant_id.removeprefix("ten_"))
    with _login("oaf_files_maintenance") as conn:
        with pytest.raises(errors.InsufficientPrivilege, match="the purge is not claimed"):
            conn.execute("SELECT m10_runner.purge_tenant_rows(%s)", (tenant,))
    with _login(MAINTENANCE_LOGIN) as conn:
        with pytest.raises(errors.InsufficientPrivilege, match="permission denied for function"):
            conn.execute("SELECT m10_runner.purge_tenant_rows(%s)", (tenant,))
    assert boxes.status(box) == "running"


def test_the_runner_maintenance_login_is_refused_everything_outside_its_grants(
    boxes: Boxes,
) -> None:
    """``oaf_runner_maintenance`` holds the four definers and nothing else: no table here, no
    other module's definer (oaf-api's grace-end purge claim among them)."""
    a, _ = boxes.run()
    box = boxes.plant(a.tenant_id)
    for statement in (
        "SELECT oaf.claim_tenant_purge()",
        "SELECT count(*) FROM m10_runner.boxes",
        "UPDATE m10_runner.boxes SET status = 'gone'",
        "SELECT * FROM m02_tenancy.read_outbox(0, 1)",
    ):
        with _login(MAINTENANCE_LOGIN) as conn, pytest.raises(errors.InsufficientPrivilege):
            conn.execute(statement)
    assert boxes.status(box) == "running"


def test_the_definer_owner_is_nologin_bypassrls_and_owns_only_its_four(boxes: Boxes) -> None:
    role = boxes.su.execute(
        "SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'm10_runner_definer'"
    ).fetchone()
    assert role == (False, True)
    owned = boxes.su.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
        "WHERE r.rolname = 'm10_runner_definer' ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in owned] == [
        "m10_runner.claim_box_check(integer)",
        "m10_runner.claim_box_sweep(integer)",
        "m10_runner.complete_box_sweep(uuid)",
        "m10_runner.on_tenant_lifecycle(uuid)",
    ]


# --- 0008: the owners that bypass the wall read only what their bodies name ---------------------

# Written out by hand and not taken from the migration, which could be wrong too.
DEFINER_READS = {
    "id",
    "tenant_id",
    "status",
    "backend_ref",
    "exit_reason",
    "updated_at",
    "sweep_claimed_at",
}


@pytest.mark.parametrize(
    ("owner", "columns"),
    [("m10_runner_definer", DEFINER_READS), ("oaf_purge", {"tenant_id"})],
)
def test_an_owner_that_bypasses_the_wall_reads_only_the_columns_its_bodies_name(
    boxes: Boxes, owner: str, columns: set[str]
) -> None:
    readable = boxes.su.execute(
        "SELECT a.attname FROM pg_attribute a WHERE a.attrelid = 'm10_runner.boxes'::regclass "
        "AND a.attnum > 0 AND NOT a.attisdropped "
        "AND has_column_privilege(%s, a.attrelid, a.attnum, 'SELECT')",
        (owner,),
    ).fetchall()
    assert {r[0] for r in readable} == columns
    # By attempting it too: a body of this owner that named the address would fail.
    with _superuser_as(owner) as conn:
        for refused in ("address", "limits", "*"):
            with pytest.raises(errors.InsufficientPrivilege, match="permission denied for table"):
                conn.execute(f"SELECT {refused} FROM m10_runner.boxes")
        conn.execute("SELECT tenant_id FROM m10_runner.boxes")


def test_every_body_of_an_owner_that_bypasses_the_wall_runs_on_its_narrow_reads(
    boxes: Boxes,
) -> None:
    """Each body once on rows it changes: a column left out of the grant fails the statement."""
    a, _ = boxes.run()
    b, _ = boxes.run()
    tenant = uuid.UUID(a.tenant_id.removeprefix("ten_"))
    live, stopping = boxes.plant(a.tenant_id), boxes.plant(a.tenant_id, status="stopping")
    kept = boxes.plant(b.tenant_id, status="gone")
    boxes.tenant_state(a.tenant_id, "deleted")
    event = boxes.emit(a.tenant_id, "tenancy.tenant.deleted")
    ran: set[str] = set()

    def run(login: str, signature: str, *args: Any) -> None:
        name, _, types = signature.partition("(")
        assert len(args) == len(types.split(","))
        with _login(login) as conn:
            conn.execute(f"SELECT {name}({', '.join(['%s'] * len(args))})", args)
        ran.add(signature)

    run(MAINTENANCE_LOGIN, "m10_runner.claim_box_check(integer)", 1000)
    run(MAINTENANCE_LOGIN, "m10_runner.on_tenant_lifecycle(uuid)", event)
    assert boxes.status(live) == "stopping"
    run(MAINTENANCE_LOGIN, "m10_runner.claim_box_sweep(integer)", 1000)
    for box in (live, stopping):
        run(
            MAINTENANCE_LOGIN,
            "m10_runner.complete_box_sweep(uuid)",
            uuid.UUID(box.removeprefix("box_")),
        )
        assert boxes.status(box) == "gone"

    # A deleted tenant whose grace has ended and whose purge M2 has claimed.
    boxes.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) VALUES "
        "(%s, 'planted', 'standard', 'deleted', now() - interval '31 days', "
        "now() - interval '1 day')",
        (tenant,),
    )
    try:
        boxes.su.execute(
            "INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after, claimed_at) "
            "VALUES (%s, now() - interval '1 day', now())",
            (tenant,),
        )
        run("oaf_files_maintenance", "m10_runner.purge_tenant_rows(uuid)", tenant)
    finally:
        boxes.su.execute("DELETE FROM m02_tenancy.purge_schedule WHERE tenant_id = %s", (tenant,))
        boxes.su.execute("DELETE FROM m02_tenancy.tenants WHERE id = %s", (tenant,))
    left = boxes.su.execute(
        "SELECT count(*) FROM m10_runner.boxes WHERE tenant_id = %s", (tenant,)
    ).fetchone()
    assert left == (0,)
    assert boxes.status(kept) == "gone"

    owned = boxes.su.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
        "WHERE r.rolname = 'm10_runner_definer' "
        "OR (r.rolname = 'oaf_purge' AND p.pronamespace = 'm10_runner'::regnamespace)"
    ).fetchall()
    assert ran == {r[0] for r in owned}
