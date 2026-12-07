# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``attach_box`` (G17), ``check_runner_labels``, and a box answered from its row after a restart.

The real ``BoxService`` and ``DockerBackend`` over a planted daemon, with ``m10_runner.boxes`` as
the in-memory double that keeps the tenant wall (``MemoryBoxRows``). A "restart" is a second
service and store over the same daemon and the same rows: nothing in memory survives it.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m10_runner import Box, Limits
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    MemoryBoxRows,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
LABELS = frozenset({"linux", "docker", "x64"})


class Harness:
    def __init__(self) -> None:
        self.daemon = FakeDaemon()
        self.api = DockerApi("unix:///var/run/docker.sock", transport=self.daemon.transport())
        self.rows = MemoryBoxRows()
        self.service = self._service()

    def _service(self) -> BoxService:
        backend = DockerBackend(
            self.api,
            subnet_pool="172.30.0.0/16",
            subnet_prefix=28,
            broker_container="broker",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user="10001:10001",
            pids_limit=256,
            install_id=TEST_INSTALL,
        )
        return BoxService(
            backend,
            tokens=StubBrokerTokens(),
            allowed_images={AGENT_IMAGE},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=BoxStore(),
            broker=RecordingBrokerControl(),
            rows=self.rows,
            runner_labels=LABELS,
        )

    def restart(self) -> BoxService:
        self.service = self._service()
        return self.service

    async def start(
        self, ctx: TenantContext | None = None, *, fencing: int = 1
    ) -> tuple[Box, TenantContext]:
        ctx = ctx or run_context()
        self.rows.scope(ctx)
        box = await self.service.start_box(ctx, spec(run_id=str(ctx.actor.id), fencing=fencing))
        return box, ctx

    def container(self, box: Box) -> dict:  # type: ignore[type-arg]
        (found,) = [
            c
            for c in self.daemon.containers.values()
            if c["Config"]["Labels"].get("org.openagenticframework.box") == box.id
        ]
        return found


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    built = Harness()
    try:
        yield built
    finally:
        await built.service.aclose()
        await built.api.aclose()


def claim(ctx: TenantContext) -> TenantContext:
    """The same run's credential for a later claim (a resumed worker's)."""
    return run_context(tenant_id=ctx.tenant_id, run_id=str(ctx.actor.id))


# --- the row is the record ---------------------------------------------------------------------


async def test_start_box_records_its_row_in_the_callers_tenant(harness: Harness) -> None:
    box, ctx = await harness.start()

    tenant, row, _ = harness.rows.table[box.id]
    assert tenant == ctx.tenant_id
    assert row.box == box and row.backend.ref == harness.container(box)["Id"]


async def test_get_box_after_a_restart_is_answered_from_the_row_with_the_daemon_gone(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()
    service = harness.restart()
    # The daemon cannot be reached at all: anything answered now came from the row.
    harness.daemon.reachable = False

    found = await service.get_box(ctx, box.id)

    assert found == box


async def test_without_the_row_a_restarted_service_cannot_answer_with_the_daemon_gone(
    harness: Harness,
) -> None:
    """Negative control for the test above: the same restart with the row dropped is not found,
    so that test passes because of the row and not because of anything the process remembered."""
    box, ctx = await harness.start()
    service = harness.restart()
    harness.daemon.reachable = False
    del harness.rows.table[box.id]

    with pytest.raises(Exception):  # noqa: B017 - not found, or the daemon unreachable
        await service.get_box(ctx, box.id)


async def test_after_a_restart_another_tenant_naming_the_run_is_refused(
    harness: Harness,
) -> None:
    """oaf-runner#67 review round 1: after a restart the row's tenant wall hides the box from
    tenant B, and nothing falls back to the daemon's labels, which carry no tenant -- even for a
    credential naming the box's own run."""
    box, ctx = await harness.start()
    service = harness.restart()
    other = run_context(run_id=str(ctx.actor.id))  # tenant B, the same run id
    harness.rows.scope(other)

    for call in (service.get_box(other, box.id), service.snapshot_workspace(other, box.id, 1)):
        with pytest.raises(ApiError) as refused:
            await call
        assert refused.value.code == "box.not_found"
    # Control: the owning tenant still finds it through its row.
    harness.rows.scope(ctx)
    assert (await service.get_box(ctx, box.id)).id == box.id


async def test_stop_box_succeeds_for_a_box_whose_container_the_daemon_no_longer_has(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()
    service = harness.restart()
    harness.daemon.containers.clear()  # a daemon reset: the container is gone, the row is not

    await service.stop_box(ctx, box.id, "succeeded")
    await service.stop_box(ctx, box.id, "succeeded")  # and again: idempotent

    assert harness.rows.status(box.id) == "gone"
    assert (await service.get_box(ctx, box.id)).status == "gone"


# --- attach_box (G17) ----------------------------------------------------------------------------


async def test_attach_box_returns_the_live_box_at_the_current_fencing_after_a_restart(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()
    service = harness.restart()

    attached = await service.attach_box(claim(ctx), box.run_id, 1)

    assert attached == box
    assert harness.rows.status(box.id) == "running"


async def test_attach_box_never_adopts_a_superseded_box_and_leaves_it_for_the_sweeper(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()

    attached = await harness.service.attach_box(claim(ctx), box.run_id, 2)

    assert attached is None
    assert harness.rows.status(box.id) == "stopping"
    assert harness.rows.table[box.id][1].exit_reason == "superseded"
    # Marked, not destroyed: teardown is the sweeper's (A87 leases stopping rows).
    assert harness.container(box)["State"]["Running"] is True


async def test_attach_box_refuses_a_box_the_backend_no_longer_runs(harness: Harness) -> None:
    box, ctx = await harness.start()
    harness.container(box)["State"]["Running"] = False

    attached = await harness.restart().attach_box(claim(ctx), box.run_id, 1)

    assert attached is None
    assert harness.rows.status(box.id) == "stopping"


async def test_attach_box_at_an_older_fencing_leaves_the_newer_box_alone(
    harness: Harness,
) -> None:
    box, ctx = await harness.start(fencing=3)

    attached = await harness.service.attach_box(claim(ctx), box.run_id, 2)

    assert attached is None
    assert harness.rows.status(box.id) == "running"


async def test_attach_box_cannot_reach_another_runs_box_of_the_same_tenant(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()
    other = run_context(tenant_id=ctx.tenant_id)  # run B of the same tenant

    with pytest.raises(ApiError) as refused:
        await harness.service.attach_box(other, box.run_id, 1)

    assert refused.value.code == "auth.forbidden"
    assert harness.rows.status(box.id) == "running"


async def test_attach_box_cannot_reach_another_tenants_box(harness: Harness) -> None:
    """A credential of tenant B naming run A's id: the wall hides A's row and the process holds
    no record of A (a restart), so the answer is None and A's box is untouched."""
    box, _ = await harness.start()
    service = harness.restart()
    intruder = run_context(run_id=box.run_id)  # another tenant, the same run id
    harness.rows.scope(intruder)

    attached = await service.attach_box(intruder, box.run_id, 1)

    assert attached is None
    assert harness.rows.table[box.id][1].box.status == "running"


async def test_attach_box_refuses_every_credential_but_run(harness: Harness) -> None:
    box, ctx = await harness.start()
    for kind in ("job", "session", "api_key"):
        other = TenantContext(
            tenant_id=ctx.tenant_id,
            actor=Actor(kind="run", id=box.run_id),
            credential=kind,  # type: ignore[arg-type]
            credential_hash="0" * 64,
            source="system",
            request_id=new_id("req"),
        )
        with pytest.raises(ApiError) as refused:
            await harness.service.attach_box(other, box.run_id, 1)
        assert refused.value.code == "auth.credential_kind_not_accepted", kind


# --- check_runner_labels -------------------------------------------------------------------------


def _caller(kind: str) -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential=kind,  # type: ignore[arg-type]
        credential_hash="0" * 64,
        source="ui",
        request_id=new_id("req"),
    )


async def test_check_runner_labels_reports_unserved_labels(harness: Harness) -> None:
    ctx = _caller("session")

    assert await harness.service.check_runner_labels(ctx, sorted(LABELS)) == []
    missing = await harness.service.check_runner_labels(
        ctx, ["linux", "gpu-h100-planted", "arm64", "gpu-h100-planted"]
    )
    assert missing == ["gpu-h100-planted", "arm64"]


async def test_check_runner_labels_takes_session_api_key_and_delegation_only(
    harness: Harness,
) -> None:
    for kind in ("session", "api_key", "delegation"):
        assert await harness.service.check_runner_labels(_caller(kind), ["linux"]) == []
    for kind in ("run", "job"):
        with pytest.raises(ApiError) as refused:
            await harness.service.check_runner_labels(_caller(kind), ["linux"])
        assert refused.value.code == "auth.credential_kind_not_accepted", kind


async def test_attach_box_is_refused_once_the_tenants_suspension_marked_the_row_stopping(
    harness: Harness,
) -> None:
    """The row is the state: A86 marked the box ``stopping`` while this process's cached record
    still says ``running`` and the container still runs. No restart, so the cache is live."""
    box, ctx = await harness.start()
    await harness.rows.suspend(ctx.tenant_id)
    assert harness.container(box)["State"]["Running"] is True

    attached = await harness.service.attach_box(claim(ctx), box.run_id, 1)

    assert attached is None
    assert harness.rows.status(box.id) == "stopping"
    assert harness.rows.table[box.id][1].exit_reason == "tenant_suspended"  # reason kept
