# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kernel's workspace snapshot names (``M10RunnerSuite``, oaf-kernel#175) on a **real** Docker
daemon (oaf-runner#67).

**Docker-marked and deselected by default**, like ``test_m10_real.py``; the ``box-tests`` job
selects them on purpose and fails on a skip or a short collection:

```
uv run pytest tests/contract/test_m10_snapshot_real.py -m docker -v
```

Each name below runs the suite's own method against :class:`SnapshotHarness`: the real
``BoxService`` and ``DockerBackend`` on BusyBox boxes with a ``/w`` workspace, M18 as the in-memory
``MemoryFiles`` (the kernel fake harness's behaviour: the only module here that is not real), and
M9's claims held by the harness. ``TestM10SnapshotRealOverM18`` runs the same names with M18
reached as production reaches it: the production client over the kernel's ``FakeFilesInternal``
and the fake's content routes (oaf-kernel#181). The rest of ``M10RunnerSuite`` is not run here:
this file is the snapshot's, and ``test_the_names_are_exactly_the_suites_snapshot_names`` pins
the list, so a snapshot name the kernel adds later fails here until it runs.

The harness's ``write_workspace`` and ``read_workspace`` go through ``exec`` into the box, never
through the capture this repository's snapshot uses, so the instrument is not the thing measured.
A write into a paused box is refused by the daemon (409): that is the "refused where it is made"
the quiesce test asserts, measured, not modelled.
"""

import asyncio
import base64
import io
import os
import secrets
import tarfile
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import Box, Limits, WorkspaceSnapshot
from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import M10RunnerSuite
from oaf_kernel.time import utcnow

from oaf_runner.backends.docker import (
    LABEL_INSTALL,
    LABEL_RUNNER,
    MANAGED_LABEL,
    WORKSPACE,
    DockerBackend,
)
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService, NullBrokerControl
from oaf_runner.boxes.store import BoxStore
from tests.boxes.doubles import MemoryFiles, StubBrokerTokens, run_context, spec
from tests.m18_fake import FakeM18

pytestmark = pytest.mark.docker

PROBE_IMAGE = os.environ.get("OAF_TEST_BOX_IMAGE", "busybox:1.36")
# An image whose ENTRYPOINT writes into the box's workspace when it is not the box's own first
# process -- that is, when it runs in a capture container in the box's PID namespace. Built by the
# box-tests job (``.github/workflows/test.yml``; the same two lines build it on a dev host).
HOSTILE_IMAGE = os.environ.get("OAF_TEST_HOSTILE_IMAGE", "oaf-probe-entrypoint:local")
# A pool of its own, apart from test_m10_real.py's, so the two files never compete for subnets.
TEST_POOL = os.environ.get("OAF_TEST_SNAPSHOT_SUBNET_POOL", "172.31.224.0/20")
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=64)
LIMITS = Limits(cpu=1, memory_mb=256, disk_mb=64, run_time_s=3600, workspace_mb=16)
# This run's own runner and installation ids: nothing another stack made is touched.
RUNNER_ID = f"oaf-probe-snap-{secrets.token_hex(4)}"
INSTALL_ID = f"oaf-probe-snap-install-{secrets.token_hex(4)}"
OWNED = [MANAGED_LABEL, f"{LABEL_RUNNER}={RUNNER_ID}", f"{LABEL_INSTALL}={INSTALL_ID}"]

NAMES = (
    "test_workspace_snapshot_is_a_file_of_the_run_restored_in_a_fresh_box",
    "test_workspace_snapshot_refused_for_another_tenant_a_stopped_box_or_a_stale_claim",
    "test_workspace_snapshot_of_another_run_or_digest_is_not_restored",
    "test_workspace_snapshot_quiesces_the_box_so_no_later_write_is_lost",
    "test_failed_snapshot_store_resumes_the_box",
    "test_workspace_snapshot_expires_with_its_run",
    "test_workspace_restore_reads_m18_every_time",
)


def docker_host() -> str:
    return os.environ.get("OAF_TEST_DOCKER_HOST", "unix:///var/run/docker.sock")


@pytest.fixture(scope="module", autouse=True)
def daemon_is_there() -> None:
    """Fail, do not skip: a file selected with ``-m docker`` was selected on purpose."""

    async def ping() -> bool:
        api = DockerApi(docker_host())
        try:
            return await api.ping()
        finally:
            await api.aclose()

    assert asyncio.run(ping()), f"no Docker daemon at {docker_host()}"


class SnapshotHarness:
    """The ``M10Harness`` steps the snapshot names drive, on a real daemon."""

    kind = "real"
    image = PROBE_IMAGE
    maximum_limits = MAXIMUM
    served_labels = frozenset({"linux", "docker"})

    def __init__(
        self, api: DockerApi, image: str = PROBE_IMAGE, capture_image: str = PROBE_IMAGE
    ) -> None:
        self.api = api
        self.image = image
        self.files = MemoryFiles()
        self._claims: dict[str, int] = {}
        self._tenants: dict[str, str] = {}
        self._backend = DockerBackend(
            api,
            runner_id=RUNNER_ID,
            install_id=INSTALL_ID,
            subnet_pool=TEST_POOL,
            subnet_prefix=28,
            broker_container="",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user="10001:10001",
            pids_limit=64,
            box_command=["sleep", "900"],
            capture_image=capture_image,
        )
        self._boxes = self._service()

    def _service(self) -> BoxService:
        async def claim_is_current(run_id: str, fencing: int) -> bool:
            return self._claims.get(run_id) == fencing

        return BoxService(
            self._backend,
            tokens=StubBrokerTokens(),
            allowed_images={self.image},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=BoxStore(),
            broker=NullBrokerControl(),
            files=self.files,
            claim_check=claim_is_current,
        )

    @property
    def backend(self) -> DockerBackend:
        return self._backend

    @property
    def boxes(self) -> BoxService:
        return self._boxes

    def _tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    async def run_context(self, box: Box | str, tenant: str = "A") -> TenantContext:
        run_id = box.run_id if isinstance(box, Box) else box
        return run_context(tenant_id=self._tenant(tenant), run_id=run_id)

    def spec(self, *, run_id: str | None = None, fencing: int = 1, limits: Limits | None = None):  # type: ignore[no-untyped-def]
        return spec(
            run_id=run_id or new_id("run"),
            fencing=fencing,
            image=self.image,
            limits=limits or LIMITS,
            with_engine=False,
        )

    async def start_box(
        self,
        tenant: str = "A",
        *,
        run_id: str | None = None,
        fencing: int = 1,
        limits: Limits | None = None,
    ) -> Box:
        wanted = self.spec(run_id=run_id, fencing=fencing, limits=limits)
        box = await self._boxes.start_box(await self.run_context(wanted.run_id, tenant), wanted)
        self._claims[box.run_id] = box.fencing
        return box

    async def supersede_claim(self, box: Box) -> None:
        self._claims[box.run_id] = box.fencing + 1

    def _ref(self, box: Box) -> str:
        record = next((r for r in self._boxes.store.all() if r.box.id == box.id), None)
        assert record is not None, "a box this harness did not start"
        return record.backend.ref

    async def write_workspace(self, box: Box, files: Mapping[str, bytes]) -> bool:
        """Each file through an exec, as the run's own process would write it. A paused box
        refuses the exec (409): False, and nothing was written."""
        ref = self._ref(box)
        for path, data in files.items():
            script = 'mkdir -p "$(dirname "$1")" && printf %s "$OAF_B64" | base64 -d > "$1"'
            env = {"OAF_B64": base64.b64encode(data).decode()}
            try:
                code, _ = await self.api.exec_run(
                    ref, ["sh", "-c", script, "sh", f"{WORKSPACE}/{path}"], env
                )
            except DockerError:
                return False
            if code != 0:
                return False
        return True

    async def read_workspace(self, box: Box) -> dict[str, bytes]:
        ref = self._ref(box)
        code, listed = await self.api.exec_run(
            ref, ["sh", "-c", f"cd {WORKSPACE} && find . -type f"]
        )
        assert code == 0, "the box's workspace could not be listed"
        found: dict[str, bytes] = {}
        for line in listed.decode().splitlines():
            path = line.strip().removeprefix("./")
            if not path:
                continue
            code, encoded = await self.api.exec_run(ref, ["base64", f"{WORKSPACE}/{path}"])
            assert code == 0, f"{path} could not be read"
            found[path] = base64.b64decode(encoded)
        return found

    async def start_box_from_snapshot(
        self, snapshot: WorkspaceSnapshot, run_id: str, fencing: int, tenant: str = "A"
    ) -> Box:
        wanted = self.spec(run_id=run_id, fencing=fencing).model_copy(
            update={"workspace_snapshot": snapshot}
        )
        box = await self._boxes.start_box(await self.run_context(run_id, tenant), wanted)
        self._claims[box.run_id] = box.fencing
        return box

    async def snapshot_owner(self, file_id: str, tenant: str = "A") -> OwnerRef:
        return (await self.snapshot_meta(file_id, tenant)).owner

    async def restart_runner(self) -> None:
        await self._boxes.aclose()
        self._boxes = self._service()

    async def delete_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        del self.files.stored[(self._tenant(tenant), file_id)]

    async def expire_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        meta = await self.snapshot_meta(file_id, tenant)
        past = utcnow() - timedelta(seconds=1)
        self.files.set_retain_until(self._tenant(tenant), meta.owner.id, past)

    async def set_run_retain_until(self, run_id: str, at: datetime, tenant: str = "A") -> None:
        self.files.set_retain_until(self._tenant(tenant), run_id, at)

    async def snapshot_meta(self, file_id: str, tenant: str = "A") -> FileMeta:
        meta: FileMeta = self.files.stored[(self._tenant(tenant), file_id)][0]
        return meta

    async def fail_next_snapshot_store(self) -> None:
        self.files.fail_store = True

    async def cleanup(self) -> None:
        await self._boxes.aclose()
        for box in await self._backend.list_boxes():
            await self._backend.destroy_box(box)
        # Capture containers carry these labels too; the code removes each, this is the net.
        for container in await self.api.list_containers(OWNED):
            await self.api.remove_container(str(container["Id"]))
        for network in await self.api.list_networks(OWNED):
            await self.api.remove_network(str(network["Id"]))


@pytest.fixture
async def harness() -> AsyncIterator[SnapshotHarness]:
    api = DockerApi(docker_host())
    built = SnapshotHarness(api)
    try:
        yield built
    finally:
        await built.cleanup()
        await api.aclose()


def _delegate(name: str) -> Callable[..., Any]:
    async def run(self: object, harness: SnapshotHarness) -> None:
        await getattr(M10RunnerSuite, name)(M10RunnerSuite(), harness)

    run.__name__ = name
    return run


class TestM10SnapshotReal:
    """The suite's snapshot names, each run by the suite's own code on a real daemon."""


for _name in NAMES:
    setattr(TestM10SnapshotReal, _name, _delegate(_name))


class M18SnapshotHarness(SnapshotHarness):
    """The same harness with M18 reached the way production reaches it (oaf-kernel#181): the
    production ``M18SnapshotFiles`` over the kernel's ``FakeFilesInternal`` and the fake's link
    redemption behind M18's content routes (``tests.m18_fake``). Only M18 is a fake; the upload and
    the download are this repository's own requests.

    Each run a box is started for is a run the fake knows in that tenant (M18 refuses a file for a
    run it cannot find). The harness reads and expires files the way M9 and an operator would,
    through a session of the tenant, and a failed store is a ``PUT`` M18 answers ``503``."""

    def __init__(self, api: DockerApi) -> None:
        self.m18 = FakeM18()
        super().__init__(api)
        self.files = self.m18.client  # type: ignore[assignment]
        self._boxes = self._service()

    async def start_box(
        self,
        tenant: str = "A",
        *,
        run_id: str | None = None,
        fencing: int = 1,
        limits: Limits | None = None,
    ) -> Box:
        run_id = run_id or self.m18.add_run(self._tenant(tenant))
        return await super().start_box(tenant, run_id=run_id, fencing=fencing, limits=limits)

    async def delete_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        await self.m18.fake.delete_file(self.m18.session(self._tenant(tenant)), file_id)

    async def expire_snapshot_file(self, file_id: str, tenant: str = "A") -> None:
        meta = await self.snapshot_meta(file_id, tenant)
        await self.set_run_retain_until(meta.owner.id, utcnow() - timedelta(seconds=1), tenant)

    async def set_run_retain_until(self, run_id: str, at: datetime, tenant: str = "A") -> None:
        session = self.m18.session(self._tenant(tenant))
        await self.m18.fake.set_owner_expiry(session, OwnerRef(kind="run", id=run_id), at)

    async def snapshot_meta(self, file_id: str, tenant: str = "A") -> FileMeta:
        return await self.m18.fake.get_file(self.m18.session(self._tenant(tenant)), file_id)

    async def fail_next_snapshot_store(self) -> None:
        self.m18.next_answer.append(503)

    async def cleanup(self) -> None:
        await super().cleanup()
        await self.m18.client.aclose()


@pytest.fixture
async def m18_harness() -> AsyncIterator[M18SnapshotHarness]:
    api = DockerApi(docker_host())
    built = M18SnapshotHarness(api)
    try:
        yield built
    finally:
        await built.cleanup()
        await api.aclose()


def _delegate_m18(name: str) -> Callable[..., Any]:
    async def run(self: object, m18_harness: M18SnapshotHarness) -> None:
        await getattr(M10RunnerSuite, name)(M10RunnerSuite(), m18_harness)
        # Every store and every restore crossed the content routes: never an in-memory M18.
        assert {r.method for r in m18_harness.m18.requests} <= {"PUT", "GET"}
        assert m18_harness.m18.requests, "no request reached M18's content routes"

    run.__name__ = name
    return run


class TestM10SnapshotRealOverM18:
    """The suite's snapshot names again, with M18 behind ``FilesInternalV1`` and its links."""


for _name in NAMES:
    setattr(TestM10SnapshotRealOverM18, _name, _delegate_m18(_name))


def test_the_names_are_exactly_the_suites_snapshot_names() -> None:
    written = {
        n
        for n in dir(M10RunnerSuite)
        if n.startswith("test_") and ("snapshot" in n or "restore" in n)
    }
    assert written == set(NAMES)


async def test_the_capture_runs_no_entrypoint_and_writes_nothing_into_the_workspace() -> None:
    """Review round 1 of oaf-runner#68: the capture container's entry point is ``tar`` itself, so
    an image whose ENTRYPOINT writes into ``/w`` -- here both the box's and the capture's, the
    worst case -- changes nothing: the snapshot holds exactly what the run wrote, and so does the
    box once it is unpaused."""
    api = DockerApi(docker_host())
    # A missing image fails the start below (the daemon does not pull): a failure, never a skip.
    harness = SnapshotHarness(api, image=HOSTILE_IMAGE, capture_image=HOSTILE_IMAGE)
    try:
        box = await harness.start_box("A")
        ctx = await harness.run_context(box, "A")
        assert await harness.write_workspace(box, {"a.txt": b"mine"}) is True

        snapshot = await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)

        stored = harness.files.stored[(ctx.tenant_id, snapshot.file_id)][1]
        with tarfile.open(fileobj=io.BytesIO(stored), mode="r:") as archive:
            files = sorted(m.name for m in archive.getmembers() if m.isreg())
        assert files == ["a.txt"]
        await api.unpause_container(harness._ref(box))  # noqa: SLF001 - to look inside again
        assert await harness.read_workspace(box) == {"a.txt": b"mine"}
    finally:
        await harness.cleanup()
        await api.aclose()


async def test_a_workspace_holding_a_fifo_fails_its_snapshot_and_keeps_running(
    harness: SnapshotHarness,
) -> None:
    """Review round 2 of oaf-runner#68: an entry the archive does not keep fails the snapshot
    rather than being dropped (``tar`` itself skips a socket with only a warning). The box is
    resumed and takes writes again."""
    box = await harness.start_box("A")
    ctx = await harness.run_context(box, "A")
    assert await harness.write_workspace(box, {"a.txt": b"mine"}) is True
    code, _ = await harness.api.exec_run(harness._ref(box), ["mkfifo", f"{WORKSPACE}/pipe"])  # noqa: SLF001
    assert code == 0, "the probe could not make a FIFO"

    with pytest.raises(ApiError) as failed:
        await harness.boxes.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert harness.files.stored == {}
    assert await harness.write_workspace(box, {"b.txt": b"still running"}) is True
