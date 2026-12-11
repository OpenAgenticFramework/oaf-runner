# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The workspace snapshot (oaf-runner#67, contract M10 *Workspace*) over the Docker backend and a
planted daemon, and the archive it stores.

The planted daemon models what the order turns on: ``pause`` freezes a box and an exec into a paused
box is refused (409), a capture container reads its box's workspace, and the restore's exec writer
unpacks into the new box. What only a real daemon can show -- that ``pause`` really stops writes,
that the capture container really reads a frozen tmpfs -- is ``tests/contract/
test_m10_snapshot_real.py``.
"""

import asyncio
import io
import tarfile
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from oaf_kernel.contracts.m10_runner import Limits, WorkspaceSnapshot
from oaf_kernel.contracts.m18_files import OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.time import utcnow

from oaf_runner.backends.docker import (
    _CAPTURE_SCRIPT,
    _WRITE_BATCH,
    CAPTURE_FILE,
    LABEL_RUN,
    RESTORE_FILE,
    WORKSPACE,
    DockerBackend,
)
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.workspace import EMPTY_ARCHIVE, canonical_archive, check_archive, digest_of
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    MemoryFiles,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

CAPTURE_IMAGE = "registry.example/oaf-capture@sha256:" + "ef" * 32
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=512)
WITH_WORKSPACE = Limits(cpu=1, memory_mb=1024, disk_mb=2048, run_time_s=3600, workspace_mb=64)


class Harness:
    def __init__(self, daemon: FakeDaemon, api: DockerApi, files: MemoryFiles) -> None:
        self.daemon = daemon
        self.api = api
        self.files = files
        self.claims: dict[str, int] = {}
        self.service = self.new_service()

    def new_service(self) -> BoxService:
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
            capture_image=CAPTURE_IMAGE,
        )

        async def claim_is_current(run_id: str, fencing: int) -> bool:
            return self.claims.get(run_id) == fencing

        return BoxService(
            backend,
            tokens=StubBrokerTokens(),
            allowed_images={AGENT_IMAGE},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=BoxStore(),
            broker=RecordingBrokerControl(),
            files=self.files,
            claim_check=claim_is_current,
        )

    async def start(self, *, tenant_id: str | None = None, limits: Limits = WITH_WORKSPACE):
        ctx = run_context(tenant_id=tenant_id)
        box = await self.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=limits))
        self.claims[box.run_id] = box.fencing
        return ctx, box

    async def resume(self, ctx, snapshot: WorkspaceSnapshot, fencing: int, run_id: str = ""):
        resumed = run_context(tenant_id=ctx.tenant_id, run_id=run_id or str(ctx.actor.id))
        wanted = spec(run_id=str(resumed.actor.id), fencing=fencing, limits=WITH_WORKSPACE)
        wanted = wanted.model_copy(update={"workspace_snapshot": snapshot})
        box = await self.service.start_box(resumed, wanted)
        self.claims[box.run_id] = box.fencing
        return resumed, box

    def ref(self, box_id: str) -> str:
        return next(r.backend.ref for r in self.service.store.all() if r.box.id == box_id)

    def paused(self, box_id: str) -> bool:
        return bool(self.daemon.containers[self.ref(box_id)]["State"].get("Paused"))

    def boxes(self) -> list[str]:
        return [c for c, v in self.daemon.containers.items() if LABEL_RUN in v["Config"]["Labels"]]


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    built = Harness(daemon, api, MemoryFiles())
    try:
        yield built
    finally:
        await built.service.aclose()
        await api.aclose()


def _files_of(archive: bytes) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as opened:
        for member in opened:
            handle = opened.extractfile(member)
            if member.isreg() and handle is not None:
                found[member.name] = handle.read()
    return found


# --- the snapshot ----------------------------------------------------------------------------


async def test_snapshot_quiesces_the_box_then_stores_the_workspace_as_a_file_of_the_run(
    harness: Harness,
) -> None:
    ctx, box = await harness.start()
    harness.daemon.workspaces[harness.ref(box.id)] = {"notes.txt": b"remember", "d/x": b"\x00\x01"}
    order: list[str] = []
    real_store = harness.files.store_file

    async def store(*args, **kwargs):  # type: ignore[no-untyped-def]
        order.append("paused" if harness.paused(box.id) else "running")
        return await real_store(*args, **kwargs)

    harness.files.store_file = store  # type: ignore[method-assign]

    snapshot = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert order == ["paused"], "the workspace was captured from a box that still took writes"
    ((tenant, file_id), (meta, body)) = next(iter(harness.files.stored.items()))
    assert (tenant, file_id) == (ctx.tenant_id, snapshot.file_id)
    assert meta.owner == OwnerRef(kind="run", id=box.run_id)
    assert meta.expires_at is None  # M10 sets none; the run's retain_until is M18's to apply
    assert snapshot.digest == digest_of(body)
    assert _files_of(body) == {"notes.txt": b"remember", "d/x": b"\x00\x01"}
    # The box stays quiesced and ``running`` until M9 stops it; nothing can exec into it.
    assert harness.paused(box.id)
    assert (await harness.service.get_box(ctx, box.id)).status == "running"
    with pytest.raises(Exception):  # noqa: B017 - the daemon's 409, whatever it is wrapped in
        await harness.api.exec_run(harness.ref(box.id), ["true"])
    # The capture container is gone, and it never counted as a box.
    assert all("oaf-capture" not in c["Name"] for c in harness.daemon.containers.values())


async def test_a_repeated_snapshot_of_a_quiesced_box_has_the_same_digest(harness: Harness) -> None:
    ctx, box = await harness.start()
    harness.daemon.workspaces[harness.ref(box.id)] = {"a": b"1", "b/c": b"2"}

    first = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    again = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert again.digest == first.digest and again.file_id != first.file_id


async def test_a_failed_store_resumes_the_box_it_quiesced(harness: Harness) -> None:
    ctx, box = await harness.start()
    harness.files.fail_store = True

    with pytest.raises(ApiError) as failed:
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert not harness.paused(box.id), "a failed store left the run frozen"
    assert await harness.service.attach_box(ctx, box.run_id, box.fencing) is not None


async def test_a_failed_capture_resumes_the_box_it_quiesced(harness: Harness) -> None:
    ctx, box = await harness.start()
    harness.daemon.capture_exit = 1

    with pytest.raises(ApiError) as failed:
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert not harness.paused(box.id)
    assert harness.files.stored == {}
    assert all("oaf-capture" not in c["Name"] for c in harness.daemon.containers.values())


async def test_a_failed_store_leaves_a_box_an_earlier_snapshot_quiesced_quiesced(
    harness: Harness,
) -> None:
    ctx, box = await harness.start()
    await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    harness.files.fail_store = True

    with pytest.raises(ApiError):
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert harness.paused(box.id), "M9 may already hold the first snapshot: the box must stay"


async def test_a_cancelled_snapshot_resumes_the_box(harness: Harness) -> None:
    ctx, box = await harness.start()
    entered = asyncio.Event()

    async def hang(*args, **kwargs):  # type: ignore[no-untyped-def]
        entered.set()
        await asyncio.sleep(3600)

    harness.files.store_file = hang  # type: ignore[method-assign]
    task = asyncio.create_task(harness.service.snapshot_workspace(ctx, box.id, box.fencing))
    await asyncio.wait_for(entered.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert not harness.paused(box.id)


async def test_snapshot_refusals_never_touch_the_box(harness: Harness) -> None:
    ctx, box = await harness.start()
    stopped_ctx, stopped = await harness.start(tenant_id=ctx.tenant_id)
    await harness.service.stop_box(stopped_ctx, stopped.id, "done")

    async def code(call) -> str:  # type: ignore[no-untyped-def]
        with pytest.raises(ApiError) as refused:
            await call
        return refused.value.code

    other_tenant = run_context(run_id=box.run_id)
    other_run = run_context(tenant_id=ctx.tenant_id)
    assert await code(harness.service.snapshot_workspace(other_tenant, box.id, 1)) == (
        "box.not_found"
    )
    assert await code(harness.service.snapshot_workspace(other_run, box.id, 1)) == "box.not_found"
    assert await code(harness.service.snapshot_workspace(stopped_ctx, stopped.id, 1)) == (
        "box.not_found"
    )
    assert await code(harness.service.snapshot_workspace(ctx, box.id, 2)) == "box.stale_fencing"
    harness.claims[box.run_id] = 2  # another worker claimed the run
    assert await code(harness.service.snapshot_workspace(ctx, box.id, 1)) == "box.stale_fencing"
    assert not harness.paused(box.id) and harness.files.stored == {}
    # Control: the same call under the current claim succeeds.
    harness.claims[box.run_id] = 1
    assert (await harness.service.snapshot_workspace(ctx, box.id, 1)).file_id


async def test_without_m18_a_snapshot_fails_before_the_box_is_quiesced(harness: Harness) -> None:
    ctx, box = await harness.start()
    harness.service.files = None

    with pytest.raises(ApiError) as failed:
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert not any(p.endswith("/pause") for p in harness.daemon.paths())


async def test_a_box_without_a_workspace_is_saved_as_an_empty_archive(harness: Harness) -> None:
    ctx, box = await harness.start(limits=Limits(cpu=1, memory_mb=512, disk_mb=512, run_time_s=60))

    snapshot = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert snapshot.digest == digest_of(EMPTY_ARCHIVE)
    assert not any("oaf-capture" in str(b) for b in harness.daemon.created("/containers/create"))


async def test_the_capture_container_has_less_than_the_box(harness: Harness) -> None:
    ctx, box = await harness.start()
    await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    (capture,) = [
        body
        for _method, path, query, body in harness.daemon.calls
        if path == "/containers/create" and query["name"][0].startswith("oaf-capture-")
    ]
    host = capture["HostConfig"]
    assert host["PidMode"] == f"container:{harness.ref(box.id)}"
    assert host["NetworkMode"] == "none" and capture["NetworkDisabled"] is True
    assert host["CapDrop"] == ["ALL"] and host["CapAdd"] == []
    assert host["SecurityOpt"] == ["no-new-privileges:true"] and host["Privileged"] is False
    assert host["Binds"] == [] and host["Mounts"] == []
    # The installation's capture image, never the box's, and ``tar`` as the entry point itself:
    # neither image's own ENTRYPOINT runs (review round 1).
    assert capture["User"] == "10001:10001" and capture["Image"] == CAPTURE_IMAGE
    assert capture["Entrypoint"] == ["sh"]
    assert capture["Cmd"] == ["-c", _CAPTURE_SCRIPT, "sh", f"/proc/1/root{WORKSPACE}", CAPTURE_FILE]
    assert LABEL_RUN not in capture["Labels"]


async def test_attach_box_never_returns_a_quiesced_box_and_leaves_its_row_running(
    harness: Harness,
) -> None:
    ctx, box = await harness.start()
    await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert await harness.service.attach_box(ctx, box.run_id, box.fencing) is None
    assert (await harness.service.get_box(ctx, box.id)).status == "running"


# --- the restore ------------------------------------------------------------------------------


async def test_a_resumed_box_starts_on_the_snapshot_read_from_m18_before_its_files(
    harness: Harness,
) -> None:
    ctx, box = await harness.start()
    harness.daemon.workspaces[harness.ref(box.id)] = {"notes.txt": b"from M18"}
    snapshot = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    await harness.service.stop_box(ctx, box.id, "paused")
    harness.service = harness.new_service()  # a restarted runner: nothing in memory
    reads = harness.files.reads

    _, fresh = await harness.resume(ctx, snapshot, box.fencing + 1)

    assert harness.files.reads == reads + 1
    assert harness.daemon.workspaces[harness.ref(fresh.id)] == {"notes.txt": b"from M18"}
    scripts = [
        cmd[2]
        for cid, cmd, _env in harness.daemon.execs.values()
        if cid == harness.ref(fresh.id) and cmd[:2] == ["sh", "-c"]
    ]
    unpack = next(i for i, s in enumerate(scripts) if s.startswith("tar -x"))
    spec_file = max(i for i, s in enumerate(scripts) if s == _WRITE_BATCH)
    assert unpack < spec_file, "the engine's files went in before the workspace was restored"
    assert all(cmd[4] == RESTORE_FILE for _c, cmd, _e in harness.daemon.execs.values() if
               cmd[:2] == ["sh", "-c"] and "OAF_TAR_0" in cmd[2])  # fmt: skip


async def test_a_restore_is_refused_with_nothing_made_unless_m18_holds_this_runs_live_file(
    harness: Harness,
) -> None:
    ctx, box = await harness.start()
    harness.daemon.workspaces[harness.ref(box.id)] = {"secret.txt": b"run one only"}
    snapshot = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    await harness.service.stop_box(ctx, box.id, "paused")
    before = harness.boxes()

    async def refused(call) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(ApiError) as raised:
            await call
        assert raised.value.code == "box.start_failed"
        assert harness.boxes() == before

    await refused(harness.resume(ctx, snapshot, 1, run_id=new_id("run")))  # another run
    await refused(harness.resume(run_context(), snapshot, 2, run_id=box.run_id))  # another tenant
    tampered = snapshot.model_copy(update={"digest": "sha256:" + "0" * 64})
    await refused(harness.resume(ctx, tampered, 2))
    harness.files.set_meta(ctx.tenant_id, snapshot.file_id, state="pending")
    await refused(harness.resume(ctx, snapshot, 2))
    harness.files.set_meta(ctx.tenant_id, snapshot.file_id, state="stored")
    harness.files.set_retain_until(ctx.tenant_id, box.run_id, utcnow() - timedelta(seconds=1))
    await refused(harness.resume(ctx, snapshot, 2))
    harness.service.files = None
    harness.files.set_retain_until(ctx.tenant_id, box.run_id, None)
    await refused(harness.resume(ctx, snapshot, 2))
    # Control: the same snapshot, M18 reachable and the file live, restores.
    harness.service.files = harness.files
    _, fresh = await harness.resume(ctx, snapshot, 2)
    assert harness.daemon.workspaces[harness.ref(fresh.id)] == {"secret.txt": b"run one only"}


async def test_a_restore_of_files_into_a_box_with_no_workspace_is_refused(harness: Harness) -> None:
    ctx, box = await harness.start()
    harness.daemon.workspaces[harness.ref(box.id)] = {"a": b"1"}
    snapshot = await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    await harness.service.stop_box(ctx, box.id, "paused")
    wanted = spec(run_id=box.run_id, fencing=2).model_copy(update={"workspace_snapshot": snapshot})

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, wanted)

    assert refused.value.code == "box.start_failed" and harness.boxes() == []


# --- the archive --------------------------------------------------------------------------------


def _tar(*members: tuple[tarfile.TarInfo, bytes | None]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for info, data in members:
            if data is not None:
                info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return out.getvalue()


def _member(name: str, kind: bytes = tarfile.REGTYPE, **attrs: object) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mtime = 1_700_000_000
    for key, value in attrs.items():
        setattr(info, key, value)
    return info


def test_the_canonical_archive_ignores_order_owners_and_the_root() -> None:
    a = _tar(
        (_member("./", tarfile.DIRTYPE), None),
        (_member("./b", uid=10001, uname="box"), b"2"),
        (_member("./a", mode=0o4755), b"1"),
    )
    b = _tar((_member("a", mode=0o755), b"1"), (_member("b", uid=0), b"2"))

    assert canonical_archive(a) == canonical_archive(b)
    with tarfile.open(fileobj=io.BytesIO(canonical_archive(a)), mode="r:") as opened:
        members = opened.getmembers()
    assert [m.name for m in members] == ["a", "b"]
    assert all(m.uid == 0 and m.uname == "" for m in members)
    assert members[0].mode == 0o755  # no set-id bit survives
    # Control: different bytes are a different archive.
    assert canonical_archive(_tar((_member("a"), b"X"), (_member("b"), b"2"))) != (
        canonical_archive(b)
    )


def test_the_canonical_archive_copies_hard_links() -> None:
    raw = _tar((_member("f"), b"data"), (_member("g", tarfile.LNKTYPE, linkname="f"), None))

    assert _files_of(canonical_archive(raw)) == {"f": b"data", "g": b"data"}


def test_the_canonical_archive_refuses_an_entry_it_does_not_keep() -> None:
    """Review round 2: a FIFO, a device or a socket fails the snapshot, never dropped silently."""
    for kind in (tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE):
        with pytest.raises(ValueError):
            canonical_archive(_tar((_member("f"), b"data"), (_member("odd", kind), None)))


def test_the_canonical_archive_refuses_a_path_outside_the_workspace() -> None:
    for name in ("../escape", "/etc/passwd", "a/../../b"):
        with pytest.raises(ValueError):
            canonical_archive(_tar((_member(name), b"x")))


def test_check_archive_admits_only_what_the_canonical_form_writes() -> None:
    good = canonical_archive(
        _tar(
            (_member("d", tarfile.DIRTYPE), None),
            (_member("d/f"), b"x"),
            (_member("d/l", tarfile.SYMTYPE, linkname="f"), None),
        )  # fmt: skip
    )
    assert check_archive(good) is True
    assert check_archive(EMPTY_ARCHIVE) is False

    for bad in (
        _tar((_member("./a"), b"x")),  # not canonical
        _tar((_member("../a"), b"x")),
        _tar((_member("/a"), b"x")),
        _tar((_member("dev", tarfile.CHRTYPE), None)),
        _tar((_member("l", tarfile.SYMTYPE, linkname="d"), None), (_member("l/x"), b"x")),
        _tar((_member("l", tarfile.SYMTYPE, linkname="/run/oaf"), None)),
        _tar((_member("d/l", tarfile.SYMTYPE, linkname="../../run/oaf"), None)),
        b"not a tar at all" * 64,
    ):
        with pytest.raises(ValueError):
            check_archive(bad)


def test_the_capture_refuses_a_link_out_of_the_workspace() -> None:
    """Review round 1: a link whose target is absolute or climbs above the root, and a hard link
    to something the archive does not hold, are refused at capture, so no snapshot is stored that
    a restore would refuse."""
    for raw in (
        _tar((_member("l", tarfile.SYMTYPE, linkname="/run/oaf"), None)),
        _tar((_member("d/l", tarfile.SYMTYPE, linkname="../../etc"), None)),
        _tar((_member("g", tarfile.LNKTYPE, linkname="../outside"), None)),
        _tar((_member("g", tarfile.LNKTYPE, linkname="missing"), None)),
    ):
        with pytest.raises(ValueError):
            canonical_archive(raw)
    # Control: a link that stays inside is kept.
    inside = _tar((_member("d/f"), b"1"), (_member("d/l", tarfile.SYMTYPE, linkname="f"), None))
    with tarfile.open(fileobj=io.BytesIO(canonical_archive(inside)), mode="r:") as opened:
        assert opened.getmember("d/l").linkname == "f"


def test_a_chain_of_links_that_climbs_out_together_is_refused() -> None:
    """Review round 2: ``d/a -> ..`` and ``d/l -> a/../..`` each normalise inside the root alone,
    and together reach above it. Any ``..`` in a link's target is refused (the ruling: no link
    resolution, a target may only descend), at capture and at restore."""
    chain = _tar(
        (_member("d", tarfile.DIRTYPE), None),
        (_member("d/a", tarfile.SYMTYPE, linkname=".."), None),
        (_member("d/l", tarfile.SYMTYPE, linkname="a/../.."), None),
    )
    with pytest.raises(ValueError):
        canonical_archive(chain)
    with pytest.raises(ValueError):
        check_archive(chain)
    for target in ("..", "a/../b", "x/.."):
        with pytest.raises(ValueError):
            check_archive(_tar((_member("d/a", tarfile.SYMTYPE, linkname=target), None)))


async def test_a_snapshot_of_a_workspace_with_a_link_out_of_it_fails_and_resumes_the_box(
    harness: Harness,
) -> None:
    import httpx

    ctx, box = await harness.start()

    def with_link(container_id: str, path: str) -> httpx.Response:
        inner = _tar((_member("./l", tarfile.SYMTYPE, linkname="/run/oaf"), None))
        return httpx.Response(200, content=_tar((_member(path.rsplit("/", 1)[-1]), inner)))

    harness.daemon._capture = with_link  # type: ignore[method-assign]  # noqa: SLF001

    with pytest.raises(ApiError) as failed:
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert not harness.paused(box.id) and harness.files.stored == {}


async def test_three_concurrent_snapshots_of_one_box_never_overlap(harness: Harness) -> None:
    """Review round 1: the per-box lock lives as long as the box. A lock dropped when its holder
    finished, while a second call still waited on it, let a third arrival make a new lock and run
    beside the second."""
    ctx, box = await harness.start()
    real_store = harness.files.store_file
    running = 0
    most = 0
    entered = [asyncio.Event() for _ in range(3)]
    release = [asyncio.Event() for _ in range(3)]
    calls = 0

    async def store(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal running, most, calls
        index = calls
        calls += 1
        running += 1
        most = max(most, running)
        entered[index].set()
        try:
            await release[index].wait()
            return await real_store(*args, **kwargs)
        finally:
            running -= 1

    harness.files.store_file = store  # type: ignore[method-assign]
    snap = harness.service.snapshot_workspace
    first = asyncio.create_task(snap(ctx, box.id, box.fencing))
    await asyncio.wait_for(entered[0].wait(), 5)
    second = asyncio.create_task(snap(ctx, box.id, box.fencing))
    await asyncio.sleep(0.05)  # the second is waiting on the lock
    release[0].set()
    await first
    await asyncio.wait_for(entered[1].wait(), 5)  # the second holds the lock now
    third = asyncio.create_task(snap(ctx, box.id, box.fencing))
    await asyncio.sleep(0.05)
    release[1].set()
    release[2].set()
    results = await asyncio.gather(second, third)

    assert most == 1, "two snapshots of one box ran at once"
    assert len({r.digest for r in results}) == 1


@pytest.mark.parametrize("failure", ["cancelled", "lost_answer"])
async def test_a_pause_that_fails_after_freezing_the_box_is_undone(
    harness: Harness, failure: str
) -> None:
    """Review round 1: a pause request cancelled or whose answer is lost may still have frozen the
    box. The snapshot asks the daemon and resumes it."""
    import httpx

    ctx, box = await harness.start()
    real_pause = harness.api.pause_container

    async def pause_then_fail(container_id: str) -> None:
        await real_pause(container_id)  # the daemon froze it ...
        if failure == "cancelled":
            raise asyncio.CancelledError  # ... and the caller was cancelled before the answer
        raise httpx.ReadError("connection lost")  # ... or the answer never arrived

    harness.api.pause_container = pause_then_fail  # type: ignore[method-assign]

    if failure == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
    else:
        with pytest.raises(ApiError) as failed:
            await harness.service.snapshot_workspace(ctx, box.id, box.fencing)
        assert failed.value.code == "box.snapshot_failed"

    assert not harness.paused(box.id), "the box was left frozen"
    assert harness.files.stored == {}


async def test_a_snapshot_waiting_on_the_lock_is_refused_when_the_claim_moves_on(
    harness: Harness,
) -> None:
    """Review round 2: the claim is asked again once the lock is held. A call that waited while
    another snapshot ran must not freeze a box whose run another worker has claimed since."""
    ctx, box = await harness.start()
    real_store = harness.files.store_file
    entered = asyncio.Event()
    release = asyncio.Event()

    async def store(*args, **kwargs):  # type: ignore[no-untyped-def]
        entered.set()
        await release.wait()
        return await real_store(*args, **kwargs)

    harness.files.store_file = store  # type: ignore[method-assign]
    first = asyncio.create_task(harness.service.snapshot_workspace(ctx, box.id, box.fencing))
    await asyncio.wait_for(entered.wait(), 5)
    second = asyncio.create_task(harness.service.snapshot_workspace(ctx, box.id, box.fencing))
    await asyncio.sleep(0.05)  # checked once already, now waiting on the lock
    harness.claims[box.run_id] = box.fencing + 1  # another worker claims the run
    release.set()
    await first

    with pytest.raises(ApiError) as refused:
        await second
    assert refused.value.code == "box.stale_fencing"
    assert len(harness.files.stored) == 1  # only the first snapshot was stored


async def test_a_capture_container_whose_create_answer_is_lost_is_removed_by_name(
    harness: Harness,
) -> None:
    """Review round 2: the capture container is named before its create, so a create the daemon
    carried out but whose answer never came back is still removed."""
    import httpx

    ctx, box = await harness.start()
    real_create = harness.api.create_container

    async def create_then_lose(name: str, body: dict) -> str:  # type: ignore[type-arg]
        container_id = await real_create(name, body)
        if name.startswith("oaf-capture-"):
            raise httpx.ReadTimeout("no answer")
        return container_id

    harness.api.create_container = create_then_lose  # type: ignore[method-assign]

    with pytest.raises(ApiError) as failed:
        await harness.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert all("oaf-capture" not in c["Name"] for c in harness.daemon.containers.values())
    assert any(
        method == "DELETE" and path.startswith("/containers/oaf-capture-")
        for method, path, _q, _b in harness.daemon.calls
    )
    assert not harness.paused(box.id)


async def test_the_sweeper_removes_leftover_capture_containers_only(harness: Harness) -> None:
    """Review round 2: a capture container a dead runner left is removed by its role label once
    older than ``CAPTURE_LEFTOVER_S``; a fresh one (a capture in progress) is kept."""
    from oaf_runner.backends.docker import (
        CAPTURE_LEFTOVER_S,
        LABEL_INSTALL,
        LABEL_MANAGED,
        LABEL_ROLE,
        LABEL_RUNNER,
        MANAGED_BY,
        ROLE_WORKSPACE_CAPTURE,
    )
    from oaf_runner.sweeper import BoxSweeper

    labels = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: harness.service.backend.runner_id,  # type: ignore[attr-defined]
        LABEL_INSTALL: TEST_INSTALL,
        LABEL_ROLE: ROLE_WORKSPACE_CAPTURE,
    }
    old = harness.daemon.plant_container("oaf-capture-old", labels, running=False)
    fresh = harness.daemon.plant_container("oaf-capture-fresh", labels, running=False)
    now = int(utcnow().timestamp())
    harness.daemon.containers[old]["Created"] = now - int(CAPTURE_LEFTOVER_S) - 60
    harness.daemon.containers[fresh]["Created"] = now
    foreign = harness.daemon.plant_container(
        "oaf-capture-foreign", {**labels, LABEL_INSTALL: "another-installation"}, running=False
    )
    harness.daemon.containers[foreign]["Created"] = now - int(CAPTURE_LEFTOVER_S) - 60

    class Current:
        async def claim_is_current(self, run_id: str, fencing: int) -> bool:
            return True

    await BoxSweeper(harness.service.backend, Current()).sweep_once()  # type: ignore[arg-type]

    assert old not in harness.daemon.containers
    assert fresh in harness.daemon.containers and foreign in harness.daemon.containers
