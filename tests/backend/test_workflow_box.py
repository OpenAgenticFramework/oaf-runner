# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two-container workflow box (P4-4d; ADR 0004 points 2-3, 5) over the fake Docker daemon.

These read the bodies the backend sends the daemon and the files it writes, so they prove what the
runner **asks** for. What the kernel does with it -- that ``NetworkMode: none`` really leaves no
network, that ``PidsLimit`` really stops a fork bomb, that the code container cannot read the
executor's token -- is ``tests/contract/test_workflow_box_real.py`` on a real daemon with the real
workflow image.
"""

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import pytest
from oaf_kernel.contracts.m10_runner import Limits, ResolvedBoxSpec, RouteBinding
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.backends.docker import LABEL_ROLE, LABEL_RUN, DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.backends.docker_workflow import (
    CODE_PIDS_LIMIT,
    LABEL_PAIR,
    ROLE_WORKFLOW_CODE,
    WorkflowShares,
)
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.packages.mounts import PACKAGES_DIR, TRUST_DIR, BoxPackages, MountedPackage
from oaf_runner.sweeper import BoxSweeper
from tests.boxes.doubles import (
    TEST_INSTALL,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

WORKFLOW_IMAGE = "ghcr.io/openagenticframework/oaf-workflow@sha256:" + "cd" * 32
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=2048)
LIMITS = Limits(cpu=2, memory_mb=2048, disk_mb=1024, run_time_s=600)
BROKER_TOKEN = "brk_planted_" + "5" * 24
RUN_TOKEN = "planted-run-token-" + "7" * 16


class Claims:
    def __init__(self) -> None:
        self.current: set[tuple[str, int]] = set()

    async def claim_is_current(self, run_id: str, fencing: int) -> bool:
        return (run_id, fencing) in self.current


@dataclass
class Harness:
    daemon: FakeDaemon
    tokens: StubBrokerTokens
    backend: DockerBackend
    service: BoxService
    broker: RecordingBrokerControl
    claims: Claims
    sweeper: BoxSweeper

    def by_role(self, role: str | None) -> list[dict[str, Any]]:
        return [
            c
            for c in self.daemon.containers.values()
            if (c["Config"]["Labels"] or {}).get(LABEL_ROLE) == role
        ]

    def executor(self) -> dict[str, Any]:
        (found,) = self.by_role(None)
        return found

    def code(self) -> dict[str, Any]:
        (found,) = self.by_role(ROLE_WORKFLOW_CODE)
        return found

    def files_of(self, container: dict[str, Any]) -> dict[str, Any]:
        """The files the runner published into one container's ``/run/oaf``, by name, in order."""
        for cid, where, files in self.daemon.archives:
            if cid == container["Id"] and where == "/run/oaf":
                return {f.name: f for f in files}
        return {}

    async def start(self, **kwargs: object) -> Any:
        run_id = new_id("run")
        ctx = run_context(run_id=run_id)
        kwargs.setdefault("limits", LIMITS)
        box = await self.service.start_box(
            ctx,
            spec(
                run_id=run_id,
                kind="workflow",
                image=WORKFLOW_IMAGE,
                with_engine=False,
                **kwargs,  # type: ignore[arg-type]
            ),
        )
        self.claims.current.add((run_id, 1))
        return box, ctx


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    backend = DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        install_id=TEST_INSTALL,
    )
    tokens = StubBrokerTokens()
    broker = RecordingBrokerControl()
    store = BoxStore()
    service = BoxService(
        backend,
        tokens=tokens,
        allowed_images={WORKFLOW_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=store,
        broker=broker,
    )
    claims = Claims()

    def box_id_of(ref: str) -> str | None:
        record = store.by_ref(ref)
        return record.box.id if record is not None else None

    sweeper = BoxSweeper(
        backend,
        claims,
        busy=service.starting_runs,
        box_id_of=box_id_of,
        on_swept=service.forget_swept,
        interval_s=0.01,
    )
    try:
        yield Harness(daemon, tokens, backend, service, broker, claims, sweeper)
    finally:
        await api.aclose()


# --- the shape ---------------------------------------------------------------------------------


async def test_workflow_box_code_container_has_no_tokens_and_no_network(harness: Harness) -> None:
    """Two containers on one scratch volume: the executor (10001) on the run's network with the
    broker token and the run token; the code container (10002) with no network, an empty
    environment, no token file, the PID bound and the same hardening."""
    box, _ = await harness.start()
    executor, code = harness.executor(), harness.code()
    broker_token = harness.tokens.issued[box.run_id]

    host = code["HostConfig"]
    assert code["Config"]["User"] == "10002:10002"
    assert host["NetworkMode"] == "none"
    assert code["NetworkSettings"]["Networks"] == {"none": {"IPAddress": ""}}
    assert code["Config"]["Env"] == []
    assert host["PidsLimit"] == CODE_PIDS_LIMIT
    assert host["CapDrop"] == ["ALL"] and host["CapAdd"] == []
    assert host["SecurityOpt"] == ["no-new-privileges:true"]
    assert host["ReadonlyRootfs"] is True and host["Privileged"] is False
    assert host["Binds"] == [] and host["VolumesFrom"] == [] and host["Devices"] == []
    assert set(host["Tmpfs"]) == {"/run/oaf", "/tmp"}, "no workspace, no package mounts"
    (create,) = [
        b for b in harness.daemon.created("/containers/create") if b["User"] == "10002:10002"
    ]
    assert create["NetworkDisabled"] is True
    assert create["NetworkingConfig"] == {"EndpointsConfig": {}}
    # Docker merges the image's ENV whatever ``Env`` says: the entry point clears it.
    assert create["Entrypoint"] == ["/usr/bin/env", "-i", "/opt/oaf/venv/bin/oaf-coderunner"]
    assert create["Cmd"] == []
    code_files = harness.files_of(code)
    assert list(code_files) == ["channel_secret"], "the code container gets no token file"

    assert executor["Config"]["User"] == "10001:10001"
    assert executor["HostConfig"]["NetworkMode"].startswith("oaf-run-")
    assert f"OAF_BROKER_TOKEN={broker_token}" in executor["Config"]["Env"]
    assert executor["HostConfig"]["PidsLimit"] == 256
    files = harness.files_of(executor)
    assert files["run_token"].content == RUN_TOKEN.encode()

    # Neither token anywhere in the code container's record.
    shown = json.dumps(code)
    assert broker_token not in shown and RUN_TOKEN not in shown

    # One scratch volume, the only mount of each, a bounded tmpfs owned code:executor-group.
    (volume,) = harness.daemon.volumes.values()
    for container in (executor, code):
        assert container["Mounts"] == [
            {"Type": "volume", "Name": volume["Name"], "Destination": "/scratch"}
        ]
    assert volume["Options"]["type"] == "tmpfs"
    options = volume["Options"]["o"].split(",")
    assert {"uid=10002", "gid=10001", "mode=0750", "noexec", "nosuid", "nodev"} <= set(options)
    assert "size=512m" in options


async def test_each_container_gets_its_own_random_channel_secret_file(harness: Harness) -> None:
    """The same per-box secret in each container's own ``/run/oaf/channel_secret``, ``0400``,
    owned by that container's user; in the executor before the run token; never in an environment,
    an argument, a label or a create body. A second box gets a different one."""
    await harness.start()
    executor, code = harness.executor(), harness.code()
    mine, theirs = harness.files_of(executor), harness.files_of(code)
    secret = mine["channel_secret"].content
    assert theirs["channel_secret"].content == secret
    assert len(secret) == 64 and int(secret, 16) >= 0
    assert (mine["channel_secret"].mode, mine["channel_secret"].uid) == (0o400, 10001)
    assert (theirs["channel_secret"].mode, theirs["channel_secret"].uid) == (0o400, 10002)
    assert list(mine).index("channel_secret") < list(mine).index("run_token")
    # Only on the exec writer's stdin: never in a call's body (env, cmd, labels, create bodies).
    for _, _, _, body in harness.daemon.calls:
        assert secret.decode() not in json.dumps(body)
    assert secret.decode() not in json.dumps(harness.daemon.volumes)

    for ref in list(harness.daemon.containers):
        await harness.backend.remove_box(ref)
    await harness.start()
    assert harness.files_of(harness.code())["channel_secret"].content != secret


async def test_the_two_containers_share_the_box_limits_and_never_exceed_them(
    harness: Harness,
) -> None:
    """The code container gets half the CPU and memory, the executor the rest; disk is the scratch
    volume plus the two ``/tmp``. Read back from the daemon, the parts add up to the box's own
    limits exactly."""
    box, _ = await harness.start()
    executor, code = harness.executor(), harness.code()
    assert code["HostConfig"]["NanoCPUs"] == 1_000_000_000
    assert executor["HostConfig"]["NanoCPUs"] == 1_000_000_000
    assert code["HostConfig"]["Memory"] == 1024 * 1024 * 1024
    assert code["HostConfig"]["MemorySwap"] == code["HostConfig"]["Memory"]
    assert "size=256m" in code["HostConfig"]["Tmpfs"]["/tmp"]
    assert "size=256m" in executor["HostConfig"]["Tmpfs"]["/tmp"]
    (held,) = await harness.backend.list_boxes()
    assert await harness.backend.applied_limits(held) == LIMITS


@pytest.mark.parametrize(
    "limits",
    [
        Limits(cpu=1, memory_mb=1024, disk_mb=4, run_time_s=60),
        Limits(cpu=0.5, memory_mb=3, disk_mb=7, run_time_s=60),
        Limits(cpu=4, memory_mb=8191, disk_mb=20479, run_time_s=60),
    ],
)
def test_shares_add_up_and_none_is_zero(limits: Limits) -> None:
    """A tmpfs of size 0 is unbounded, so no share may be zero, and the parts add up exactly."""
    resolved = ResolvedBoxSpec.resolve(
        spec(run_id=new_id("run"), kind="workflow", with_engine=False, limits=limits), MAXIMUM
    )
    s = WorkflowShares.of(resolved)
    assert s.executor_nano_cpus + s.code_nano_cpus == int(limits.cpu * 1_000_000_000)
    assert s.executor_memory_mb + s.code_memory_mb == limits.memory_mb
    assert s.executor_tmp_mb + s.code_tmp_mb + s.scratch_mb == limits.disk_mb
    assert min(vars(s).values()) >= 1


async def test_workspace_and_snapshot_are_refused_for_a_workflow_box(harness: Harness) -> None:
    """A workflow run that waits ends its box (oaf-box#31 ruling 4): no ``/w``, so a workflow spec
    asking for one is refused before anything exists."""
    from oaf_kernel.errors import ApiError

    with pytest.raises(ApiError) as refused:
        await harness.start(
            limits=Limits(cpu=2, memory_mb=2048, disk_mb=1024, run_time_s=600, workspace_mb=64)
        )
    assert refused.value.code == "box.start_failed"
    assert harness.daemon.containers == {} and harness.daemon.volumes == {}
    assert harness.daemon.networks == {}


# --- packages and routes (oaf-box#31, ruling 6) --------------------------------------------------


async def test_routes_reach_the_broker_and_packages_mount_in_the_executor_only(
    harness: Harness,
) -> None:
    """The broker opens the run with the connection routes M9 sent, as for an agent box; the
    pinned packages and the trust root are mounted in the executor, and the code container gets
    no package mount at all."""
    route = RouteBinding(
        route="conn_" + "a" * 32 + ".http",
        connection_id="conn_" + "a" * 32,
    )
    spec_ = ResolvedBoxSpec.resolve(
        spec(
            run_id=new_id("run"),
            kind="workflow",
            image=WORKFLOW_IMAGE,
            with_engine=False,
            limits=LIMITS,
            routes=[route],
        ),
        MAXIMUM,
    )
    packages = BoxPackages(
        packages=(MountedPackage(identity="sha256:" + "e" * 64, files={"a.tar": b"pkg"}),),
        trust=b"trust",
    )
    harness.backend.stage_run(spec_.run_id, SecretStr(BROKER_TOKEN), packages=packages)
    network = await harness.backend.create_network(spec_.run_id)
    await harness.backend.create_box(spec_, network)
    executor, code = harness.executor(), harness.code()
    assert {PACKAGES_DIR, TRUST_DIR} <= set(executor["HostConfig"]["Tmpfs"])
    assert not {PACKAGES_DIR, TRUST_DIR} & set(code["HostConfig"]["Tmpfs"])
    written = {where for cid, where, _ in harness.daemon.archives if cid == executor["Id"]}
    assert TRUST_DIR in written
    assert not [w for cid, w, _ in harness.daemon.archives if cid == code["Id"] and w != "/run/oaf"]


async def test_the_service_opens_the_broker_with_the_workflows_routes(harness: Harness) -> None:
    route = RouteBinding(
        route="conn_" + "b" * 32 + ".http",
        connection_id="conn_" + "b" * 32,
    )
    await harness.start(routes=[route])
    ((_, _, routes, _),) = harness.broker.opened
    assert routes == [route]


# --- teardown ------------------------------------------------------------------------------------


async def test_both_containers_removed_by_stop_and_by_sweeper(harness: Harness) -> None:
    """``stop_box`` removes the executor, the code container, the scratch volume and the network;
    so does the sweeper for a box whose claim is no longer current."""
    box, ctx = await harness.start()
    assert len(harness.daemon.containers) == 2 and len(harness.daemon.volumes) == 1
    await harness.service.stop_box(ctx, box.id, "succeeded")
    assert harness.daemon.containers == {}
    assert harness.daemon.volumes == {}
    assert harness.daemon.networks == {}

    box, _ = await harness.start()
    harness.claims.current.clear()
    swept = await harness.sweeper.sweep_once()
    assert [reason for _, _, reason in swept] == ["stale_claim", "no_box"]
    assert harness.daemon.containers == {}
    assert harness.daemon.volumes == {}
    assert harness.daemon.networks == {}


async def test_a_code_container_whose_executor_is_gone_is_swept_with_its_volume(
    harness: Harness,
) -> None:
    """The executor removed behind the runner's back (or a teardown cut short): the sweeper's
    orphan pass removes the code container and the volume, and then the run's network."""
    await harness.start()
    del harness.daemon.containers[harness.executor()["Id"]]
    await harness.sweeper.sweep_once()
    # One sighting is a suspect, not an orphan: a live start looks the same in one snapshot.
    assert len(harness.daemon.containers) == 1 and len(harness.daemon.volumes) == 1
    await harness.sweeper.sweep_once()
    assert harness.daemon.containers == {}
    assert harness.daemon.volumes == {}
    assert harness.daemon.networks == {}


async def test_destroy_after_the_executor_vanished_still_removes_the_rest(
    harness: Harness,
) -> None:
    await harness.start()
    (held,) = await harness.backend.list_boxes()
    del harness.daemon.containers[harness.executor()["Id"]]
    await harness.backend.destroy_box(held)
    assert harness.daemon.containers == {} and harness.daemon.volumes == {}
    assert harness.daemon.networks == {}


async def test_a_start_in_progress_is_never_swept_as_an_orphan(harness: Harness) -> None:
    """A start makes its volume and code container before its executor: the orphan pass leaves a
    run the service says is starting."""
    run_id = new_id("run")
    harness.daemon.volumes["v"] = {
        "Name": "v",
        "Labels": {
            "org.openagenticframework.managed": "oaf-runner",
            "org.openagenticframework.runner": harness.backend.runner_id,
            "org.openagenticframework.install": TEST_INSTALL,
            LABEL_RUN: run_id,
            LABEL_ROLE: "workflow-scratch",
            LABEL_PAIR: "p1",
        },
        "Options": {},
    }
    for _ in range(3):
        removed = await harness.backend.remove_orphan_workflow_parts(busy=lambda: {run_id})
        assert removed == 0 and "v" in harness.daemon.volumes
    assert await harness.backend.remove_orphan_workflow_parts(busy=lambda: set()) == 0
    removed = await harness.backend.remove_orphan_workflow_parts(busy=lambda: set())
    assert removed == 1 and harness.daemon.volumes == {}


async def test_a_pair_caught_mid_start_in_one_snapshot_is_left(harness: Harness) -> None:
    """Round 1, P1: one pass sees a code container and volume with no
    executor (as a live start looks between its code container and its executor); the start then
    finishes; the next pass removes nothing."""
    await harness.start()
    executor = harness.executor()
    held = harness.daemon.containers.pop(executor["Id"])
    assert await harness.backend.remove_orphan_workflow_parts(busy=lambda: set()) == 0
    harness.daemon.containers[executor["Id"]] = held  # the executor is created: the start ends
    assert await harness.backend.remove_orphan_workflow_parts(busy=lambda: set()) == 0
    assert len(harness.daemon.containers) == 2 and len(harness.daemon.volumes) == 1


async def test_a_failed_start_leaves_no_container_and_no_volume(harness: Harness) -> None:
    """A write that fails (here: every exec) removes both containers and the volume."""
    harness.daemon.fail_exec = 1
    with pytest.raises(DockerError, match="write_box_file"):
        await harness.start()
    assert harness.daemon.containers == {}
    assert harness.daemon.volumes == {}
    assert harness.daemon.networks == {}


async def test_code_container_and_volume_are_never_listed_as_boxes(harness: Harness) -> None:
    box, _ = await harness.start()
    listed = await harness.backend.list_boxes()
    held = await harness.backend.held_boxes()
    assert [b.ref for b in listed] == [harness.executor()["Id"]]
    assert [h.backend.ref for h in held] == [harness.executor()["Id"]]
    recovered = await harness.backend.recover_box(box.id)
    assert recovered is not None and recovered.backend.ref == harness.executor()["Id"]


async def test_a_second_mount_on_the_code_container_is_refused(harness: Harness) -> None:
    """The daemon's record of each container is checked: an image ``VOLUME`` (an anonymous,
    host-backed mount) beside the scratch volume refuses the start, leaving nothing."""
    harness.daemon.image_mounts = [{"Type": "volume", "Name": "anon", "Destination": "/data"}]
    with pytest.raises(DockerError, match="create_box_mounts"):
        await harness.start()
    assert harness.daemon.containers == {} and harness.daemon.volumes == {}


async def test_the_backend_alone_removes_what_it_made_when_a_start_fails(
    harness: Harness,
) -> None:
    """The backend's own cleanup, without the service's ``abandon_run`` behind it: a start whose
    write fails leaves no container and no volume (only the network, which is the caller's)."""
    resolved = ResolvedBoxSpec.resolve(
        spec(
            run_id=new_id("run"),
            kind="workflow",
            image=WORKFLOW_IMAGE,
            with_engine=False,
            limits=LIMITS,
        ),
        MAXIMUM,
    )
    harness.backend.stage_run(resolved.run_id, SecretStr(BROKER_TOKEN))
    network = await harness.backend.create_network(resolved.run_id)
    harness.daemon.fail_exec = 1
    with pytest.raises(DockerError, match="write_box_file"):
        await harness.backend.create_box(resolved, network)
    assert harness.daemon.containers == {}
    assert harness.daemon.volumes == {}


async def test_a_failed_cleanup_still_tries_every_removal_then_raises(harness: Harness) -> None:
    """Round 1, P2: when the executor's removal fails, the code container's and the volume's are
    still attempted, and the removal failure is raised after all were tried, chained to the
    start's own failure."""
    resolved = ResolvedBoxSpec.resolve(
        spec(
            run_id=new_id("run"),
            kind="workflow",
            image=WORKFLOW_IMAGE,
            with_engine=False,
            limits=LIMITS,
        ),
        MAXIMUM,
    )

    async def on_started(ref: str, address: str | None) -> None:
        harness.daemon.fail_container_remove = 500  # every container removal now fails
        raise RuntimeError("bind failed")

    harness.backend.stage_run(resolved.run_id, SecretStr(BROKER_TOKEN), on_started=on_started)
    network = await harness.backend.create_network(resolved.run_id)
    with pytest.raises(DockerError, match="remove_container") as raised:
        await harness.backend.create_box(resolved, network)
    assert isinstance(raised.value.__cause__, RuntimeError)
    deleted = [p for m, p, _, _ in harness.daemon.calls if m == "DELETE"]
    executor, code = harness.executor(), harness.code()
    assert f"/containers/{executor['Id']}" in deleted
    assert f"/containers/{code['Id']}" in deleted, "the code container's removal was attempted"
    (volume,) = harness.daemon.volumes
    assert f"/volumes/{volume}" in deleted, "the volume's removal was attempted"
