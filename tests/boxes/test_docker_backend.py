# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``DockerBackend`` against a Docker daemon answered over HTTP (``tests/boxes/fake_daemon.py``).

What these can and cannot show. They read the exact body sent to the daemon, so they prove the
backend **asks** for every part of rule 3 and asks for nothing else -- a dropped ``CapDrop``, a
host bind that crept in, a tmpfs that lost its size. They cannot prove the kernel honours any of
it; that is ``tests/contract/test_m10_real.py``, which needs a Docker host.

The hardening is asserted as **one whole dictionary**, not field by field. A field-by-field test
passes while the config also carries ``"Privileged": true`` somewhere else in the body, because an
assertion that names what it expects cannot see what it did not think of.
"""

import ipaddress
import json
import os
import stat
import subprocess
import time
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m10_runner import Limits, ResolvedBoxSpec, RouteBinding
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.backends.docker import (
    _WRITE_BATCH,
    BOX_TMPFS,
    LABEL_BOX,
    LABEL_FENCING,
    LABEL_INSTALL,
    LABEL_MANAGED,
    LABEL_RUN,
    LABEL_RUN_TIME_S,
    LABEL_RUNNER,
    MANAGED_BY,
    WORKSPACE,
    WORKSPACE_HOME,
    DockerBackend,
    container_config,
    network_config,
)
from oaf_runner.backends.docker_api import DockerApi, DockerError
from tests.boxes.doubles import TEST_INSTALL, engine_spec, spec
from tests.boxes.fake_daemon import FakeDaemon

POOL = "172.30.0.0/16"
PREFIX = 28
USER = "10001:10002"
PIDS = 256
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=2048)
WITH_WORKSPACE = Limits(cpu=2, memory_mb=1024, disk_mb=256, run_time_s=600, workspace_mb=512)


@pytest.fixture
def daemon() -> FakeDaemon:
    return FakeDaemon()


@pytest.fixture
async def backend(daemon: FakeDaemon) -> AsyncIterator[DockerBackend]:
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    try:
        yield DockerBackend(
            api,
            subnet_pool=POOL,
            subnet_prefix=PREFIX,
            broker_container="broker",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user=USER,
            pids_limit=PIDS,
            install_id=TEST_INSTALL,
        )
    finally:
        await api.aclose()


def resolved(**kwargs: object) -> ResolvedBoxSpec:
    run_id = str(kwargs.pop("run_id", new_id("run")))
    return ResolvedBoxSpec.resolve(spec(run_id=run_id, **kwargs), MAXIMUM)  # type: ignore[arg-type]


async def started(backend: DockerBackend, **kwargs: object) -> tuple[ResolvedBoxSpec, object]:
    box_spec = resolved(**kwargs)
    backend.stage_run(box_spec.run_id, SecretStr("brk_planted_token"))
    network = await backend.create_network(box_spec.run_id)
    return box_spec, await backend.create_box(box_spec, network)


# --- the network ------------------------------------------------------------------------------


async def test_per_run_network_is_internal_with_a_subnet_from_the_pool(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    run_id = new_id("run")

    await backend.create_network(run_id)

    (body,) = daemon.created("/networks/create")
    assert body["Internal"] is True, "an internal network is what removes the default gateway"
    assert body["Attachable"] is False
    assert body["EnableIPv6"] is False
    assert body["Labels"] == {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: "local",
        LABEL_INSTALL: TEST_INSTALL,
        LABEL_RUN: run_id,
    }
    (subnet,) = [c["Subnet"] for c in body["IPAM"]["Config"]]
    cut = ipaddress.ip_network(subnet)
    assert cut.prefixlen == PREFIX
    assert cut.subnet_of(ipaddress.ip_network(POOL))


async def test_the_broker_is_attached_to_the_run_network_before_the_box_starts(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend)

    order = daemon.paths()
    (connect,) = [i for i, p in enumerate(order) if p.endswith("/connect")]
    (create_network,) = [i for i, p in enumerate(order) if p == "POST /networks/create"]
    (create_box,) = [i for i, p in enumerate(order) if p == "POST /containers/create"]
    (start,) = [
        i for i, p in enumerate(order) if p.startswith("POST /containers/") and p.endswith("/start")
    ]
    assert create_network < connect < create_box < start, order
    connects = [body for method, path, _, body in daemon.calls if path.endswith("/connect")]
    assert connects == [{"Container": "broker"}]


async def test_the_run_network_leaves_the_host_no_address_on_it(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await backend.create_network(new_id("run"))

    (body,) = daemon.created("/networks/create")
    # Isolated gateway mode: the bridge holds no host address, so the host is not on-link.
    assert body["Options"] == {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}
    assert body["Internal"] is True, "isolated gateway mode exists only on an internal network"


async def test_a_failed_address_lookup_removes_the_started_container(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    daemon.fail_inspect_running = 500

    with pytest.raises(DockerError):
        await started(backend)

    assert daemon.containers == {}, "a running box with a broker token was left behind"


async def test_an_image_volume_is_refused_before_the_box_starts(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    # An image declaring VOLUME gets an anonymous host-backed volume whatever ``Mounts`` says.
    daemon.image_mounts = [{"Type": "volume", "Destination": "/data", "RW": True}]

    with pytest.raises(DockerError):
        await started(backend)

    assert daemon.containers == {}
    assert not [p for p in daemon.paths() if p.endswith("/start")], "the box started with a volume"


async def test_teardown_detaches_the_broker_so_the_network_can_be_removed(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    _, box = await started(backend)

    await backend.destroy_box(box)  # type: ignore[arg-type]

    assert daemon.networks == {}, "the daemon refuses a network with the broker still on it"


@pytest.mark.parametrize("user", ["0:0", "0:10001", "10001:0", "root", "10001"])
def test_the_backend_refuses_a_root_box_user(daemon: FakeDaemon, user: str) -> None:
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    with pytest.raises(ValueError):
        DockerBackend(
            api,
            subnet_pool=POOL,
            subnet_prefix=PREFIX,
            broker_container="broker",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user=user,
            pids_limit=PIDS,
        )


async def test_two_runs_get_different_subnets_and_an_overlap_is_retried(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    # Something else on the host already holds the first piece of the pool, which the daemon
    # answers 403 for ("Pool overlaps with other one"), not 409.
    daemon.plant_network("someone-elses", "172.30.0.0/28")

    first = await backend.create_network(new_id("run"))
    second = await backend.create_network(new_id("run"))

    assert first.network_id != second.network_id
    cut = [ipaddress.ip_network(s) for s in daemon.subnets() if s != "172.30.0.0/28"]
    assert len(cut) == 2 and not cut[0].overlaps(cut[1])
    assert all(not c.overlaps(ipaddress.ip_network("172.30.0.0/28")) for c in cut)


async def test_a_full_pool_is_a_failure_not_a_reused_subnet(daemon: FakeDaemon) -> None:
    # A pool with exactly one /30 in it, already taken.
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    narrow = DockerBackend(
        api,
        subnet_pool="10.9.8.0/30",
        subnet_prefix=30,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=USER,
        pids_limit=PIDS,
    )
    daemon.plant_network("taken", "10.9.8.0/30")

    with pytest.raises(DockerError):
        await narrow.create_network(new_id("run"))

    assert daemon.created("/networks/create") == []
    await api.aclose()


# --- the box's configuration: rule 3, whole ----------------------------------------------------


async def test_container_config_is_exactly_the_hardening_rule_3_asks_for() -> None:
    box_spec = resolved(limits=Limits(cpu=2, memory_mb=512, disk_mb=1024, run_time_s=600))

    body = container_config(
        box_spec,
        network_name="oaf-run-x",
        user=USER,
        pids_limit=PIDS,
        env={"OAF_BROKER_URL": "http://broker:8080"},
    )

    assert body["HostConfig"] == {
        "NetworkMode": "oaf-run-x",
        "Privileged": False,
        "CapDrop": ["ALL"],
        "CapAdd": [],
        "SecurityOpt": ["no-new-privileges:true"],
        "ReadonlyRootfs": True,
        "Binds": [],
        "Mounts": [],
        "VolumesFrom": [],
        "Tmpfs": {
            "/run/oaf": "rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001",
            "/tmp": "rw,noexec,nosuid,nodev,size=1024m,mode=0700,uid=10001",
        },
        "NanoCPUs": 2_000_000_000,
        "Memory": 512 * 1024 * 1024,
        "MemorySwap": 512 * 1024 * 1024,
        "MemorySwappiness": 0,
        "OomKillDisable": False,
        "PidsLimit": PIDS,
        "RestartPolicy": {"Name": "no"},
        "AutoRemove": False,
        "PublishAllPorts": False,
        "PortBindings": {},
        "IpcMode": "private",
        "PidMode": "",
        "UTSMode": "",
        "UsernsMode": "",
        "CgroupnsMode": "private",
        "Sysctls": {},
        "Devices": [],
        "DeviceRequests": [],
        "GroupAdd": [],
    }, "the whole HostConfig, so a field that crept in is a failure and not a thing nobody read"
    assert body["User"] == USER
    assert "seccomp" not in json.dumps(body), (
        "default seccomp means saying nothing about it: naming it at all is how "
        "seccomp=unconfined gets added by somebody tidying the list"
    )


async def test_box_has_no_host_mounts_or_privileged_mode(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend)

    host = daemon.only_container()["HostConfig"]
    assert host["Binds"] == [] and host["Mounts"] == [] and host["VolumesFrom"] == []
    assert host["Privileged"] is False
    assert daemon.only_container()["Mounts"] == []


async def test_box_runs_unprivileged_without_net_raw(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend)

    container = daemon.only_container()
    assert container["Config"]["User"] == USER
    assert container["Config"]["User"].partition(":")[0] != "0"
    assert container["HostConfig"]["CapDrop"] == ["ALL"]
    assert container["HostConfig"]["CapAdd"] == []
    assert "NET_RAW" not in json.dumps(container["HostConfig"]["CapAdd"])


async def test_the_box_is_created_on_its_own_network_and_never_the_default_bridge(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec, _ = await started(backend)

    (network,) = daemon.created("/networks/create")
    container = daemon.only_container()
    assert container["HostConfig"]["NetworkMode"] == network["Name"]
    assert list(container["NetworkSettings"]["Networks"]) == [network["Name"]]
    assert container["Config"]["Labels"][LABEL_RUN] == box_spec.run_id
    assert container["Config"]["Labels"][LABEL_FENCING] == str(box_spec.fencing)


async def test_labels_carry_no_tenant_id(backend: DockerBackend, daemon: FakeDaemon) -> None:
    await started(backend)

    labels = daemon.only_container()["Config"]["Labels"]
    assert set(labels) == {
        LABEL_MANAGED,
        LABEL_RUNNER,
        LABEL_INSTALL,
        LABEL_RUN,
        LABEL_FENCING,
        LABEL_RUN_TIME_S,
    }
    assert not any("ten_" in str(v) for v in labels.values())


# --- the environment and the tmpfs --------------------------------------------------------------


async def test_run_token_only_in_tmpfs_not_in_env_or_inspect(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec, _ = await started(backend)
    token = box_spec.run_token.get_secret_value()

    container = daemon.only_container()
    assert token not in json.dumps(container), (
        "docker inspect is readable by anything that can reach the daemon, so the run token "
        "must not be anywhere in it"
    )
    assert not any(token in value for value in container["Config"]["Env"])
    # And it is on the tmpfs, read-only, owned by the box user.
    (_, path, files) = daemon.archives[-1]
    assert path == BOX_TMPFS
    by_name = {f.name: f for f in files}
    assert set(by_name) == {"run_token", "fencing", "spec.json"}
    assert by_name["run_token"].content.decode() == token
    assert by_name["run_token"].mode == 0o400
    assert by_name["run_token"].uid == 10001 and by_name["run_token"].gid == 10002
    assert by_name["fencing"].content == str(box_spec.fencing).encode()


async def test_the_tmpfs_is_written_after_the_box_starts_not_before(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    # A tmpfs exists only once the container runs: an archive put before the start lands under
    # the mount point and the box never sees it.
    await started(backend)

    order = [
        p.rsplit("/", 1)[-1]
        for p in daemon.paths()
        if p.startswith("POST /containers/") and p.endswith(("/start", "/exec", "/archive"))
    ]
    # The container start, then only execs: the archive endpoint is never used (a read-only box
    # refuses it).
    assert order[0] == "start" and set(order[1:]) == {"exec"}, order


async def test_spec_json_is_the_engine_spec_exactly_as_m9_built_it(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """G8: ``BoxSpec.engine_spec`` goes to ``/run/oaf/spec.json`` unchanged -- the bytes of
    ``engine_spec_document()``, nothing added from the box's metadata and nothing left out."""
    routes = [RouteBinding(route="provider-prv_1", provider_id="prv_1")]
    box_spec, _ = await started(backend, routes=routes)

    content = {f.name: f for f in daemon.archives[-1][2]}["spec.json"].content
    assert content == box_spec.engine_spec_document()
    assert json.loads(content) == engine_spec(box_spec.run_id)
    # The secrets travel on their own channels, never in this file.
    assert box_spec.run_token.get_secret_value() not in content.decode()
    assert "brk_planted_token" not in content.decode()
    assert not {"run_token", "broker_token", "fencing"} & set(json.loads(content))


async def test_a_box_that_runs_no_engine_gets_no_spec_file(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend, with_engine=False)

    assert {f.name for f in daemon.archives[-1][2]} == {"run_token", "fencing"}


async def test_the_files_go_in_after_on_started_so_the_token_is_bound_first(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """G9: the box's files are its readiness gate, so they are written only once ``on_started`` --
    where the service binds the broker token -- has returned, and with the address it got."""
    box_spec = resolved()
    seen: list[tuple[str, str | None, int]] = []

    async def on_started(ref: str, address: str | None) -> None:
        seen.append((ref, address, len(daemon.archives)))

    backend.stage_run(box_spec.run_id, SecretStr("brk_x"), on_started=on_started)
    network = await backend.create_network(box_spec.run_id)
    box = await backend.create_box(box_spec, network)

    assert seen == [(box.ref, box.address, 0)], "no file may be written before on_started"
    assert len(daemon.archives) == 1


async def test_a_failing_on_started_removes_the_box_and_writes_no_file(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec = resolved()

    async def on_started(ref: str, address: str | None) -> None:
        raise RuntimeError("M1 refused the binding")

    backend.stage_run(box_spec.run_id, SecretStr("brk_x"), on_started=on_started)
    network = await backend.create_network(box_spec.run_id)
    with pytest.raises(RuntimeError):
        await backend.create_box(box_spec, network)

    assert daemon.containers == {} and daemon.archives == []


async def test_broker_token_is_in_the_environment_and_is_the_one_issued(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec = resolved()
    backend.stage_run(box_spec.run_id, SecretStr("brk_the_issued_one"))
    network = await backend.create_network(box_spec.run_id)

    await backend.create_box(box_spec, network)

    env = dict(e.split("=", 1) for e in daemon.only_container()["Config"]["Env"])
    assert env["OAF_BROKER_TOKEN"] == "brk_the_issued_one"
    assert env["OAF_BROKER_URL"] == "http://broker:8080"
    assert env["OAF_API_URL"] == "http://broker:8081"
    assert env["OAF_RUN_TOKEN_FILE"] == "/run/oaf/run_token"
    assert env["OAF_RUN_ID"] == box_spec.run_id


async def test_the_provider_base_url_is_passed_only_when_one_was_staged(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec = resolved()
    backend.stage_run(
        box_spec.run_id, SecretStr("brk_x"), provider_base_url="http://broker:8080/c/llm"
    )
    network = await backend.create_network(box_spec.run_id)
    await backend.create_box(box_spec, network)
    env = dict(e.split("=", 1) for e in daemon.only_container()["Config"]["Env"])
    assert env["OAF_PROVIDER_BASE_URL"] == "http://broker:8080/c/llm"

    other = resolved()
    backend.stage_run(other.run_id, SecretStr("brk_y"))
    second = await backend.create_network(other.run_id)
    await backend.create_box(other, second)
    envs = [dict(e.split("=", 1) for e in c["Config"]["Env"]) for c in daemon.containers.values()]
    assert [("OAF_PROVIDER_BASE_URL" in e) for e in envs] == [True, False]


async def test_the_box_is_told_the_runs_web_access_mode(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """OpenAgenticFramework#55: the box adds the route ``free.*`` only under ``ask`` and
    ``any_public``, so it is told the run's mode, as it was frozen for the run."""
    modes = ("ask", "any_public", "listed_only", "none")
    for mode in modes:
        box_spec = resolved().model_copy(update={"web_access": mode})
        backend.stage_run(box_spec.run_id, SecretStr("brk_x"))
        network = await backend.create_network(box_spec.run_id)
        await backend.create_box(box_spec, network)
    envs = [dict(e.split("=", 1) for e in c["Config"]["Env"]) for c in daemon.containers.values()]
    assert [e["OAF_WEB_ACCESS"] for e in envs] == list(modes)


async def test_a_box_without_a_mode_gets_no_web_access_setting(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    box_spec = resolved()
    assert box_spec.web_access is None
    backend.stage_run(box_spec.run_id, SecretStr("brk_x"))
    network = await backend.create_network(box_spec.run_id)
    await backend.create_box(box_spec, network)
    env = dict(e.split("=", 1) for e in daemon.only_container()["Config"]["Env"])
    assert "OAF_WEB_ACCESS" not in env


async def test_a_box_that_cannot_be_given_its_run_token_is_removed(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    daemon.fail_exec = 1
    box_spec = resolved()
    backend.stage_run(box_spec.run_id, SecretStr("brk_x"))
    network = await backend.create_network(box_spec.run_id)

    with pytest.raises(DockerError):
        await backend.create_box(box_spec, network)

    assert daemon.containers == {}, (
        "a box with no run token cannot work and still holds a live broker token in its "
        "environment, so it must not be left running"
    )


# --- teardown, listing and read-back -------------------------------------------------------------


async def test_destroy_box_removes_the_container_and_the_network_and_is_idempotent(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    _, box = await started(backend)
    assert daemon.containers and daemon.networks

    await backend.destroy_box(box)  # type: ignore[arg-type]
    assert daemon.containers == {} and daemon.networks == {}

    await backend.destroy_box(box)  # type: ignore[arg-type]
    assert daemon.containers == {} and daemon.networks == {}


async def test_abandon_run_removes_a_network_that_never_got_a_box(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    run_id = new_id("run")
    await backend.create_network(run_id)
    assert daemon.networks

    await backend.abandon_run(run_id)

    assert daemon.networks == {}


async def test_abandon_run_removes_only_the_container_of_its_own_start(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """oaf-runner#33: a start cancelled, or whose create answer was lost, has no ``BackendBox`` to
    tear down; its container is found by its box-id label, and another start's box of the same
    run is left alone."""
    run_id = new_id("run")
    base = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: "local",
        LABEL_INSTALL: TEST_INSTALL,
        LABEL_RUN: run_id,
    }
    mine = daemon.plant_container("oaf-box-mine", {**base, LABEL_BOX: "box_mine"})
    other = daemon.plant_container("oaf-box-other", {**base, LABEL_BOX: "box_other"})
    lookalike = daemon.plant_container("not-ours", {LABEL_BOX: "box_mine"})

    await backend.abandon_run(run_id, "box_mine")

    assert mine not in daemon.containers
    assert other in daemon.containers and lookalike in daemon.containers


async def test_list_boxes_reports_only_this_runners_containers(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    first, _ = await started(backend)
    second, _ = await started(backend)
    # Somebody else's container on the same host.
    daemon.containers["stranger"] = {
        "Id": "stranger",
        "Name": "/postgres",
        "Config": {"Labels": {"com.example": "other"}, "Env": [], "User": "root", "Image": "x"},
        "HostConfig": {},
        "Mounts": [],
        "State": {"Running": True},
        "NetworkSettings": {"Networks": {}},
    }

    held = await backend.list_boxes()

    assert {b.run_id for b in held} == {first.run_id, second.run_id}
    assert all(b.fencing == 1 for b in held)
    assert "stranger" not in {b.ref for b in held}


async def test_applied_limits_are_read_back_from_the_daemon_not_from_the_request(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    asked = Limits(cpu=2, memory_mb=512, disk_mb=1024, run_time_s=600)
    _, box = await started(backend, limits=asked)
    assert await backend.applied_limits(box) == asked  # type: ignore[arg-type]

    # The daemon silently dropped the CPU bound. "No bound" is not a Limits, so it has to be a
    # failure: reporting the number that was asked for would make an unbounded box look bounded.
    daemon.only_container()["HostConfig"]["NanoCPUs"] = 0
    with pytest.raises(DockerError):
        await backend.applied_limits(box)  # type: ignore[arg-type]


async def test_probe_isolation_reports_excess_privilege_and_nothing_when_there_is_none(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    _, box = await started(backend)
    assert await backend.probe_isolation(box) == []  # type: ignore[arg-type]

    daemon.only_container()["HostConfig"]["Privileged"] = True
    assert [p.code for p in await backend.probe_isolation(box)] == [  # type: ignore[arg-type]
        "box_privileged"
    ]

    daemon.only_container()["HostConfig"]["Privileged"] = False
    daemon.only_container()["HostConfig"]["CapDrop"] = []
    assert [p.code for p in await backend.probe_isolation(box)] == [  # type: ignore[arg-type]
        "box_privileged"
    ], "NET_RAW is only dropped by CapDrop ALL, so an empty CapDrop is excess privilege"

    daemon.only_container()["HostConfig"]["CapDrop"] = ["ALL"]
    daemon.only_container()["Mounts"] = [{"Type": "bind", "Source": "/", "Destination": "/host"}]
    assert [p.code for p in await backend.probe_isolation(box)] == [  # type: ignore[arg-type]
        "box_privileged"
    ]


async def test_probe_isolation_on_a_container_that_is_gone_is_a_problem_not_a_clean_bill(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    _, box = await started(backend)
    daemon.containers.clear()

    assert [p.code for p in await backend.probe_isolation(box)] == [  # type: ignore[arg-type]
        "box_start_failed"
    ]


async def test_network_config_names_the_run_without_naming_a_tenant() -> None:
    body = network_config("oaf-run-x", "run_" + "9" * 32, "172.30.1.0/28")
    assert set(body["Labels"]) == {LABEL_MANAGED, LABEL_RUNNER, LABEL_RUN}
    assert body["Labels"][LABEL_RUNNER] == "local"
    assert "ten_" not in json.dumps(body)


async def test_an_installation_id_labels_both_objects_and_is_required_to_select_them() -> None:
    run_id = "run_" + "9" * 32
    body = network_config("oaf-run-x", run_id, "172.30.1.0/28", "runner-a", "install-a")
    assert body["Labels"][LABEL_INSTALL] == "install-a"
    box = container_config(
        spec(run_id=run_id),
        network_name="oaf-run-x",
        user="10001:10001",
        pids_limit=256,
        env={},
        runner_id="runner-a",
        install_id="install-a",
    )
    assert box["Labels"][LABEL_INSTALL] == "install-a"
    mine = DockerBackend(
        DockerApi("unix:///var/run/docker.sock", transport=FakeDaemon().transport()),
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        runner_id="runner-a",
        install_id="install-a",
    )
    assert mine.is_mine(body["Labels"]) and mine.is_mine(box["Labels"])
    other = {**body["Labels"], LABEL_INSTALL: "install-b"}
    unlabelled = {k: v for k, v in body["Labels"].items() if k != LABEL_INSTALL}
    no_runner = {k: v for k, v in body["Labels"].items() if k != LABEL_RUNNER}
    assert not any(mine.is_mine(x) for x in (other, unlabelled, no_runner))


def _batch_argv(*steps: object) -> list[str]:
    return ["sh", "-c", _WRITE_BATCH, "sh", *(str(s) for s in steps)]


def test_the_writer_in_a_real_shell_writes_each_file_whole_at_its_mode(tmp_path: Path) -> None:
    """The one writer as a real ``sh`` runs it: several files on one stdin stream, each taken at
    exactly its length (a large one included), published only by its rename, with its mode; a
    directory made at its mode and sealed after its files. The arguments name paths, lengths and
    modes, never the content; nothing is in the environment."""
    sealed = tmp_path / "pkg"
    big, small, last = os.urandom(3 * 64 * 1024), b"7", b'{"engine": "x"}'
    argv = _batch_argv(
        "d", sealed, "0755",
        "f", sealed / "package.oafx", len(big), "0444",
        "m", sealed, "0555",
        "f", tmp_path / "fencing", len(small), "0400",
        "f", tmp_path / "spec.json", len(last), "0400",
    )  # fmt: skip
    # A ``head`` that swallows the whole stream, as BusyBox's ``head -c`` does: the writer must not
    # depend on any reader that can take the next file's bytes.
    shims = tmp_path.parent / f"{tmp_path.name}-bin"
    shims.mkdir()
    (shims / "head").write_text("#!/bin/sh\ncat > /dev/null\n")
    (shims / "head").chmod(0o755)
    env = {"PATH": f"{shims}:{os.environ['PATH']}"}
    subprocess.run(argv, input=big + small + last, env=env, check=True)
    assert (sealed / "package.oafx").read_bytes() == big
    assert (tmp_path / "fencing").read_bytes() == small
    assert (tmp_path / "spec.json").read_bytes() == last
    modes = {
        p.relative_to(tmp_path).as_posix(): stat.S_IMODE(p.stat().st_mode)
        for p in tmp_path.rglob("*")
    }
    # Exactly these, and no ``.part`` left behind.
    assert modes == {
        "pkg": 0o555,
        "pkg/package.oafx": 0o444,
        "fencing": 0o400,
        "spec.json": 0o400,
    }
    exposed = " ".join(argv) + " ".join(env.values())
    assert big.hex()[:32] not in exposed and last.decode() not in exposed


def test_the_writer_ends_at_its_lengths_without_end_of_file(tmp_path: Path) -> None:
    """Review round 2: a TLS stream cannot half-close, so the writer must finish on its byte
    counts with stdin still open -- and refuse a stream that ended short, renaming nothing of the
    short file and writing nothing after it."""
    first, second = b'{"value":"planted"}', b"secret-token"
    argv = _batch_argv(
        "f", tmp_path / "minted.json", len(first), "0400",
        "f", tmp_path / "run_token", len(second), "0400",
    )  # fmt: skip
    with subprocess.Popen(argv, stdin=subprocess.PIPE, env={"PATH": os.environ["PATH"]}) as proc:
        assert proc.stdin is not None
        # In pieces that straddle the two files, as a socket delivers them: each read must still
        # stop at its file's length and wait for the rest.
        stream = first + second
        for i in range(0, len(stream), 5):
            proc.stdin.write(stream[i : i + 5])
            proc.stdin.flush()  # and never closed until the command has ended
            time.sleep(0.01)
        assert proc.wait(timeout=10) == 0
        proc.stdin.close()
    assert (tmp_path / "minted.json").read_bytes() == first
    assert (tmp_path / "run_token").read_bytes() == second
    short = subprocess.run(
        _batch_argv(
            "f",
            tmp_path / "short",
            100,
            "0400",
            "f",
            tmp_path / "after",
            1,
            "0400",
        ),  # fmt: skip
        input=b"only nine",
        check=False,
    )
    assert short.returncode != 0
    assert not (tmp_path / "short").exists() and not (tmp_path / "after").exists()


def test_a_file_appears_under_its_name_only_whole_and_spec_json_last(tmp_path: Path) -> None:
    """The box's guarantee (oaf-engines reads ``spec.json`` as the sign that the others are
    there, after a short quiet period): a file is visible under its final name only once whole,
    and ``spec.json`` is the last name to appear. Measured with the stream stalled half way through
    ``spec.json``: the files before it are in place, ``spec.json`` is not -- only its ``.part`` --
    and it appears once the rest arrives."""
    token, fencing, document = b"run-token-value", b"3", b'{"engine": "' + b"x" * 70000 + b'"}'
    argv = _batch_argv(
        "f", tmp_path / "run_token", len(token), "0400",
        "f", tmp_path / "fencing", len(fencing), "0400",
        "f", tmp_path / "spec.json", len(document), "0400",
    )  # fmt: skip
    half = len(document) // 2
    with subprocess.Popen(argv, stdin=subprocess.PIPE, env={"PATH": os.environ["PATH"]}) as proc:
        assert proc.stdin is not None
        proc.stdin.write(token + fencing + document[:half])
        proc.stdin.flush()
        deadline = time.monotonic() + 10
        while not (tmp_path / "fencing").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.2)  # the writer is now blocked on the rest of spec.json
        assert proc.poll() is None
        assert (tmp_path / "run_token").read_bytes() == token
        assert (tmp_path / "fencing").read_bytes() == fencing
        assert not (tmp_path / "spec.json").exists()
        assert (tmp_path / "spec.json.part").exists()
        assert not (tmp_path / "run_token.part").exists()
        proc.stdin.write(document[half:])
        proc.stdin.flush()
        assert proc.wait(timeout=10) == 0
        proc.stdin.close()
    assert (tmp_path / "spec.json").read_bytes() == document
    assert sorted(p.name for p in tmp_path.iterdir()) == ["fencing", "run_token", "spec.json"]


async def test_spec_json_is_the_last_step_of_the_last_writer_exec(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """With a workspace, minted and injected files, ``spec.json`` is still the writer's last
    step, in the last exec of the start: nothing lands in the box after it."""
    await started(backend, limits=WITH_WORKSPACE)
    assert daemon.steps[-1][1:3] == ("file", f"{BOX_TMPFS}/spec.json")
    last_exec = list(daemon.execs)[-1]
    assert daemon.execs[last_exec][1][-4:-2] == ["f", f"{BOX_TMPFS}/spec.json"]


def test_the_writer_refuses_a_step_it_does_not_know(tmp_path: Path) -> None:
    refused = subprocess.run(_batch_argv("x", tmp_path / "f", "0400"), input=b"", check=False)
    assert refused.returncode != 0 and not (tmp_path / "f").exists()


async def test_a_box_start_writes_its_files_in_one_exec(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """Every run file in one round trip: one exec, as the box user, whose stdin carries them all
    in order. Each exec costs the daemon a create, a start and an inspect; a box start used to
    spend one per file."""
    box_spec, _ = await started(backend, limits=WITH_WORKSPACE)
    ((_cid, cmd, env),) = daemon.execs.values()
    assert cmd[:3] == ["sh", "-c", _WRITE_BATCH] and env == {}
    ((exec_id, stdin),) = daemon.exec_stdin.items()
    assert exec_id not in daemon.exec_users, "the box user's own exec, not root's"
    files = {f.name: f.content for f in daemon.archives[-1][2]}
    assert stdin == files["run_token"] + files["fencing"] + files["spec.json"]
    assert box_spec.run_token.get_secret_value() not in daemon.exec_exposure()


async def test_a_network_whose_broker_cannot_be_attached_is_removed(
    daemon: FakeDaemon,
) -> None:
    # The broker container is not on this host. A network whose box could never reach the broker
    # is a network nothing else will remove: the start has not got far enough for destroy_box.
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    backend = DockerBackend(
        api,
        subnet_pool=POOL,
        subnet_prefix=PREFIX,
        broker_container="broker-that-is-not-here",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=USER,
        pids_limit=PIDS,
    )

    with pytest.raises(DockerError):
        await backend.create_network(new_id("run"))

    assert daemon.networks == {}
    await api.aclose()


async def test_no_broker_container_configured_attaches_nothing_and_still_makes_the_network(
    daemon: FakeDaemon,
) -> None:
    # For a box with no broker to reach: the isolation probe's, and the runner check's test box.
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    backend = DockerBackend(
        api,
        subnet_pool=POOL,
        subnet_prefix=PREFIX,
        broker_container="",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=USER,
        pids_limit=PIDS,
    )

    await backend.create_network(new_id("run"))

    assert len(daemon.networks) == 1
    assert [p for p in daemon.paths() if p.endswith("/connect")] == []
    await api.aclose()


async def test_destroy_box_removes_a_network_this_process_did_not_create(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    # What a box left by an earlier runner looks like: the objects are there, nothing in this
    # process remembers making them.
    box_spec, box = await started(backend)
    rebuilt = DockerBackend(
        DockerApi("unix:///var/run/docker.sock", transport=daemon.transport()),
        subnet_pool=POOL,
        subnet_prefix=PREFIX,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=USER,
        pids_limit=PIDS,
        install_id=TEST_INSTALL,
    )

    await rebuilt.destroy_box(box)  # type: ignore[arg-type]

    assert daemon.containers == {} and daemon.networks == {}


async def test_spec_json_is_written_last_as_the_boxs_completion_signal(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """The box reads ``spec.json`` as the sign that its files are complete (oaf-engines#12), so
    the archive extracts run token, fencing and then the spec, in that order."""
    await started(backend)

    assert [f.name for f in daemon.archives[-1][2]] == ["run_token", "fencing", "spec.json"]


# --- the workspace (slice 2, S10-3) -------------------------------------------------------------


async def test_workspace_is_a_tmpfs_of_its_size_owned_by_the_box_user_with_home_in_it(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend, limits=WITH_WORKSPACE)
    container = daemon.only_container()
    host = container["HostConfig"]
    assert host["Tmpfs"][WORKSPACE] == "rw,exec,nosuid,nodev,size=512m,mode=0700,uid=10001"
    assert host["ReadonlyRootfs"] is True, "the workspace is the root's only new writable place"
    assert host["Mounts"] == [] and host["Binds"] == []
    assert f"HOME={WORKSPACE_HOME}" in container["Config"]["Env"]
    # HOME is made, as the box user, before the files that gate the engine's start: the first
    # step of the writer's one exec.
    (cid,) = daemon.containers
    assert daemon.steps[0] == (cid, "mkdir", WORKSPACE_HOME, 0o700, (10001, 10002))
    assert [s[1] for s in daemon.steps[1:]] == ["file", "file", "file"]
    assert daemon.dirs[(cid, WORKSPACE_HOME)] == (0o700, 10001, 10002)


async def test_no_workspace_when_the_limits_name_none(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    await started(backend, limits=Limits(cpu=2, memory_mb=512, disk_mb=256, run_time_s=600))
    container = daemon.only_container()
    assert WORKSPACE not in container["HostConfig"]["Tmpfs"]
    assert not any(e.startswith("HOME=") for e in container["Config"]["Env"])
    assert all(cmd[0] != "mkdir" for _cid, cmd, _env in daemon.execs.values())
    assert all(step[1] != "mkdir" for step in daemon.steps)


async def test_workspace_tmpfs_removed_with_box(backend: DockerBackend, daemon: FakeDaemon) -> None:
    """The workspace lives in the container (a tmpfs, never a volume or a host path), so removing
    the box removes it: nothing that could outlive the container was ever created for it."""
    _, box = await started(backend, limits=WITH_WORKSPACE)
    assert WORKSPACE in daemon.only_container()["HostConfig"]["Tmpfs"]
    assert not any("/volumes" in p for p in daemon.paths())

    await backend.destroy_box(box)  # type: ignore[arg-type]

    assert daemon.containers == {} and daemon.networks == {}
    removed = [q for m, p, q, _ in daemon.calls if m == "DELETE" and p.startswith("/containers/")]
    assert removed and all(q.get("v") == ["true"] for q in removed), "anonymous volumes too"
    assert not any("/volumes" in p for p in daemon.paths())


async def test_applied_limits_read_the_workspace_back(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    _, box = await started(backend, limits=WITH_WORKSPACE)
    assert await backend.applied_limits(box) == WITH_WORKSPACE  # type: ignore[arg-type]
    daemon.only_container()["HostConfig"]["Tmpfs"][WORKSPACE] = "rw,exec"  # no size bound
    with pytest.raises(DockerError):
        await backend.applied_limits(box)  # type: ignore[arg-type]


async def test_with_no_installation_id_only_objects_this_backend_created_are_selected(
    daemon: FakeDaemon,
) -> None:
    """No installation id, no label that proves anything: a backend with ``install_id=None``
    lists, stops and removes only what it created itself, never an object that merely carries
    the managed label and its runner id."""
    bare = DockerBackend(
        DockerApi("unix:///var/run/docker.sock", transport=daemon.transport()),
        subnet_pool=POOL,
        subnet_prefix=PREFIX,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=USER,
        pids_limit=PIDS,
    )
    run_id = new_id("run")
    base = {LABEL_MANAGED: MANAGED_BY, LABEL_RUNNER: "local", LABEL_RUN: run_id, LABEL_FENCING: "1"}
    unlabelled = daemon.plant_container("oaf-box-unlabelled", {**base, LABEL_BOX: "box_a"})
    other = daemon.plant_container(
        "oaf-box-other", {**base, LABEL_BOX: "box_b", LABEL_INSTALL: "install-b"}
    )
    network = network_config(f"oaf-run-{run_id}-abc", run_id, "172.30.200.0/28")
    planted_network = daemon._create_network(network).json()["Id"]  # noqa: SLF001

    assert await bare.list_boxes() == []
    assert not await bare.run_has_box(run_id)
    assert await bare.run_networks() == []
    await bare.abandon_run(run_id, "box_a")
    await bare.abandon_run(run_id, "box_b")

    assert unlabelled in daemon.containers and other in daemon.containers
    assert planted_network in daemon.networks
    # Control: what it started itself it does find and remove.
    _, box = await started(bare)
    assert [b.ref for b in await bare.list_boxes()] == [box.ref]
    await bare.destroy_box(box)  # type: ignore[arg-type]
    assert box.ref not in daemon.containers
    assert unlabelled in daemon.containers and other in daemon.containers
