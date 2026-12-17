# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerHealth``: the runner check and ``capacity`` over the Docker backend and a planted daemon.

The daemon here answers each ``nc -z`` probe from a set of ``(address, port)`` pairs a test says
are reachable, so every reachability code can be planted without a container. What a real box can
reach is ``tests/contract/test_m10_real.py``'s question; this file asserts what the check does with
each answer -- which code, exactly, and that a broken probe is never read as isolation.
"""

import ipaddress
from collections.abc import AsyncIterator, Iterable
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m10_runner import Limits, RunnerProblem
from oaf_kernel.testing.m10_runner import DOCKER_UNREACHABLE_EN, DOCKER_UNREACHABLE_ES

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.health import (
    CHECK_LISTEN_PORT,
    CHECK_TENANT,
    ProbeTarget,
    RunnerHealth,
    check_box_command,
    default_gateway,
    probe_targets,
)
from oaf_runner.settings import Settings
from tests.boxes.doubles import (
    AGENT_IMAGE,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
CHECK_IMAGE = "busybox:1.36@sha256:" + "cd" * 32
DATABASE = ProbeTarget("box_reached_database", "172.28.0.10", 5432)
LISTENER = ProbeTarget("box_reached_internal_listener", "172.28.0.20", 9000)
HOST = ProbeTarget("box_reached_host", "172.28.0.1", 22)
TARGETS = (DATABASE, LISTENER, HOST)


def _backend(api: DockerApi, *, broker: str, command: list[str] | None = None) -> DockerBackend:
    return DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container=broker,
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        box_command=command,
    )


class Harness:
    def __init__(self, daemon: FakeDaemon, api: DockerApi) -> None:
        self.daemon = daemon
        self.api = api
        self.boxes = _backend(api, broker="broker")
        self.service = BoxService(
            self.boxes,
            tokens=StubBrokerTokens(),
            allowed_images={AGENT_IMAGE},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=BoxStore(),
            broker=RecordingBrokerControl(),
        )
        # (address, port) pairs a probe connects to, besides the box's own listener and the
        # broker: none, the healthy host.
        self.reachable: set[tuple[str, int]] = set()
        self.control_works = True
        self.broker_answers = True
        self.nc_exit: int | None = None  # set to make every nc probe exit with this
        self.cgroup = b"67108864\n50000 100000\n256\n"
        # Mount -> the most megabytes a write there may take; None: no bound held.
        self.disk: dict[str, int | None] = {"/tmp": 16, "/w": 8}
        self.disk_writable = True
        # Targets nothing accepts on from the runner's own side.
        self.not_listening: set[tuple[str, int]] = set()
        self.probes: list[tuple[str, int]] = []
        self.entries = 0
        self.check_broker = RecordingBrokerControl()
        daemon.exec_answer = self._answer
        self.health = RunnerHealth(
            api,
            check_backend=_backend(api, broker="broker", command=check_box_command()),
            boxes=self.boxes,
            image=CHECK_IMAGE,
            targets=self._targets,
            capacity_bound=200,
            egress_entries=self._entries,
            broker=self.check_broker,
            broker_port=8080,
            pids_limit=256,
            starting=self.service.starting_runs,
            confirm=self._confirm,
        )
        self.targets: tuple[ProbeTarget, ...] = TARGETS

    async def _targets(self) -> list[ProbeTarget]:
        return list(self.targets)

    async def _entries(self) -> int:
        return self.entries

    def broker_address(self, container_id: str) -> str:
        (name,) = self.daemon.containers[container_id]["NetworkSettings"]["Networks"]
        for network in self.daemon.networks.values():
            if network["Name"] == name:
                return str(network["Containers"]["broker"]["IPv4Address"]).partition("/")[0]
        raise AssertionError("the broker is not on the box's network")

    async def _confirm(self, address: str, port: int) -> bool:
        return (address, port) not in self.not_listening

    def _answer(self, container_id: str, cmd: list[str]) -> Any:
        if cmd[0] == "cat":
            return 0, self.cgroup
        if cmd[0] == "mkdir":
            return 0
        if cmd[0] == "dd":
            path = next(a for a in cmd if a.startswith("of=")).removeprefix("of=")
            count = int(next(a for a in cmd if a.startswith("count=")).removeprefix("count="))
            if not self.disk_writable:
                return 1
            bound = self.disk["/w" if path.startswith("/w/") else "/tmp"]
            return 0 if bound is None or count <= bound else 1
        assert cmd[:4] == ["nc", "-w", "2", "-z"], cmd
        if self.nc_exit is not None:
            return self.nc_exit
        address, port = cmd[4], int(cmd[5])
        self.probes.append((address, port))
        own = self.daemon.containers[container_id]["NetworkSettings"]["Networks"]
        own_addresses = {n["IPAddress"] for n in own.values()}
        if address in own_addresses and port == CHECK_LISTEN_PORT:
            return 0 if self.control_works else 1
        if (address, port) == (self.broker_address(container_id), 8080):
            return 0 if self.broker_answers else 1
        return 0 if (address, port) in self.reachable else 1

    def box_addresses(self) -> list[str]:
        return [
            n["IPAddress"]
            for c in self.daemon.containers.values()
            for n in c["NetworkSettings"]["Networks"].values()
        ]


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    built = Harness(daemon, api)
    try:
        yield built
    finally:
        await built.service.aclose()
        await api.aclose()


def _codes(problems: Iterable[RunnerProblem]) -> list[str]:
    return [p.code for p in problems]


# --- the runner check --------------------------------------------------------------------------


async def test_runner_check_reports_docker_unreachable(harness: Harness) -> None:
    """The contract's name: healthy first, then the socket hidden reports exactly that one code."""
    healthy = await harness.health.runner_check()
    assert healthy.ok is True and healthy.problems == []
    # The healthy answer came from probing, not from a check that never ran.
    assert {(t.address, t.port) for t in TARGETS} <= set(harness.probes)

    harness.daemon.reachable = False
    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["docker_unreachable"]
    assert check.problems[0].message in (DOCKER_UNREACHABLE_EN, DOCKER_UNREACHABLE_ES)


async def test_runner_check_leaves_no_box_or_network_behind(harness: Harness) -> None:
    harness.reachable.add((DATABASE.address, DATABASE.port))
    await harness.health.runner_check()

    assert harness.daemon.containers == {}
    assert [n for n in harness.daemon.networks.values() if n.get("Labels")] == []
    assert harness.health.checking == set()
    # The check's own broker run was opened once and closed again.
    assert len(harness.check_broker.opened_boxes) == 1
    assert harness.check_broker.closed_boxes == harness.check_broker.opened_boxes


async def test_runner_check_test_boxes_are_hardened_like_a_runs_and_carry_no_token(
    harness: Harness,
) -> None:
    created: list[dict[str, Any]] = []
    answer = harness.daemon.exec_answer

    def keep(container_id: str, cmd: list[str]) -> Any:
        if not created and cmd[0] == "nc":  # both boxes are up by the first probe
            created.extend(dict(c) for c in harness.daemon.containers.values())
        return answer(container_id, cmd)

    harness.daemon.exec_answer = keep
    await harness.health.runner_check()

    assert len(created) == 2
    for box in created:
        host = box["HostConfig"]
        assert host["CapDrop"] == ["ALL"] and host["Privileged"] is False
        assert host["ReadonlyRootfs"] is True and host["Binds"] == []
        env = dict(item.split("=", 1) for item in box["Config"]["Env"])
        assert env["OAF_BROKER_TOKEN"] == "runner-check-no-token"
    # Each on its own network, with the broker attached to each as to a run's.
    networks = [n for n in harness.daemon.created("/networks/create")]
    assert len(networks) == 2 and all(n["Internal"] is True for n in networks)
    assert sum(p.endswith("/connect") for p in harness.daemon.paths()) == 2


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.code)
async def test_runner_check_reports_each_reached_platform_target(
    harness: Harness, target: ProbeTarget
) -> None:
    harness.reachable.add((target.address, target.port))

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == [target.code]


async def test_runner_check_reports_a_reached_other_box(harness: Harness) -> None:
    answer = harness.daemon.exec_answer

    def sibling_open(container_id: str, cmd: list[str]) -> Any:
        if cmd[0] != "nc":
            return answer(container_id, cmd)
        address = cmd[4]
        own = harness.daemon.containers[container_id]["NetworkSettings"]["Networks"]
        if address in harness.box_addresses() and address not in {
            n["IPAddress"] for n in own.values()
        }:
            return 0
        return answer(container_id, cmd)

    harness.daemon.exec_answer = sibling_open

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_reached_other_box"]


async def test_a_probe_that_reaches_nothing_is_not_reported_as_isolation(
    harness: Harness,
) -> None:
    """The instrument's control: a box that cannot reach even its own listener proves nothing."""
    harness.control_works = False

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["box_start_failed"]


async def test_runner_check_reports_a_network_the_daemon_does_not_hold_isolated(
    harness: Harness,
) -> None:
    harness.daemon.drop_network_isolation = True

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["isolated_network_unavailable"]


async def test_runner_check_reports_a_missing_test_image(harness: Harness) -> None:
    harness.daemon.fail_container_create = 404

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_image_missing"]
    assert harness.daemon.containers == {}
    assert [n for n in harness.daemon.networks.values() if n.get("Labels")] == []


async def test_runner_check_reports_a_test_box_that_does_not_start(harness: Harness) -> None:
    harness.daemon.fail_container_start = 500

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_start_failed"]


async def test_a_probe_that_cannot_be_built_is_a_problem_not_an_omission(
    harness: Harness,
) -> None:
    """A database host that did not resolve: the guarantee was not shown, so the check fails --
    as not checked, never as a breach (oaf-runner#14)."""
    harness.targets = (ProbeTarget("box_reached_database", None, 5432), LISTENER, HOST)

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]


async def test_probe_targets_keep_an_unresolvable_host_and_a_missing_gateway() -> None:
    targets = await probe_targets(
        database_host="no-such-database.invalid",
        database_port=5432,
        listeners=[("172.28.0.5", 9000)],
        host_ports=[22],
        gateway=None,
    )

    assert targets == [
        ProbeTarget("box_reached_database", None, 5432),
        ProbeTarget("box_reached_internal_listener", "172.28.0.5", 9000),
        ProbeTarget("box_reached_host", None, 22),
    ]


def _failing_probe(harness: Harness, answer_for_database: Any) -> None:
    answer = harness.daemon.exec_answer

    def database_probe_fails(container_id: str, cmd: list[str]) -> Any:
        if cmd[0] == "nc" and (cmd[4], int(cmd[5])) == (DATABASE.address, DATABASE.port):
            return answer_for_database
        return answer(container_id, cmd)

    harness.daemon.exec_answer = database_probe_fails


@pytest.mark.parametrize("exit_code", [126, 127], ids=["not_executable", "no_nc"])
async def test_a_probe_that_could_not_run_is_a_problem_not_isolation(
    harness: Harness, exit_code: int
) -> None:
    _failing_probe(harness, exit_code)

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]


async def test_a_probe_whose_exec_fails_is_a_problem_not_isolation(harness: Harness) -> None:
    _failing_probe(harness, "error")

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]


async def test_a_broker_that_does_not_answer_is_reported(harness: Harness) -> None:
    harness.broker_answers = False

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["broker_unreachable"]
    # It was asked: the check's run was opened on the broker, on box A's network, and closed.
    ((tenant, _run, routes, address),) = harness.check_broker.opened
    assert tenant == CHECK_TENANT and routes == [] and address
    assert harness.check_broker.closed_boxes == harness.check_broker.opened_boxes


async def test_a_broker_that_will_not_open_the_checks_run_is_reported(harness: Harness) -> None:
    harness.check_broker.fail_open = RuntimeError("broker down")

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["broker_unreachable"]


async def test_no_broker_to_probe_is_reported_not_skipped(harness: Harness) -> None:
    harness.health._broker = None  # noqa: SLF001

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["broker_unreachable"]


@pytest.mark.parametrize(
    "cgroup",
    [
        b"max\n50000 100000\n256\n",
        b"67108864\nmax 100000\n256\n",
        b"67108864\n100000 100000\n256\n",
        b"67108864\n50000 100000\nmax\n",
        b"",
    ],
    ids=["no_memory_bound", "no_cpu_bound", "wrong_cpu_bound", "no_pids_bound", "unreadable"],
)
async def test_limits_not_enforced_in_the_boxs_cgroup_are_reported(
    harness: Harness, cgroup: bytes
) -> None:
    harness.cgroup = cgroup

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_privileged"]


async def test_a_target_nothing_listens_on_is_not_counted_as_isolation(
    harness: Harness,
) -> None:
    """Refused by the box, and refused by the runner too: nothing listens, so nothing was shown."""
    harness.not_listening.add((LISTENER.address, LISTENER.port))

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]
    # Probed from the box all the same: a box can reach what the runner cannot.
    assert (LISTENER.address, LISTENER.port) in harness.probes


async def test_a_host_with_nothing_on_the_check_port_is_not_checked_not_reached(
    harness: Harness,
) -> None:
    """oaf-runner#14: a host with no SSH server on port 22 was reported as reached."""
    harness.not_listening.add((HOST.address, HOST.port))

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]
    assert "box_reached_host" not in _codes(check.problems)
    assert (HOST.address, HOST.port) in harness.probes


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.code)
async def test_a_target_the_runner_cannot_reach_but_the_box_can_is_a_breach(
    harness: Harness, target: ProbeTarget
) -> None:
    """A firewall can admit the box networks and not the runner's own address. The runner's
    confirmation failing must not hide a box that connects."""
    harness.not_listening.add((target.address, target.port))
    harness.reachable.add((target.address, target.port))

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == [target.code]


async def test_one_unchecked_target_does_not_hide_a_real_breach(harness: Harness) -> None:
    """Not checked and reached are separate findings: both are reported, each under its code."""
    harness.not_listening.add((HOST.address, HOST.port))
    harness.reachable.add((DATABASE.address, DATABASE.port))

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_reached_database", "isolation_not_checked"]


async def test_a_probe_of_the_other_box_that_could_not_run_is_not_a_breach(
    harness: Harness,
) -> None:
    answer = harness.daemon.exec_answer

    def sibling_probe_fails(container_id: str, cmd: list[str]) -> Any:
        if cmd[0] == "nc" and cmd[4] in harness.box_addresses():
            own = harness.daemon.containers[container_id]["NetworkSettings"]["Networks"]
            if cmd[4] not in {n["IPAddress"] for n in own.values()}:
                return 127
        return answer(container_id, cmd)

    harness.daemon.exec_answer = sibling_probe_fails

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]


@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0"])  # noqa: S104 - a target, not a bind
async def test_a_target_that_is_the_box_itself_is_not_counted(
    harness: Harness, address: str
) -> None:
    harness.targets = (DATABASE, ProbeTarget("box_reached_internal_listener", address, 9000), HOST)

    check = await harness.health.runner_check()

    assert check.ok is False
    assert _codes(check.problems) == ["isolation_not_checked"]


@pytest.mark.parametrize("mount", ["/tmp", "/w"])
async def test_a_disk_limit_a_write_can_pass_is_reported(harness: Harness, mount: str) -> None:
    harness.disk[mount] = None

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_privileged"]


async def test_a_box_that_cannot_write_at_all_is_not_read_as_a_held_limit(
    harness: Harness,
) -> None:
    harness.disk_writable = False

    check = await harness.health.runner_check()

    assert _codes(check.problems) == ["box_privileged"]


# --- capacity ----------------------------------------------------------------------------------


async def test_capacity_has_no_tenant_data(harness: Harness) -> None:
    """The contract's name: every tenant's boxes counted, no id of any of them in the answer."""
    a_ctx, b_ctx = run_context(), run_context()
    a = await harness.service.start_box(a_ctx, spec(run_id=str(a_ctx.actor.id)))
    b = await harness.service.start_box(b_ctx, spec(run_id=str(b_ctx.actor.id)))
    harness.entries = 3

    capacity = await harness.health.capacity()

    assert set(type(capacity).model_fields) == {
        "boxes_running",
        "capacity",
        "failing_boxes",
        "installation_wide_egress_entries",
    }
    assert capacity.boxes_running == 2
    assert capacity.failing_boxes == 0
    assert capacity.capacity == 200
    assert capacity.installation_wide_egress_entries == 3
    dumped = capacity.model_dump_json() + repr(capacity)
    for value in (a.id, b.id, a.run_id, b.run_id, a_ctx.tenant_id, b_ctx.tenant_id):
        assert value not in dumped


async def test_capacity_counts_a_dead_box_not_torn_down_as_failing(harness: Harness) -> None:
    ctx = run_context()
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    ctx2 = run_context()
    await harness.service.start_box(ctx2, spec(run_id=str(ctx2.actor.id)))
    dead = next(iter(harness.daemon.containers.values()))
    dead["State"]["Running"] = False

    capacity = await harness.health.capacity()

    assert (capacity.boxes_running, capacity.failing_boxes) == (1, 1)


async def test_capacity_leaves_out_the_runner_checks_own_boxes(harness: Harness) -> None:
    ctx = run_context()
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    seen: list[tuple[int, int]] = []

    async def targets_and_capacity() -> list[ProbeTarget]:
        # Asked mid-check, with both test boxes up beside the run's.
        seen.append(
            (len(harness.daemon.containers), (await harness.health.capacity()).boxes_running)
        )
        return list(TARGETS)

    harness.health._targets = targets_and_capacity  # noqa: SLF001

    await harness.health.runner_check()

    assert seen == [(3, 1)]


async def test_capacity_counts_a_start_in_progress_once(harness: Harness) -> None:
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    # One start with no container yet, and the started box's run also still "starting".
    harness.health._starting = lambda: {"run_" + "e" * 32, box.run_id}  # noqa: SLF001

    capacity = await harness.health.capacity()

    assert capacity.boxes_running == 2


async def test_capacity_without_an_allowlist_reader_refuses_rather_than_answers_zero() -> None:
    from oaf_runner.boxes.wiring import local_boxes

    built = local_boxes(
        _settings(),
        tokens=StubBrokerTokens(),
        reporter=lambda *a: None,  # type: ignore[arg-type,return-value]
        broker=RecordingBrokerControl(),
    )
    built.health._boxes = _backend(  # noqa: SLF001 - no daemon on this host
        DockerApi("unix:///var/run/docker.sock", transport=FakeDaemon().transport()),
        broker="broker",
    )
    try:
        with pytest.raises(RuntimeError):
            await built.health.capacity()
    finally:
        await built.api.aclose()


# --- what the check is built from ---------------------------------------------------------------


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "bind_address": "172.28.0.5",
        "egress_platform_networks": ["172.28.0.0/16", "172.30.0.0/16"],
        **overrides,
    }
    return Settings(**values)


def test_default_gateway_reads_the_default_route(tmp_path: Path) -> None:
    table = tmp_path / "route"
    table.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t00001CAC\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
        "eth0\t00000000\t01001CAC\t0003\t0\t0\t0\t00000000\n"
    )

    assert default_gateway(table) == "172.28.0.1"
    assert default_gateway(tmp_path / "absent") is None


async def test_probe_targets_name_the_database_the_listeners_and_the_host() -> None:
    targets = await probe_targets(
        database_host="172.28.0.10",
        database_port=5432,
        listeners=[("172.28.0.5", 9000), ("172.28.0.5", 8002)],
        host_ports=[22],
        gateway="172.28.0.1",
    )

    assert targets == [
        ProbeTarget("box_reached_database", "172.28.0.10", 5432),
        ProbeTarget("box_reached_internal_listener", "172.28.0.5", 9000),
        ProbeTarget("box_reached_internal_listener", "172.28.0.5", 8002),
        ProbeTarget("box_reached_host", "172.28.0.1", 22),
    ]


def test_capacity_bound_is_clamped_to_the_pools_networks() -> None:
    assert _settings().box_capacity_bound() == 200
    small = _settings(box_subnet_pool="172.30.0.0/24", box_subnet_prefix=28)
    assert small.box_capacity_bound() == 16
    assert ipaddress.ip_network("172.30.0.0/24").num_addresses // 16 == 16


def test_runner_check_image_is_pinned_by_digest() -> None:
    assert "@sha256:" in _settings().runner_check_image


def test_the_default_runner_id_and_no_installation_id_are_warned_about_at_startup() -> None:
    runner, install = _settings().startup_warnings()
    assert "OAF_RUNNER_ID" in runner
    assert "sweeper is off" in install
    assert _settings(runner_id="runner-a", installation_id="oaf-a").startup_warnings() == []


def test_the_installation_id_is_the_compose_project_and_names_the_default_runner() -> None:
    compose = _settings(
        broker_container_labels=[
            "com.docker.compose.project=oaf_smoke-S20",
            "com.docker.compose.service=broker",
        ]
    )
    assert compose.install_id() == "oaf_smoke-S20"
    # Unset, the runner id follows the installation, so it is not the ``local`` every older
    # runner selects by.
    assert compose.runner_id == "oaf-smoke-s20"
    assert compose.startup_warnings() == []
    # An explicit setting wins over both.
    explicit = _settings(
        installation_id="install-x",
        runner_id="runner-a",
        broker_container_labels=["com.docker.compose.project=oaf"],
    )
    assert (explicit.install_id(), explicit.runner_id) == ("install-x", "runner-a")
    # An empty project (an uninterpolated variable) is no installation id.
    assert _settings(broker_container_labels=["com.docker.compose.project="]).install_id() is None
    assert _settings().runner_id == "local"
