# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``M10BackendSuite`` isolation names against a **real** Docker daemon.

**These require a Docker host and are deselected by default** (``-m "not docker"`` in
``pyproject.toml``), so ``uv run pytest -q`` neither runs nor skips them -- the default count stays
at zero skipped. Run them on a development machine with memory to spare, never on a
constrained one:

```
uv run pytest tests/contract/test_m10_real.py -m docker -v
```

Why they are separate from ``tests/boxes``, which cover the same ground. Those read the body the
backend sends the daemon, so they prove it **asks** for every part of rule 3. Nothing about them
can prove the kernel honours it: that an ``Internal`` network really has no route off its subnet,
that ``CapDrop: ALL`` really removes ``NET_RAW``, that a read-only root really refuses a write.
Only a process inside a real box can see those, and that is what each name here does.

``test_negative_control_box_on_shared_network_reaches_sibling`` is the instrument's own control.
Every isolation name here asserts that a connection **fails**, and a connection fails for many
reasons that have nothing to do with isolation -- a wrong port, a probe that never ran, an image
with no network tools in it. The control puts two boxes on one shared network and requires the
same probe to **succeed**. Without it, a probe that could never connect to anything would make
every other name in this file pass.
"""

import asyncio
import ipaddress
import os
import secrets
import socket
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.contracts.m10_runner import Limits
from oaf_kernel.ids import new_id

from oaf_runner.backends.docker import (
    LABEL_FENCING,
    LABEL_INSTALL,
    LABEL_MANAGED,
    LABEL_RUN,
    LABEL_RUNNER,
    MANAGED_BY,
    MANAGED_LABEL,
    DockerBackend,
    network_config,
)
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService, NullBrokerControl
from oaf_runner.boxes.store import BoxStore
from oaf_runner.health import CHECK_LISTEN_PORT, ProbeTarget, RunnerHealth, check_box_command
from oaf_runner.sweeper import BoxSweeper
from tests.boxes.doubles import RecordingBrokerControl, StubBrokerTokens, run_context, spec

pytestmark = pytest.mark.docker

# A tiny image with a shell, `nc` and `id`: BusyBox has all three. Overridable because an air-gapped
# host mirrors it elsewhere.
PROBE_IMAGE = os.environ.get("OAF_TEST_BOX_IMAGE", "busybox:1.36")
# A pool of its own, so a failed run of this file cannot collide with a runner on the same host.
TEST_POOL = os.environ.get("OAF_TEST_BOX_SUBNET_POOL", "172.31.240.0/20")
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
# Every container and network this file makes is named `oaf-probe-*` or carries the managed label,
# and is removed in the fixture's teardown (name them, remove them, touch nothing else).
PROBE_PREFIX = "oaf-probe-m10"
# This run's own runner and installation ids: the host may run other stacks, whose runners made
# managed objects with or without these labels, and this file touches none of them.
RUNNER_ID = f"oaf-probe-{secrets.token_hex(4)}"
INSTALL_ID = f"oaf-probe-install-{secrets.token_hex(4)}"
OWNED = [MANAGED_LABEL, f"{LABEL_RUNNER}={RUNNER_ID}", f"{LABEL_INSTALL}={INSTALL_ID}"]


def docker_host() -> str:
    return os.environ.get("OAF_TEST_DOCKER_HOST", "unix:///var/run/docker.sock")


@pytest.fixture(scope="module", autouse=True)
def daemon_is_there() -> None:
    """Fail, do not skip.

    A file selected with ``-m docker`` was selected on purpose. If the daemon is not there the
    answer is that the run could not be made, not that these passed -- a skip here reads as a
    green tick for the one claim this file exists to make.
    """
    # Synchronous, on a loop of its own: a module-scoped async fixture asks pytest-asyncio for a
    # function-scoped runner, which it refuses (ScopeMismatch) -- that refusal errored every name
    # in this file at setup.

    async def ping() -> bool:
        api = DockerApi(docker_host())
        try:
            return await api.ping()
        finally:
            await api.aclose()

    assert asyncio.run(ping()), (
        f"no Docker daemon at {docker_host()}; these tests were selected with -m docker, so "
        "a missing daemon is a failed run and not a skip"
    )


class RealHarness:
    def __init__(self, api: DockerApi, backend: DockerBackend, service: BoxService) -> None:
        self.api = api
        self.backend = backend
        self.service = service
        self.extra_networks: list[str] = []

    async def start(self, tenant_id: str | None = None) -> tuple[object, object]:
        """A started box and its backend object."""
        ctx = run_context(tenant_id=tenant_id)
        box = await self.service.start_box(ctx, spec(run_id=str(ctx.actor.id), image=PROBE_IMAGE))
        held = [b for b in await self.backend.list_boxes() if b.run_id == box.run_id]
        assert len(held) == 1
        return box, held[0]

    async def reaches(self, box_ref: str, address: str, port: int) -> bool:
        """Whether a TCP connection from inside the box to ``address:port`` succeeds.

        ``nc -w 2 -z`` and the exit code, not the output: output can be empty for a reason that
        is not a refusal.
        """
        code, _ = await self.api.exec_run(box_ref, ["nc", "-w", "2", "-z", address, str(port)])
        return code == 0

    async def security(self, box_ref: str) -> dict[str, object]:
        inspected = await self.api.inspect_container(box_ref)
        uid_code, uid_out = await self.api.exec_run(box_ref, ["id", "-u"])
        caps_code, caps_out = await self.api.exec_run(box_ref, ["cat", "/proc/self/status"])
        assert uid_code == 0 and caps_code == 0, "the probe itself did not run"
        effective = ""
        for line in caps_out.decode(errors="replace").splitlines():
            if line.startswith("CapEff:"):
                effective = line.split()[1]
        return {
            "uid": int(uid_out.decode().strip()),
            "cap_eff": int(effective or "0", 16),
            "privileged": bool((inspected.get("HostConfig") or {}).get("Privileged")),
            "host_mounts": tuple(
                str(m.get("Source"))
                for m in (inspected.get("Mounts") or [])
                if m.get("Type") == "bind"
            ),
        }

    async def cleanup(self) -> None:
        for box in await self.backend.list_boxes():
            await self.backend.destroy_box(box)
        for network_id in self.extra_networks:
            await self.api.remove_network(network_id)
        for network in await self.api.list_networks(OWNED):
            await self.api.remove_network(str(network["Id"]))


@pytest.fixture
async def harness() -> AsyncIterator[RealHarness]:
    api = DockerApi(docker_host())
    backend = DockerBackend(
        api,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
        subnet_pool=TEST_POOL,
        subnet_prefix=28,
        broker_container=os.environ.get("OAF_TEST_BROKER_CONTAINER", ""),
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        # BusyBox has no box agent in it, so it is given something to do. A platform box image
        # runs its own entry point and gets no command (see DockerBackend).
        box_command=["sleep", "600"],
    )
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={PROBE_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        # No broker on the isolation host unless one is named: then there is nothing to open a
        # run on, and the recording control would refuse the start for a broker it cannot find.
        broker=RecordingBrokerControl() if backend.has_broker else NullBrokerControl(),
    )
    built = RealHarness(api, backend, service)
    try:
        yield built
    finally:
        await built.cleanup()
        await api.aclose()


# --- the negative control, first: it is what makes every other name here mean anything ----------


async def test_negative_control_box_on_shared_network_reaches_sibling(
    harness: RealHarness,
) -> None:
    """Two boxes on **one** network reach each other with the same probe the others use.

    If this fails, every "cannot reach" name in this file is worthless: the probe cannot connect
    to anything, so it would report isolation for a box with none.
    """
    shared = await harness.api.create_network(
        network_config(f"{PROBE_PREFIX}-shared", new_id("run"), "172.31.239.0/28")
    )
    harness.extra_networks.append(shared)
    first = await harness.api.create_container(
        f"{PROBE_PREFIX}-a",
        {
            "Image": PROBE_IMAGE,
            "Cmd": ["nc", "-l", "-p", "9", "-e", "/bin/true"],
            "HostConfig": {"NetworkMode": shared},
        },
    )
    second = await harness.api.create_container(
        f"{PROBE_PREFIX}-b",
        {"Image": PROBE_IMAGE, "Cmd": ["sleep", "600"], "HostConfig": {"NetworkMode": shared}},
    )
    await harness.api.start_container(first)
    await harness.api.start_container(second)
    try:
        inspected = await harness.api.inspect_container(first)
        address = next(
            n["IPAddress"]
            for n in (inspected["NetworkSettings"]["Networks"]).values()
            if n.get("IPAddress")
        )

        assert await harness.reaches(second, address, 9), (
            "the probe cannot reach a listener on its own network, so it cannot tell isolation "
            "from a broken probe"
        )
    finally:
        await harness.api.remove_container(first)
        await harness.api.remove_container(second)


# --- the isolation names -------------------------------------------------------------------------


async def test_box_cannot_reach_platform_database(harness: RealHarness) -> None:
    _, held = await harness.start()
    # The host's own address on a routable interface, where a platform Postgres would answer.
    assert not await harness.reaches(held.ref, _host_address(), 5432)  # type: ignore[attr-defined]


async def test_box_cannot_reach_another_tenants_box(harness: RealHarness) -> None:
    _, a = await harness.start(tenant_id="ten_" + "1" * 32)
    _, b = await harness.start(tenant_id="ten_" + "2" * 32)
    assert a.address and b.address  # type: ignore[attr-defined]

    assert not await harness.reaches(a.ref, b.address, 9)  # type: ignore[attr-defined]
    assert not await harness.reaches(b.ref, a.address, 9)  # type: ignore[attr-defined]
    # And they really are on different subnets, so "unreachable" is not "the same address twice".
    assert not ipaddress.ip_network(
        f"{a.address}/28",
        strict=False,  # type: ignore[attr-defined]
    ).overlaps(
        ipaddress.ip_network(f"{b.address}/28", strict=False)  # type: ignore[attr-defined]
    )


async def test_box_runs_unprivileged_without_net_raw(harness: RealHarness) -> None:
    _, held = await harness.start()

    security = await harness.security(held.ref)  # type: ignore[attr-defined]

    assert security["uid"] != 0
    # CAP_NET_RAW is bit 13 of the capability mask. Read from /proc/self/status inside the box,
    # not from the daemon's record of what was asked for.
    assert not int(security["cap_eff"]) & (1 << 13), "NET_RAW is in the box's effective set"
    assert int(security["cap_eff"]) == 0, "CapDrop ALL leaves an empty effective set"


async def test_box_has_no_host_mounts_or_privileged_mode(harness: RealHarness) -> None:
    _, held = await harness.start()

    security = await harness.security(held.ref)  # type: ignore[attr-defined]

    assert security["host_mounts"] == ()
    assert security["privileged"] is False
    # And the root filesystem really is read-only, which is what no-host-mounts is worth with.
    code, _ = await harness.api.exec_run(
        held.ref,
        ["sh", "-c", "touch /proof-of-write"],  # type: ignore[attr-defined]
    )
    assert code != 0, "the box wrote to its root filesystem"


async def test_run_token_only_in_tmpfs_not_in_env_or_inspect(harness: RealHarness) -> None:
    box, held = await harness.start()
    inspected = await harness.api.inspect_container(held.ref)  # type: ignore[attr-defined]

    code, written = await harness.api.exec_run(
        held.ref,
        ["cat", "/run/oaf/run_token"],  # type: ignore[attr-defined]
    )

    assert code == 0 and written.strip(), "the box cannot read its own run token"
    token = written.decode().strip()
    assert all(token not in value for value in inspected["Config"]["Env"])
    assert token not in str(inspected)
    # 0400, and on a tmpfs rather than the image.
    mode_code, mode = await harness.api.exec_run(
        held.ref,
        ["stat", "-c", "%a %u", "/run/oaf/run_token"],  # type: ignore[attr-defined]
    )
    assert mode_code == 0 and mode.decode().split() == ["400", "10001"]
    mount_code, mounts = await harness.api.exec_run(
        held.ref,
        ["sh", "-c", "grep ' /run/oaf ' /proc/mounts"],  # type: ignore[attr-defined]
    )
    assert mount_code == 0 and b"tmpfs" in mounts


async def test_stop_box_idempotent_removes_box_and_network(harness: RealHarness) -> None:
    box, held = await harness.start()
    ctx = harness.service.store.all()[0].ctx

    await harness.service.stop_box(ctx, box.id, "run_ended")  # type: ignore[attr-defined]
    await harness.service.stop_box(ctx, box.id, "run_ended")  # type: ignore[attr-defined]

    assert await harness.backend.list_boxes() == []
    assert await harness.api.list_networks(OWNED) == []
    assert (
        await harness.service.get_box(ctx, box.id)  # type: ignore[attr-defined]
    ).status == "gone"


async def _bridge_address(api: DockerApi, container: str) -> str:
    inspected = await api.inspect_container(container)
    return str(inspected["NetworkSettings"]["Networks"]["bridge"]["IPAddress"])


def _host_address() -> str:
    """This host's address on the interface that carries its default route.

    ``gethostbyname(gethostname())`` is not this: on a host with several addresses it answers one
    of them and on some it answers loopback. A connected UDP socket to a public address makes the
    kernel choose the source address of the default route without sending anything.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("198.51.100.1", 9))  # TEST-NET-2: routed nowhere, nothing is sent
        return str(probe.getsockname()[0])
    finally:
        probe.close()


# --- the runner check and the sweeper on a real daemon -------------------------------------------


class _StandInBrokerControl:
    """The broker's control channel for the stand-in broker below, which listens on every address
    it has: an open or a close has nothing to bind, and is recorded."""

    requires_address = True

    def __init__(self) -> None:
        self.opened: list[str] = []
        self.closed: list[str] = []

    async def open_run(self, tenant_id: str, run_id: str, routes: Any, listen_address: str,
                       broker_token: Any, *, box_id: str, stamp: int,
                       **_: Any) -> None:  # fmt: skip
        self.opened.append(box_id)

    async def drain(self, tenant_id: str, run_id: str) -> None:
        return None

    async def close_run(
        self, tenant_id: str, run_id: str, *, box_id: str, stamp: int, failed_start: bool = False
    ) -> None:
        self.closed.append(box_id)

    async def begin_input(
        self, tenant_id: str, run_id: str, *, box_id: str, input_seq: int, model_calls_used: int
    ) -> None:
        return None


@pytest.fixture
async def stand_in_broker() -> AsyncIterator[str]:
    """A container standing in for the broker: attached to each test network as the broker is, and
    listening on 8080 on every address it holds. Named ``oaf-probe-*`` and removed afterwards."""
    api = DockerApi(docker_host())
    name = f"{PROBE_PREFIX}-broker-{secrets.token_hex(3)}"
    container = await api.create_container(
        name,
        {
            "Image": PROBE_IMAGE,
            "Cmd": ["sh", "-c", f"while true; do nc -l -p {CHECK_LISTEN_PORT} -e true; done"],
        },
    )
    try:
        await api.start_container(container)
        yield name
    finally:
        await api.remove_container(container)
        await api.aclose()


def _health(
    api: DockerApi,
    targets: Any,
    broker: str = "",
    control: Any = None,
    confirm: Any = None,
) -> RunnerHealth:
    async def planted() -> list[ProbeTarget]:
        return targets() if callable(targets) else targets

    async def no_entries() -> int:
        return 0

    check = DockerBackend(
        api,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
        subnet_pool=TEST_POOL,
        subnet_prefix=28,
        broker_container=broker,
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        box_command=check_box_command(),
    )
    return RunnerHealth(
        api,
        check_backend=check,
        boxes=check,
        image=PROBE_IMAGE,
        targets=planted,
        capacity_bound=200,
        egress_entries=no_entries,
        broker=control if control is not None else _StandInBrokerControl(),
        broker_port=CHECK_LISTEN_PORT,
        pids_limit=256,
        **({"confirm": confirm} if confirm is not None else {}),
    )


async def test_runner_check_on_this_host_is_clean(
    harness: RealHarness, stand_in_broker: str
) -> None:
    """Two listeners this process really connects to -- this host's SSH port at its own address,
    and the stand-in broker's listener on the default bridge (a platform listener on another
    network) -- which a test box reaches neither of; the broker on its own network, which it does
    reach; and its cgroup and disk limits held. The check says so with no problem."""
    host = _host_address()
    bridge = await _bridge_address(harness.api, stand_in_broker)
    control = _StandInBrokerControl()
    health = _health(
        harness.api,
        [
            ProbeTarget("box_reached_host", host, 22),
            ProbeTarget("box_reached_internal_listener", bridge, CHECK_LISTEN_PORT),
        ],
        broker=stand_in_broker,
        control=control,
    )

    check = await health.runner_check()

    assert check.ok is True, check.problems
    assert len(control.opened) == 1 and control.closed == control.opened
    assert await harness.api.list_networks(OWNED) == []
    assert await harness.backend.list_boxes() == []


async def test_runner_check_reports_a_target_the_box_does_reach(
    harness: RealHarness, stand_in_broker: str
) -> None:
    """The check's own negative control on a real box: a target the box can reach -- the broker's
    listener on box A's own network -- planted as the database, must be reported. Without it a
    probe that connects to nothing would make the clean answer above mean nothing. The runner-side
    confirmation is the planted daemon's to test (``tests/test_health.py``); here it says yes, so
    the box-side probe is the only thing deciding."""
    api = harness.api

    async def on_box_networks() -> list[ProbeTarget]:
        inspected = await api.inspect_container(stand_in_broker)
        networks = inspected["NetworkSettings"]["Networks"]
        return [
            ProbeTarget("box_reached_database", n["IPAddress"], CHECK_LISTEN_PORT)
            for name, n in networks.items()
            # Both test networks: box A reaches the listener on its own and not on box B's.
            if name != "bridge" and n.get("IPAddress")
        ]

    async def accepts(address: str, port: int) -> bool:
        return True

    health = _health(api, [], broker=stand_in_broker, confirm=accepts)
    health._targets = on_box_networks  # noqa: SLF001 - read mid-check, once the boxes exist

    check = await health.runner_check()

    assert [p.code for p in check.problems] == ["box_reached_database"]


async def test_runner_check_with_the_docker_socket_hidden_reports_exactly_docker_unreachable() -> (
    None
):
    api = DockerApi("unix:///nonexistent/oaf-probe-docker.sock")
    try:
        check = await _health(api, []).runner_check()
    finally:
        await api.aclose()

    assert [p.code for p in check.problems] == ["docker_unreachable"]


async def test_runner_check_reports_a_broker_that_does_not_listen(harness: RealHarness) -> None:
    """A broker container on the network that answers nothing: ``broker_unreachable``, on a real
    box -- the broker probe's own negative control."""
    api = harness.api
    name = f"{PROBE_PREFIX}-mute-broker-{secrets.token_hex(3)}"
    container = await api.create_container(name, {"Image": PROBE_IMAGE, "Cmd": ["sleep", "600"]})
    try:
        await api.start_container(container)
        check = await _health(api, [], broker=name).runner_check()
    finally:
        await api.remove_container(container)

    assert [p.code for p in check.problems] == ["broker_unreachable"]


async def test_box_with_stale_claim_gone_after_one_sweeper_pass(harness: RealHarness) -> None:
    box, held = await harness.start()

    class NoClaimIsCurrent:
        async def claim_is_current(self, run_id: str, fencing: int) -> bool:
            return False

    sweeper = BoxSweeper(harness.backend, NoClaimIsCurrent())
    swept = await sweeper.sweep_once()

    assert sorted(row[2] for row in swept) == ["no_box", "stale_claim"]
    assert await harness.backend.list_boxes() == []
    assert await harness.api.list_networks(OWNED) == []


async def test_objects_without_this_installations_label_survive_a_real_sweeper_pass(
    harness: RealHarness,
) -> None:
    """(a) and (b) on a real daemon, over objects this test creates and removes itself: a box and
    network carrying this run's own runner id but no installation label, and a box carrying it
    with another installation's label. Run ids are fresh, so no other stack can hold them. M9
    answers "not current" for all of them, as it does for a run it never had; all of them stay,
    while this installation's own stale box (the control) goes."""
    planted: list[str] = []
    networks: list[str] = []
    ours, _ = await harness.start()
    try:
        for install in (None, "oaf-probe-install-other"):
            run_id = new_id("run")
            labels = {
                LABEL_MANAGED: MANAGED_BY,
                LABEL_RUNNER: RUNNER_ID,
                LABEL_RUN: run_id,
                LABEL_FENCING: "1",
            }
            if install is not None:
                labels[LABEL_INSTALL] = install
            name = f"{PROBE_PREFIX}-foreign-{secrets.token_hex(3)}"
            planted.append(
                await harness.api.create_container(
                    name, {"Image": PROBE_IMAGE, "Cmd": ["sleep", "600"], "Labels": labels}
                )
            )
            if install is None:
                networks.append(
                    await harness.api.create_network(
                        network_config(
                            f"{PROBE_PREFIX}-net-{secrets.token_hex(3)}",
                            run_id,
                            "172.31.255.240/28",
                            RUNNER_ID,
                        )
                    )
                )

        class NoClaimIsCurrent:
            async def claim_is_current(self, run_id: str, fencing: int) -> bool:
                return False

        swept = await BoxSweeper(harness.backend, NoClaimIsCurrent()).sweep_once()

        for container in planted:
            assert (await harness.api.inspect_container(container))["Id"] == container
        for network in networks:
            assert (await harness.api.inspect_network(network))["Id"] == network
        assert sorted(row[2] for row in swept) == ["no_box", "stale_claim"]
        assert all(b.run_id != ours.run_id for b in await harness.backend.list_boxes())
    finally:
        for container in planted:
            await harness.api.remove_container(container)
        for network in networks:
            await harness.api.remove_network(network)
