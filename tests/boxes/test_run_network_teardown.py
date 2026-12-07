# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One start attempt's teardown takes its own network and no other (oaf-runner#110).

A run can have two attempts at once: a live box, and a replacement starting beside it, each on
its own network. ``destroy_box`` and ``abandon_run`` used to remove every network carrying the
run's label, detaching the broker from each first -- so tearing down one attempt detached the
broker from the other's network, cutting that box off even though the daemon then refused to
remove a network a running box was still on. The fake daemon reports a running box as an
endpoint of its network and refuses to remove it, as a real daemon does.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m10_runner import Limits, ResolvedBoxSpec
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.backends.docker import LABEL_BOX, LABEL_RUN, DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from tests.boxes.doubles import TEST_INSTALL, spec
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)


@pytest.fixture
def daemon() -> FakeDaemon:
    return FakeDaemon()


@pytest.fixture
async def backend(daemon: FakeDaemon) -> AsyncIterator[DockerBackend]:
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    try:
        yield DockerBackend(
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
    finally:
        await api.aclose()


async def _box(backend: DockerBackend, run_id: str, box_id: str | None, fencing: int) -> object:
    resolved = ResolvedBoxSpec.resolve(spec(run_id=run_id, fencing=fencing), MAXIMUM)
    backend.stage_run(run_id, SecretStr("brk_planted_token"), box_id=box_id)
    network = await backend.create_network(run_id, box_id=box_id)
    return await backend.create_box(resolved, network)


def _broker_on(daemon: FakeDaemon, network_id: str) -> bool:
    return "broker" in (daemon.networks[network_id].get("Containers") or {})


def _network_of(daemon: FakeDaemon, box_id: str) -> str:
    [found] = [
        nid
        for nid, n in daemon.networks.items()
        if (n.get("Labels") or {}).get(LABEL_BOX) == box_id
    ]
    return found


async def test_abandoning_a_failed_attempt_leaves_the_live_boxs_network_and_broker(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    run_id = new_id("run")
    await _box(backend, run_id, "box_live", 1)
    live_net = _network_of(daemon, "box_live")
    await backend.create_network(run_id, box_id="box_failed")  # the replacement got no further
    failed_net = _network_of(daemon, "box_failed")

    await backend.abandon_run(run_id, "box_failed")

    assert failed_net not in daemon.networks
    assert live_net in daemon.networks
    assert _broker_on(daemon, live_net), "the broker was detached from the live box's network"


async def test_destroying_the_old_box_leaves_a_replacements_network_mid_start(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """The other direction: the replacement's network exists, its box not yet -- nothing but the
    broker is on it -- and the old box is stopped. The label keeps it."""
    run_id = new_id("run")
    old = await _box(backend, run_id, "box_old", 1)
    old_net = _network_of(daemon, "box_old")
    await backend.create_network(run_id, box_id="box_new")
    new_net = _network_of(daemon, "box_new")

    await backend.destroy_box(old)  # type: ignore[arg-type]

    assert old_net not in daemon.networks
    assert new_net in daemon.networks and _broker_on(daemon, new_net)


async def test_an_unlabelled_network_a_box_still_runs_on_is_left(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """A network an earlier runner made carries the run label only. While a box runs on it, the
    endpoint check keeps it -- and the broker on it."""
    run_id = new_id("run")
    await _box(backend, run_id, None, 1)
    [legacy_net] = list(daemon.networks)
    assert LABEL_BOX not in (daemon.networks[legacy_net].get("Labels") or {})
    await backend.create_network(run_id, box_id="box_failed")

    await backend.abandon_run(run_id, "box_failed")

    assert legacy_net in daemon.networks and _broker_on(daemon, legacy_net)
    assert [n for n in daemon.networks if n != legacy_net] == []


async def test_alone_the_runs_networks_still_all_go(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """The control: the attempt's own network, and an empty one an earlier runner left, both go,
    the broker detached from each first."""
    run_id = new_id("run")
    box = await _box(backend, run_id, "box_only", 1)
    await backend.create_network(run_id)  # a leftover with the run label only, nothing on it
    assert len([n for n in daemon.networks.values() if n["Labels"][LABEL_RUN] == run_id]) == 2

    await backend.destroy_box(box)  # type: ignore[arg-type]

    assert daemon.networks == {}


async def test_a_teardown_that_cannot_say_its_attempt_never_takes_a_labelled_network(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """Review round 1 of the follow-up: the old box's container is gone and this process never
    made it (a restart), so its attempt cannot be read. A replacement's network, labelled and with
    nothing but the broker on it yet, must still be left; the sweeper takes orphans later."""
    run_id = new_id("run")
    old = await _box(backend, run_id, "box_old", 1)
    await backend.create_network(run_id, box_id="box_new")
    new_net = _network_of(daemon, "box_new")
    del daemon.containers[old.ref]  # type: ignore[attr-defined]
    backend._box_ids.clear()  # as after a restart: nothing remembered

    await backend.destroy_box(old)  # type: ignore[arg-type]

    assert new_net in daemon.networks and _broker_on(daemon, new_net)


async def test_a_vanished_box_this_process_made_still_takes_its_own_network(
    backend: DockerBackend, daemon: FakeDaemon
) -> None:
    """The control: the container is gone but this process made it, so its attempt is known and
    its own network goes."""
    run_id = new_id("run")
    box = await _box(backend, run_id, "box_only", 1)
    own = _network_of(daemon, "box_only")
    del daemon.containers[box.ref]  # type: ignore[attr-defined]

    await backend.destroy_box(box)  # type: ignore[arg-type]

    assert own not in daemon.networks
