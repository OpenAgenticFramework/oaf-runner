# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The box sweeper and the reconciliation after a restart, over the Docker backend and a planted
daemon.

M9's ``claim_is_current`` is a table of the claims a test says are current; everything else is the
real ``BoxService`` and ``DockerBackend``. A "restart" is a second service and store over the same
daemon: the containers and networks the first process made are still there, and nothing in memory
is.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.contracts.m10_runner import Box, Limits

from oaf_runner.backends.docker import (
    LABEL_FENCING,
    LABEL_INSTALL,
    LABEL_MANAGED,
    LABEL_RUN,
    LABEL_RUNNER,
    MANAGED_BY,
    DockerBackend,
    network_config,
)
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.events import BoxEventWatcher
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.sweeper import BoxSweeper
from tests.boxes.doubles import (
    AGENT_IMAGE,
    RecordingBrokerControl,
    RecordingReporter,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
# This installation's id, and another installation on the same daemon.
INSTALL = "oaf-install-a"
OTHER_INSTALL = "oaf-install-b"


class Claims:
    """M9's ``claim_is_current``: current exactly for the (run, fencing) pairs in ``current``."""

    def __init__(self) -> None:
        self.current: set[tuple[str, int]] = set()
        self.down = False
        self.asked: list[tuple[str, int]] = []

    async def claim_is_current(self, run_id: str, fencing: int) -> bool:
        self.asked.append((run_id, fencing))
        if self.down:
            raise ConnectionError("M9 is not answering")
        return (run_id, fencing) in self.current


class Process:
    """One runner process: a service, its store and its sweeper, over a shared daemon."""

    def __init__(self, api: DockerApi, claims: Claims) -> None:
        self.backend = DockerBackend(
            api,
            subnet_pool="172.30.0.0/16",
            subnet_prefix=28,
            broker_container="broker",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user="10001:10001",
            pids_limit=256,
            install_id=INSTALL,
        )
        self.store = BoxStore()
        self.broker = RecordingBrokerControl()
        self.service = BoxService(
            self.backend,
            tokens=StubBrokerTokens(),
            allowed_images={AGENT_IMAGE},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=self.store,
            broker=self.broker,
        )

        def box_id_of(ref: str) -> str | None:
            record = self.store.by_ref(ref)
            return record.box.id if record is not None else None

        self.sweeper = BoxSweeper(
            self.backend,
            claims,
            busy=self.service.starting_runs,
            box_id_of=box_id_of,
            on_swept=self.service.forget_swept,
            interval_s=0.01,
            unwritten=self.service.unwritten,
        )


class Harness:
    def __init__(self) -> None:
        self.daemon = FakeDaemon()
        self.api = DockerApi("unix:///var/run/docker.sock", transport=self.daemon.transport())
        self.claims = Claims()
        self.process = Process(self.api, self.claims)
        self.run_tenants: dict[str, str] = {}

    async def start(self, *, run_id: str | None = None, fencing: int = 1) -> tuple[Box, Any]:
        # A run belongs to one tenant: a later claim of the same run is under that tenant too.
        ctx = run_context(tenant_id=self.run_tenants.get(run_id or ""), run_id=run_id)
        self.run_tenants[str(ctx.actor.id)] = ctx.tenant_id
        box = await self.process.service.start_box(
            ctx, spec(run_id=str(ctx.actor.id), fencing=fencing)
        )
        self.claims.current.add((box.run_id, fencing))
        return box, ctx

    def restart(self) -> Process:
        self.process = Process(self.api, self.claims)
        return self.process

    def containers_of(self, run_id: str) -> list[dict[str, Any]]:
        return [
            c
            for c in self.daemon.containers.values()
            if (c["Config"]["Labels"] or {}).get(LABEL_RUN) == run_id
        ]

    def networks_of(self, run_id: str) -> list[dict[str, Any]]:
        return [
            n
            for n in self.daemon.networks.values()
            if (n.get("Labels") or {}).get(LABEL_RUN) == run_id
        ]


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    built = Harness()
    try:
        yield built
    finally:
        await built.process.sweeper.stop()
        await built.process.service.aclose()
        await built.api.aclose()


async def test_sweeper_removes_box_with_stale_claim_and_its_network(harness: Harness) -> None:
    stale, _ = await harness.start()
    live, _ = await harness.start()
    harness.claims.current.discard((stale.run_id, 1))

    swept = await harness.process.sweeper.sweep_once()

    assert harness.containers_of(stale.run_id) == [] and harness.networks_of(stale.run_id) == []
    # Control: the box whose claim is current, and its network, are untouched.
    assert len(harness.containers_of(live.run_id)) == 1
    assert len(harness.networks_of(live.run_id)) == 1
    assert sorted(row[2] for row in swept) == ["no_box", "stale_claim"]
    assert [row[0] for row in swept if row[2] == "stale_claim"] == [stale.id]


async def test_sweeper_claims_rows_without_tenant_data(harness: Harness) -> None:
    box, ctx = await harness.start()
    harness.claims.current.clear()

    swept = await harness.process.sweeper.sweep_once()

    assert [row[0] for row in swept if row[0] is not None] == [box.id]
    for row in swept:
        assert type(row) is tuple and len(row) == 3
        assert all(v is None or isinstance(v, str) for v in row)
        for secret in (ctx.tenant_id, box.run_id):
            assert secret not in repr(row)


async def test_a_swept_box_is_gone_closed_on_the_broker_and_not_reported_to_m9(
    harness: Harness,
) -> None:
    box, ctx = await harness.start()
    reporter = RecordingReporter()
    watcher = BoxEventWatcher(harness.api, harness.process.store, reporter)
    harness.claims.current.clear()

    await harness.process.sweeper.sweep_once()
    # What the watcher would do with the container's death, now that it is gone.
    record = harness.process.store.all()[0]
    await watcher.handle({"Action": "die", "id": record.backend.ref, "Actor": {}})

    assert (await harness.process.service.get_box(ctx, box.id)).status == "gone"
    assert harness.process.broker.closed_boxes == [box.id]
    assert reporter.reports == []


async def test_a_pass_reports_an_exited_box_whose_claim_is_current(harness: Harness) -> None:
    """oaf-runner#47: the container exited and is still there, and its claim is current, so no
    other step of a pass touches it. Its report failed once; the next pass delivers it."""
    box, _ = await harness.start()
    reporter = RecordingReporter()
    down = True

    async def m9(*args: Any) -> None:
        if down:
            raise ConnectionError("the database is restarting")
        await reporter(*args)

    watcher = BoxEventWatcher(harness.api, harness.process.store, m9)
    harness.process.sweeper.report_dead = watcher.reconcile
    (container,) = harness.containers_of(box.run_id)
    container["State"] = {"Running": False, "ExitCode": 70}

    await harness.process.sweeper.sweep_once()
    assert reporter.reports == []
    down = False
    await harness.process.sweeper.sweep_once()

    (report,) = reporter.reports
    assert (report.run_id, report.state, report.reason) == (box.run_id, "exited", "exit_70")
    assert len(harness.containers_of(box.run_id)) == 1  # M9 ends the run; the sweeper does not


async def test_a_pass_still_sweeps_when_the_reports_fail(harness: Harness) -> None:
    lapsed, _ = await harness.start()
    harness.claims.current.clear()

    async def broken() -> None:
        raise RuntimeError("unexpected")

    harness.process.sweeper.report_dead = broken

    await harness.process.sweeper.sweep_once()

    assert harness.containers_of(lapsed.run_id) == []


async def test_a_claim_m9_did_not_answer_is_kept_not_swept(harness: Harness) -> None:
    box, _ = await harness.start()
    harness.claims.current.clear()
    harness.claims.down = True

    swept = await harness.process.sweeper.sweep_once()

    assert swept == []
    assert len(harness.containers_of(box.run_id)) == 1
    assert len(harness.networks_of(box.run_id)) == 1
    assert harness.claims.asked == [(box.run_id, 1)]  # it did ask


async def test_no_orphan_box_after_platform_restart(harness: Harness) -> None:
    """The reconciliation: a new process, nothing in memory, the old process's boxes on the
    daemon. A box whose claim lapsed with the platform is gone after the first pass; a box whose
    claim a surviving worker still holds stays."""
    lapsed, _ = await harness.start()
    held, _ = await harness.start()
    # A start that died between its network and its box: a network and nothing on it.
    crashed = "run_" + "c" * 32
    harness.daemon._create_network(  # noqa: SLF001 - what create_network leaves before the box
        network_config(f"oaf-run-{crashed}-abc123", crashed, "172.30.9.0/28", install_id=INSTALL)
    )
    harness.claims.current = {(held.run_id, 1)}

    process = harness.restart()
    assert process.store.all() == []
    swept = await process.sweeper.sweep_once()

    assert harness.containers_of(lapsed.run_id) == [] and harness.networks_of(lapsed.run_id) == []
    assert harness.networks_of(crashed) == []
    assert len(harness.containers_of(held.run_id)) == 1
    assert len(harness.networks_of(held.run_id)) == 1
    # The new process holds no record, but the container carries the box id its start wrote:
    # the box row names it, and the two network rows name none.
    assert [row[0] for row in swept] == [lapsed.id, None, None]


async def test_a_runs_network_is_kept_while_a_newer_box_of_the_run_is_live(
    harness: Harness,
) -> None:
    old, ctx = await harness.start()
    harness.claims.current.discard((old.run_id, 1))
    new, _ = await harness.start(run_id=old.run_id, fencing=2)
    assert len(harness.networks_of(old.run_id)) == 2

    await harness.process.sweeper.sweep_once()

    remaining = harness.containers_of(old.run_id)
    assert [c["Config"]["Labels"]["org.openagenticframework.fencing"] for c in remaining] == ["2"]
    # The newer box's network is still there and still has the broker on it.
    networks = harness.networks_of(old.run_id)
    assert len(networks) >= 1
    assert all("broker" in (n.get("Containers") or {}) for n in networks)
    assert (await harness.process.service.get_box(ctx, new.id)).status == "running"


async def test_a_network_of_a_start_in_progress_is_not_swept(harness: Harness) -> None:
    """Between the network and the box a start holds a network with nothing on it."""
    process = harness.process
    seen: list[list[Any]] = []
    original = process.backend.create_box

    async def sweep_mid_start(spec_: Any, network: Any) -> Any:
        seen.append(await process.sweeper.sweep_once())
        return await original(spec_, network)

    process.backend.create_box = sweep_mid_start  # type: ignore[method-assign]
    box, _ = await harness.start()

    assert seen == [[]]
    assert len(harness.containers_of(box.run_id)) == 1


async def test_the_first_pass_runs_at_start_and_then_on_the_interval(harness: Harness) -> None:
    lapsed, _ = await harness.start()
    harness.claims.current.clear()

    harness.process.sweeper.start()
    for _ in range(200):  # bounded: two passes, or fail
        if harness.process.sweeper.passes >= 2:
            break
        await asyncio.sleep(0.01)
    await harness.process.sweeper.stop()

    assert harness.process.sweeper.passes >= 2
    assert harness.containers_of(lapsed.run_id) == []


async def test_local_boxes_starts_the_sweeper_with_the_service_busy_set() -> None:
    """Through the production wiring: ``LocalBoxes.start`` runs the reconciliation pass."""
    from oaf_runner.boxes.wiring import local_boxes
    from oaf_runner.settings import Settings

    claims = Claims()
    built = local_boxes(
        Settings(
            bind_address="172.28.0.5",
            egress_platform_networks=["172.28.0.0/16"],
            broker_container_labels=["com.docker.compose.project=oaf", "x=y"],
        ),
        tokens=StubBrokerTokens(),
        reporter=RecordingReporter(),
        broker=RecordingBrokerControl(),
        claims=claims,
    )
    assert built.sweeper is not None
    assert built.sweeper.on_swept == built.service.forget_swept
    assert built.sweeper.report_dead == built.watcher.reconcile
    assert built.sweeper.busy() == frozenset()
    built.health.checking.add("run_" + "d" * 32)
    assert built.sweeper.busy() == {"run_" + "d" * 32}
    await built.api.aclose()

    no_claims = local_boxes(
        Settings(bind_address="172.28.0.5", egress_platform_networks=["172.28.0.0/16"]),
        tokens=StubBrokerTokens(),
        reporter=RecordingReporter(),
        broker=RecordingBrokerControl(),
    )
    assert no_claims.sweeper is None
    await no_claims.api.aclose()

    # Claims to ask, but no installation id: nothing proves which objects are this
    # installation's, so there is no sweeper at all.
    no_install = local_boxes(
        Settings(bind_address="172.28.0.5", egress_platform_networks=["172.28.0.0/16"]),
        tokens=StubBrokerTokens(),
        reporter=RecordingReporter(),
        broker=RecordingBrokerControl(),
        claims=claims,
    )
    assert no_install.backend.install_id is None
    assert no_install.sweeper is None
    await no_install.api.aclose()


async def test_another_runners_box_and_network_survive_the_sweep(harness: Harness) -> None:
    """Two runners on one daemon: this one never lists, sweeps or removes the other's objects,
    though they carry the managed label and no claim of theirs is current."""
    other_run = "run_" + "f" * 32
    theirs = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: "other-runner",
        LABEL_INSTALL: INSTALL,
        LABEL_RUN: other_run,
        LABEL_FENCING: "1",
    }
    box = harness.daemon.plant_container("oaf-box-theirs", theirs)
    network = network_config(
        f"oaf-run-{other_run}-abc", other_run, "172.30.8.0/28", "other-runner", INSTALL
    )
    harness.daemon._create_network(network)  # noqa: SLF001
    mine, _ = await harness.start()
    harness.claims.current.clear()  # no claim current: ours is swept, theirs must not be

    swept = await harness.process.sweeper.sweep_once()

    assert box in harness.daemon.containers
    assert len(harness.networks_of(other_run)) == 1
    assert (other_run, 1) not in harness.claims.asked
    # Control: this runner's own stale box and network did go.
    assert harness.containers_of(mine.run_id) == [] and harness.networks_of(mine.run_id) == []
    assert sorted(row[2] for row in swept) == ["no_box", "stale_claim"]


async def test_a_network_is_kept_when_its_runs_box_appeared_after_the_snapshot(
    harness: Harness,
) -> None:
    """The box list the pass started from said "no box"; by the time the network is reached a
    box of that run is on the daemon (a start finished in between). The network stays."""
    box, _ = await harness.start()
    backend = harness.process.backend

    async def stale_snapshot() -> list[Any]:
        return []  # read before the start finished

    backend.held_boxes = stale_snapshot  # type: ignore[method-assign]

    swept = await harness.process.sweeper.sweep_once()

    assert swept == []
    assert len(harness.networks_of(box.run_id)) == 1


async def test_unlabelled_managed_objects_survive_the_startup_pass(harness: Harness) -> None:
    """(a) A box and a network carrying the managed label and nothing else -- made before the
    runner and installation labels existed, by this installation or by any other on the daemon.
    Nothing proves they are this installation's (M9 answers "not current" for a run it never had
    exactly as for an ended one), so the pass a restart runs first leaves both."""
    legacy_run = "run_" + "a" * 32
    legacy = {LABEL_MANAGED: MANAGED_BY, LABEL_RUN: legacy_run, LABEL_FENCING: "1"}
    box = harness.daemon.plant_container("oaf-box-legacy", legacy)
    crashed = "run_" + "b" * 32
    network = network_config(f"oaf-run-{crashed}-abc", crashed, "172.30.7.0/28")
    del network["Labels"][LABEL_RUNNER]
    harness.daemon._create_network(network)  # noqa: SLF001
    assert harness.process.sweeper.passes == 0  # this is the first (startup) pass

    swept = await harness.process.sweeper.sweep_once()

    assert swept == []
    assert box in harness.daemon.containers
    assert len(harness.networks_of(crashed)) == 1
    assert (legacy_run, 1) not in harness.claims.asked


@pytest.mark.parametrize("install", [None, OTHER_INSTALL], ids=["no-install", "other-install"])
async def test_a_box_with_this_runners_id_from_another_installation_survives(
    harness: Harness, install: str | None
) -> None:
    """(b) Every runner defaults to the same runner id, so a box and network labelled with this
    runner's id may be another installation's live run, whose run this installation's M9 has
    never heard of. Without this installation's label they are left."""
    runner_id = harness.process.backend.runner_id
    foreign_run = "run_" + "c" * 32
    labels = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: runner_id,
        LABEL_RUN: foreign_run,
        LABEL_FENCING: "1",
    }
    if install is not None:
        labels[LABEL_INSTALL] = install
    box = harness.daemon.plant_container("oaf-box-foreign", labels)
    harness.daemon._create_network(  # noqa: SLF001
        network_config(
            f"oaf-run-{foreign_run}-abc", foreign_run, "172.30.9.0/28", runner_id, install
        )
    )

    swept = await harness.process.sweeper.sweep_once()

    assert swept == []
    assert box in harness.daemon.containers
    assert len(harness.networks_of(foreign_run)) == 1
    assert (foreign_run, 1) not in harness.claims.asked


async def test_an_ended_run_of_this_installation_is_removed(harness: Harness) -> None:
    """(c) The control for (a) and (b): a box and network with this runner's and this
    installation's labels, whose run's claim is no longer current, go on the startup pass."""
    runner_id = harness.process.backend.runner_id
    ended = "run_" + "e" * 32
    labels = {
        LABEL_MANAGED: MANAGED_BY,
        LABEL_RUNNER: runner_id,
        LABEL_INSTALL: INSTALL,
        LABEL_RUN: ended,
        LABEL_FENCING: "1",
    }
    box = harness.daemon.plant_container("oaf-box-ended", labels)
    harness.daemon._create_network(  # noqa: SLF001
        network_config(f"oaf-run-{ended}-abc", ended, "172.30.10.0/28", runner_id, INSTALL)
    )

    swept = await harness.process.sweeper.sweep_once()

    assert box not in harness.daemon.containers
    assert harness.networks_of(ended) == []
    assert (ended, 1) in harness.claims.asked
    assert sorted(row[2] for row in swept) == ["no_box", "stale_claim"]
