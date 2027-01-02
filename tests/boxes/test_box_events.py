# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Docker ``die`` and ``destroy`` events, reported to M9 as ``exited`` or ``lost``.

The events are handed to ``BoxEventWatcher.handle`` directly rather than through the stream, so
each test is one event and no timer: a test that drove the stream would be asserting the reconnect
loop, which is not what any of these are about. The stream itself is read once -- that it is read
at all, and that a failed read does not kill the watcher -- in
``test_the_watcher_survives_a_stream_that_ends``.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import Limits

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes import events
from oaf_runner.boxes.events import BoxEventWatcher, exit_reason
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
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


class Harness:
    def __init__(
        self,
        daemon: FakeDaemon,
        service: BoxService,
        watcher: BoxEventWatcher,
        reporter: RecordingReporter,
    ) -> None:
        self.daemon = daemon
        self.service = service
        self.watcher = watcher
        self.reporter = reporter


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
    )
    store = BoxStore()
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=store,
        broker=RecordingBrokerControl(),
    )
    reporter = RecordingReporter()
    try:
        yield Harness(daemon, service, BoxEventWatcher(api, store, reporter), reporter)
    finally:
        await api.aclose()


def die(ref: str, *, exit_code: str = "0", oom: str = "false") -> dict[str, object]:
    """One ``die`` event in the shape the daemon sends it."""
    return {
        "Type": "container",
        "Action": "die",
        "id": ref,
        "Actor": {"ID": ref, "Attributes": {"exitCode": exit_code, "oomKilled": oom}},
    }


async def a_box(harness: Harness) -> tuple[str, str, str]:
    """A started box: (box id, run id, backend ref)."""
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    ref = harness.daemon.only_container()["Id"]
    return box.id, box.run_id, ref


# --- exited -------------------------------------------------------------------------------------


async def test_a_die_is_reported_as_exited_with_the_exit_code(harness: Harness) -> None:
    box_id, run_id, ref = await a_box(harness)

    await harness.watcher.handle(die(ref, exit_code="0"))

    (report,) = harness.reporter.reports
    assert (report.run_id, report.fencing, report.state) == (run_id, 1, "exited")
    assert report.reason == "exit_0"
    assert (await harness.service.get_box(await _ctx(harness, box_id), box_id)).status == (
        "stopping"
    )


async def test_a_non_zero_exit_is_still_exited_because_the_daemon_told_us(
    harness: Harness,
) -> None:
    _, run_id, ref = await a_box(harness)

    await harness.watcher.handle(die(ref, exit_code="1"))

    (report,) = harness.reporter.reports
    assert (report.state, report.reason) == ("exited", "exit_1")


def test_an_oom_kill_is_named_in_the_reason() -> None:
    assert exit_reason({"exitCode": "137", "oomKilled": "true"}) == "oom_killed"
    assert exit_reason({"exitCode": "137", "oomKilled": "false"}) == "exit_137"
    assert exit_reason({"exitCode": "-1"}) == "exit_-1"
    assert exit_reason({}) == "exit_unknown"


def test_the_reason_carries_the_code_and_nothing_else() -> None:
    # The daemon attaches the image, the name and sometimes an error to a die event. A reason goes
    # to M9 and into telemetry, which carries ids, timings and counts only (rule 7).
    reason = exit_reason(
        {
            "exitCode": "2",
            "image": "ghcr.io/example/secret-image:tag",
            "name": "oaf-box-run_x",
            "execDuration": "3",
        }
    )
    assert reason == "exit_2"


# --- lost ---------------------------------------------------------------------------------------


async def test_a_die_for_a_container_the_daemon_no_longer_has_is_lost(harness: Harness) -> None:
    _, run_id, ref = await a_box(harness)
    harness.daemon.containers.clear()  # removed out from under us between the event and the look

    await harness.watcher.handle(die(ref))

    (report,) = harness.reporter.reports
    assert (report.state, report.reason) == ("lost", "container_absent")


async def test_a_destroy_of_a_running_box_is_lost(harness: Harness) -> None:
    _, run_id, ref = await a_box(harness)

    await harness.watcher.handle(
        {"Type": "container", "Action": "destroy", "id": ref, "Actor": {"ID": ref}}
    )

    (report,) = harness.reporter.reports
    assert (report.state, report.reason) == ("lost", "container_destroyed")


async def test_a_daemon_that_cannot_be_asked_does_not_turn_a_death_into_lost(
    harness: Harness,
) -> None:
    # "I could not look" is a statement about the look, not about the box. A hiccup
    # on the inspect must not report every finished box as lost.
    _, run_id, ref = await a_box(harness)
    harness.daemon.reachable = False

    await harness.watcher.handle(die(ref, exit_code="0"))

    (report,) = harness.reporter.reports
    assert (report.state, report.reason) == ("exited", "exit_0")


# --- what is not reported -------------------------------------------------------------------------


async def test_a_container_this_runner_does_not_know_is_not_reported(harness: Harness) -> None:
    await a_box(harness)

    await harness.watcher.handle(die("ctr" + "f" * 61))

    assert harness.reporter.reports == [], (
        "another process's container, or one from before this process started: there is no run "
        "context to report it under, and inventing one would report a run we know nothing about"
    )


async def test_a_box_already_stopped_is_not_reported_again(harness: Harness) -> None:
    box_id, _, ref = await a_box(harness)
    ctx = await _ctx(harness, box_id)
    await harness.service.stop_box(ctx, box_id, "run_ended")

    await harness.watcher.handle(die(ref))

    assert harness.reporter.reports == [], (
        "stop_box took the box down on purpose; a die event that follows is the consequence, not "
        "a fact M9 has not heard"
    )


async def test_a_die_then_a_destroy_is_reported_once(harness: Harness) -> None:
    # The daemon sends ``destroy`` after ``die`` when the dead container is removed. The second
    # event is the same death, and a second report would tell M9 ``lost`` after ``exited``.
    _, _, ref = await a_box(harness)

    await harness.watcher.handle(die(ref, exit_code="0"))
    await harness.watcher.handle(
        {"Type": "container", "Action": "destroy", "id": ref, "Actor": {"ID": ref}}
    )

    assert [(r.state, r.reason) for r in harness.reporter.reports] == [("exited", "exit_0")]


async def test_events_that_are_not_a_death_are_ignored(harness: Harness) -> None:
    _, _, ref = await a_box(harness)

    for action in ("start", "create", "health_status", ""):
        await harness.watcher.handle({"Type": "container", "Action": action, "id": ref})
    await harness.watcher.handle({"Type": "container", "Action": "die"})  # no id

    assert harness.reporter.reports == []


async def test_the_report_carries_the_tenant_the_box_was_started_under(
    harness: Harness,
) -> None:
    ctx = run_context(tenant_id="ten_" + "7" * 32)
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    ref = harness.daemon.only_container()["Id"]

    await harness.watcher.handle(die(ref))

    (report,) = harness.reporter.reports
    assert report.tenant_id == "ten_" + "7" * 32, (
        "report_box_state is a tenant call and a Docker event carries no credential, so the "
        "context the box was started under is the only one there is"
    )


# --- the stream ----------------------------------------------------------------------------------


async def test_the_watcher_survives_a_stream_that_ends_and_one_that_fails(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The daemon closes the event stream on its own restart, which is the normal path, and a
    # failed read must not end the watcher either: a watcher that stopped on the first hiccup
    # would report nothing for the rest of the process's life and look exactly like a quiet one.
    monkeypatch.setattr(events, "RECONNECT_SECONDS", 0.001)
    reads = 0
    third = asyncio.Event()

    async def flaky(label: str) -> AsyncIterator[dict[str, object]]:
        nonlocal reads
        reads += 1
        if reads >= 3:
            third.set()
        if reads == 2:
            raise RuntimeError("the daemon went away")
        yield die("ctr-nobody-knows")  # ignored: not a box in the store

    monkeypatch.setattr(harness.watcher, "_api", _StreamOnly(flaky))
    await harness.watcher.start()
    try:
        await asyncio.wait_for(third.wait(), timeout=5)
    finally:
        await harness.watcher.stop()

    assert reads >= 3
    assert harness.reporter.reports == []


async def test_stop_is_safe_when_the_watcher_never_started(harness: Harness) -> None:
    await harness.watcher.stop()


class _StreamOnly:
    """Something with only ``events``, so the watcher's loop is the only thing under test."""

    def __init__(self, stream: object) -> None:
        self.events = stream


async def _ctx(harness: Harness, box_id: str) -> TenantContext:
    """The context the box was started under, as the store holds it."""
    for record in harness.service.store.all():
        if record.box.id == box_id:
            return record.ctx
    raise AssertionError(f"no such box {box_id}")


def test_exit_69_is_a_box_start_failure_not_an_engine_error() -> None:
    """69 is the harness saying its files never arrived: the runner's failure to start the box."""
    from oaf_runner.boxes.events import exit_reason

    assert exit_reason({"exitCode": "69"}) == "box_start_failed"
    assert exit_reason({"exitCode": 70}) == "exit_70"


async def test_observe_reports_a_box_that_died_before_it_could_be_heard(
    harness: Harness,
) -> None:
    """A box whose ``die`` came before ``start_box`` recorded it is still reported, once."""
    box_id, run_id, ref = await a_box(harness)
    harness.daemon.containers[ref]["State"] = {"Running": False, "ExitCode": 69}
    (record,) = harness.service.store.all()

    await harness.watcher.observe(record)
    await harness.watcher.observe(record)
    await harness.watcher.handle(die(ref, exit_code="69"))

    (report,) = harness.reporter.reports
    assert (report.run_id, report.state, report.reason) == (run_id, "exited", "box_start_failed")


async def test_observe_says_nothing_about_a_running_box(harness: Harness) -> None:
    await a_box(harness)
    (record,) = harness.service.store.all()

    await harness.watcher.observe(record)

    assert harness.reporter.reports == []


async def test_a_report_m9_refuses_does_not_end_the_watch(harness: Harness) -> None:
    """The report most likely to fail is for a run M9 has already ended; raising it into the
    event stream would drop every death until the stream reconnected."""
    _, _, ref = await a_box(harness)

    async def refusing(*_args: object) -> None:
        raise RuntimeError("auth.unauthenticated")

    harness.watcher._reporter = refusing  # noqa: SLF001

    await harness.watcher.handle(die(ref))  # must not raise


# --- a report M9 did not take (oaf-runner#47) -----------------------------------------------------


class _Unreachable(RecordingReporter):
    """M9 refusing every report while ``down``, counting what it was sent."""

    down = True
    tries = 0

    async def __call__(self, *args: Any) -> None:
        self.tries += 1
        if self.down:
            raise ConnectionError("the database is restarting")
        await super().__call__(*args)


def _down(harness: Harness) -> _Unreachable:
    reporter = _Unreachable()
    harness.watcher._reporter = reporter  # noqa: SLF001
    return reporter


async def test_a_report_m9_did_not_take_is_sent_again_until_it_does(harness: Harness) -> None:
    _, run_id, ref = await a_box(harness)
    reporter = _down(harness)

    await harness.watcher.handle(die(ref, exit_code="70"))
    await harness.watcher.reconcile()
    assert reporter.tries == 2 and reporter.reports == []

    reporter.down = False
    await harness.watcher.reconcile()
    await harness.watcher.reconcile()

    (report,) = reporter.reports  # delivered once, and not sent again after
    assert (report.run_id, report.fencing, report.state, report.reason) == (
        run_id,
        1,
        "exited",
        "exit_70",
    )
    assert reporter.tries == 3


async def test_a_box_that_is_gone_is_not_reported_again(harness: Harness) -> None:
    """What ends the retries for a run that is over: M9 stopped the box, so it knows."""
    box_id, _, ref = await a_box(harness)
    reporter = _down(harness)
    await harness.watcher.handle(die(ref))
    await harness.service.stop_box(await _ctx(harness, box_id), box_id, "run_ended")
    reporter.down = False

    await harness.watcher.reconcile()

    assert reporter.tries == 1 and reporter.reports == []


async def test_a_death_the_stream_missed_is_found_by_reconcile(harness: Harness) -> None:
    _, dead_run, dead = await a_box(harness)
    ctx = run_context()
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    harness.daemon.containers[dead]["State"] = {"Running": False, "ExitCode": 70}

    await harness.watcher.reconcile()
    await harness.watcher.reconcile()

    (report,) = harness.reporter.reports  # the other box is running, and nothing is said of it
    assert (report.run_id, report.state, report.reason) == (dead_run, "exited", "exit_70")


async def test_one_report_that_hangs_does_not_hold_up_another(harness: Harness) -> None:
    _, stuck_run, stuck = await a_box(harness)
    ctx = run_context()
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    (other,) = [r for r in harness.daemon.containers if r != stuck]
    reporter = _down(harness)
    await harness.watcher.handle(die(stuck))
    await harness.watcher.handle(die(other))
    release, heard = asyncio.Event(), asyncio.Event()

    async def one_hangs(_ctx: object, run_id: str, *_rest: object) -> None:
        if run_id == stuck_run:
            await release.wait()
        else:
            heard.set()

    harness.watcher._reporter = one_hangs  # noqa: SLF001
    assert reporter.tries == 2
    passing = asyncio.create_task(harness.watcher.reconcile())
    try:
        await asyncio.wait_for(heard.wait(), timeout=5)
        assert not passing.done()
    finally:
        release.set()
        await passing
