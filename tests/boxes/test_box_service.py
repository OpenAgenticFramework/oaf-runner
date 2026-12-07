# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``start_box``, ``stop_box`` and ``get_box`` over the Docker backend and a planted daemon.

The service is tested against the **real** ``DockerBackend``, not a stub of it: the thing most
worth asserting about ``start_box`` is an order across two modules -- M1 issues the token, the box
starts, M1 binds the token to the address the box got -- and a stubbed backend would have to be
told that address, so the test would be asserting what it had arranged.
"""

import asyncio
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import Limits, RouteBinding
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService, NullBrokerControl, provider_base_url
from oaf_runner.boxes.store import BoxStore
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon
from tests.phase3_doubles import Packages, service_for

# The diagnostic image (M10 *Platform images*), pinned by digest like the agent's.
DIAGNOSTIC_IMAGE = "ghcr.io/openagenticframework/oaf-box-diagnostic@sha256:" + "cd" * 32
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
SMALL = Limits(cpu=1, memory_mb=512, disk_mb=1024, run_time_s=600)


class Harness:
    def __init__(self, daemon: FakeDaemon, api: DockerApi, service: BoxService) -> None:
        self.daemon = daemon
        self.api = api
        self.service = service
        self.tokens: StubBrokerTokens = service.tokens  # type: ignore[assignment]
        self.backend: DockerBackend = service.backend  # type: ignore[assignment]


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
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE, DIAGNOSTIC_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
    )
    try:
        yield Harness(daemon, api, service)
    finally:
        await service.aclose()
        await api.aclose()


# --- the start order: ruling R1 ------------------------------------------------------------------


async def test_start_box_issues_then_starts_then_binds_to_the_box_address(
    harness: Harness,
) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)

    box = await harness.service.start_box(ctx, spec(run_id=run_id))

    assert [step for step, _ in harness.tokens.calls] == ["issue", "bind"]
    # The binding is the address the box actually got, read from the daemon.
    container = harness.daemon.only_container()
    (network_name,) = list(container["NetworkSettings"]["Networks"])
    address = container["NetworkSettings"]["Networks"][network_name]["IPAddress"]
    assert harness.tokens.bindings[run_id].box_address == address
    assert harness.tokens.bindings[run_id].runner_id is None
    assert box.status == "running" and box.backend == "docker" and box.runner_id is None
    assert box.run_id == run_id and box.fencing == 1


async def test_the_token_the_box_holds_is_the_token_m1_issued(harness: Harness) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)

    await harness.service.start_box(ctx, spec(run_id=run_id))

    env = dict(e.split("=", 1) for e in harness.daemon.only_container()["Config"]["Env"])
    assert env["OAF_BROKER_TOKEN"] == harness.tokens.issued[run_id]


async def test_the_provider_route_becomes_the_boxs_provider_base_url(harness: Harness) -> None:
    ctx = run_context()
    routes = [RouteBinding(route="llm", provider_id="prv_" + "4" * 32)]

    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), routes=routes))

    env = dict(e.split("=", 1) for e in harness.daemon.only_container()["Config"]["Env"])
    assert env["OAF_PROVIDER_BASE_URL"] == "http://broker:8080/c/llm"


def test_provider_base_url_ignores_a_connection_route_and_answers_none_without_one() -> None:
    assert provider_base_url("http://broker:8080", []) is None
    connection = [RouteBinding(route="sheets", connection_id="con_" + "1" * 32)]
    assert provider_base_url("http://broker:8080", connection) is None
    both = [
        RouteBinding(route="sheets", connection_id="con_" + "1" * 32),
        RouteBinding(route="llm", provider_id="prv_" + "2" * 32),
    ]
    assert provider_base_url("http://broker:8080/", both) == "http://broker:8080/c/llm"


# --- what is refused, and that a refusal leaves nothing behind -----------------------------------


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"image": "docker.io/library/alpine:latest"}, "box.image_not_allowed"),
        (
            {"limits": MAXIMUM.model_copy(update={"cpu": MAXIMUM.cpu + 1})},
            "box.limit_above_maximum",
        ),
        (
            {"limits": MAXIMUM.model_copy(update={"memory_mb": MAXIMUM.memory_mb + 1})},
            "box.limit_above_maximum",
        ),
        (
            {"limits": MAXIMUM.model_copy(update={"disk_mb": MAXIMUM.disk_mb + 1})},
            "box.limit_above_maximum",
        ),
        (
            {"limits": MAXIMUM.model_copy(update={"run_time_s": MAXIMUM.run_time_s + 1})},
            "box.limit_above_maximum",
        ),
        ({"kind": "engine_a"}, "box.start_failed"),
        # A system box runs no engine (OpenAgenticFramework#379): one with an engine spec is not it.
        ({"kind": "system"}, "box.start_failed"),
        # P4-4d: limits too small to split between a workflow box's two containers.
        (
            {
                "kind": "workflow",
                "with_engine": False,
                "limits": Limits(cpu=1, memory_mb=1024, disk_mb=3, run_time_s=60),
            },
            "box.start_failed",
        ),
        (
            {
                "kind": "workflow",
                "with_engine": False,
                "limits": Limits(cpu=1, memory_mb=1, disk_mb=2048, run_time_s=60),
            },
            "box.start_failed",
        ),
        # A provider route needs model limits, and a workflow box's come with its engine spec
        # (oaf-runner#64): without one it is refused, whatever else it carries.
        (
            {
                "kind": "workflow",
                "with_engine": False,
                "routes": [
                    RouteBinding(
                        route="con_" + "3d" * 16 + ".http", connection_id="con_" + "3d" * 16
                    ),
                    RouteBinding(route="llm", provider_id="prv_" + "4" * 32),
                ],
            },
            "box.start_failed",
        ),
        # A diagnostic box runs no engine (M10 section 2): one carrying an engine spec is not it.
        ({"kind": "diagnostic", "image": DIAGNOSTIC_IMAGE}, "box.start_failed"),
        # Every agent-box refusal holds for a diagnostic box too.
        (
            {"kind": "diagnostic", "with_engine": False, "image": "docker.io/library/alpine:3"},
            "box.image_not_allowed",
        ),
        (
            {
                "kind": "diagnostic",
                "with_engine": False,
                "image": DIAGNOSTIC_IMAGE,
                "limits": MAXIMUM.model_copy(update={"memory_mb": MAXIMUM.memory_mb + 1}),
            },
            "box.limit_above_maximum",
        ),
    ],
)
async def test_a_refused_spec_leaves_no_network_no_container_and_no_token(
    harness: Harness, kwargs: dict[str, object], code: str
) -> None:
    ctx = run_context()

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), **kwargs))  # type: ignore[arg-type]

    assert refused.value.code == code
    assert harness.daemon.networks == {} and harness.daemon.containers == {}
    assert harness.tokens.calls == [], "nothing refusable should reach M1"


async def test_a_workflow_box_with_a_package_and_a_connection_route_and_no_engine_starts() -> None:
    """OpenAgenticFramework#671 slice 1a: what M9 sends for a workflow whose steps use a packaged
    tool and a connection. The broker is opened with exactly that route, the executor container
    gets the package mounts, and the code container gets neither them nor the broker token. (The
    same spec on a real daemon: ``tests/contract/test_workflow_box_real.py``.)"""
    daemon = FakeDaemon()
    packages = Packages()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, packages=packages, broker=broker)
    ctx = run_context()
    run_id = str(ctx.actor.id)
    connection = "con_" + "3d" * 16
    pin = PackagePin(package="acme.tools", version="1.0.0", identity_digest="sha256:" + "c4" * 32)
    packages.plant(pin)
    packages.pin_run(run_id, [pin])
    route = RouteBinding(route=f"{connection}.http", connection_id=connection)
    wanted = spec(run_id=run_id, kind="workflow", with_engine=False, routes=[route])
    try:
        box = await service.start_box(ctx, wanted.model_copy(update={"packages": [pin]}))

        assert box.status == "running"
        assert [(r, routes) for _, r, routes, _ in broker.opened] == [(run_id, [route])]
        code = [c for c in daemon.containers.values() if c["HostConfig"]["NetworkMode"] == "none"]
        executor = [c for c in daemon.containers.values() if c not in code]
        assert (len(code), len(executor)) == (1, 1)
        mounts = {"/oaf/packages", "/oaf/trust", "/tmp/oaf/venvs"}
        assert mounts <= set(executor[0]["HostConfig"]["Tmpfs"])
        assert not mounts & set(code[0]["HostConfig"]["Tmpfs"])
        token = service.tokens.issued[run_id]  # type: ignore[attr-defined]
        assert f"OAF_BROKER_TOKEN={token}" in executor[0]["Config"]["Env"]
        assert code[0]["Config"]["Env"] == []
    finally:
        await service.aclose()
        await api.aclose()


async def test_only_a_run_credential_starts_a_box(harness: Harness) -> None:
    ctx = run_context().model_copy(update={"credential": "session"})

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=new_id("run")))

    assert (refused.value.code, refused.value.status) == (
        "auth.credential_kind_not_accepted",
        403,
    )
    assert harness.daemon.networks == {}


async def test_an_older_fencing_generation_is_refused_as_stale(harness: Harness) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    await harness.service.start_box(ctx, spec(run_id=run_id, fencing=3))

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=run_id, fencing=2))

    assert refused.value.code == "box.stale_fencing"
    # The same generation and a higher one both start (the fake's rule, oaf-kernel#83).
    assert (await harness.service.start_box(ctx, spec(run_id=run_id, fencing=3))).fencing == 3
    assert (await harness.service.start_box(ctx, spec(run_id=run_id, fencing=4))).fencing == 4


@pytest.mark.parametrize("name", ["cpu", "memory_mb", "disk_mb", "run_time_s"])
async def test_limits_above_the_installation_maximum_are_refused_not_clamped(
    harness: Harness, name: str
) -> None:
    # Ruled on oaf-runner#30: above the maximum is refused. A clamp would hand the box less than
    # it asked for and let it fail later for a reason nobody told it.
    ctx = run_context()
    over = MAXIMUM.model_copy(update={name: getattr(MAXIMUM, name) + 1})

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=over))

    assert (refused.value.code, refused.value.details) == (
        "box.limit_above_maximum",
        {"limit": name},
    )
    assert harness.daemon.containers == {} and harness.tokens.calls == []


async def test_limits_at_exactly_the_installation_maximum_are_admitted_and_applied(
    harness: Harness,
) -> None:
    # The control for the refusal above: the boundary itself starts, and is applied as asked.
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=MAXIMUM))

    held = next(b for b in await harness.backend.list_boxes() if b.run_id == box.run_id)
    assert await harness.backend.applied_limits(held) == MAXIMUM


# --- a start that fails part-way -----------------------------------------------------------------


async def test_a_box_that_will_not_start_leaves_no_network_and_revokes_the_token(
    harness: Harness,
) -> None:
    harness.daemon.fail_container_start = 500
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(DockerError):
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert harness.daemon.containers == {}
    assert harness.daemon.networks == {}, "a run's network must not outlive its failed start"
    assert harness.tokens.revoked == [run_id], (
        "a live broker token for a run with no box is a credential nobody will ever revoke"
    )


async def test_a_box_with_no_address_is_refused_and_torn_down(harness: Harness) -> None:
    # The daemon started it but gave it no address, so there is nothing to bind the token to.
    harness.daemon.address_override = ""
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert refused.value.code == "box.start_failed"
    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]
    assert "bind" not in [step for step, _ in harness.tokens.calls]


async def test_a_binding_m1_refuses_tears_the_box_down(harness: Harness) -> None:
    harness.tokens.fail_bind = ApiError("auth.forbidden", status=403)
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(ApiError):
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]


async def test_a_token_m1_will_not_issue_leaves_no_network(harness: Harness) -> None:
    harness.tokens.fail_issue = ApiError("auth.forbidden", status=403)
    ctx = run_context()

    with pytest.raises(ApiError):
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    assert harness.daemon.networks == {} and harness.daemon.containers == {}
    assert harness.tokens.revoked == [], "there was no token to revoke"


# --- stop_box -----------------------------------------------------------------------------------


async def test_stop_box_drains_destroys_and_revokes_in_that_order(harness: Harness) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    drain: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    # What the world looked like at the instant the drain ran. Asserting the three records exist
    # says nothing about their order; this is the only observation that can tell them apart.
    drain.observe = lambda: (
        [p for p in harness.daemon.paths() if p.startswith("DELETE")],
        list(harness.tokens.revoked),
    )

    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert drain.drained == [run_id]
    assert drain.observed == [([], [])], (
        "the drain must run before the box and its network go -- a call still in flight needs "
        "the box's connection to answer on -- and before the token is revoked"
    )
    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]
    assert (await harness.service.get_box(ctx, box.id)).status == "gone"


async def test_stop_box_idempotent_removes_box_and_network(harness: Harness) -> None:
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    await harness.service.stop_box(ctx, box.id, "run_ended")
    await harness.service.stop_box(ctx, box.id, "run_ended")
    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [str(ctx.actor.id)], (
        "a second stop_box must not revoke a second time: M9 calls it again on a retry, and a "
        "repeated revoke of a run that has ended is a call that can only fail"
    )
    assert (await harness.service.get_box(ctx, box.id)).status == "gone"


async def test_stop_box_tears_down_even_with_no_broker_to_drain(harness: Harness) -> None:
    harness.service.broker = NullBrokerControl()
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert harness.daemon.containers == {} and harness.daemon.networks == {}


async def test_a_drain_that_fails_does_not_leave_the_box_running(harness: Harness) -> None:
    drain: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    drain.fail = RuntimeError("broker is not there")
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [str(ctx.actor.id)]


async def test_stop_box_takes_only_the_runs_own_box_and_leaves_the_others(
    harness: Harness,
) -> None:
    first = run_context()
    second = run_context()
    one = await harness.service.start_box(first, spec(run_id=str(first.actor.id)))
    two = await harness.service.start_box(second, spec(run_id=str(second.actor.id)))

    await harness.service.stop_box(first, one.id, "run_ended")

    assert len(harness.daemon.containers) == 1
    assert len(await harness.backend.list_boxes()) == 1
    assert (await harness.service.get_box(second, two.id)).status == "running"


async def test_stop_box_revokes_the_token_even_when_the_daemon_refuses_the_teardown(
    harness: Harness,
) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    harness.daemon.fail_container_remove = 500

    with pytest.raises(DockerError):
        await harness.service.stop_box(ctx, box.id, "run_ended")

    assert harness.tokens.revoked == [run_id], (
        "a box the daemon would not remove must not also keep a live broker token"
    )
    # M9 retries; the retry finishes the teardown.
    harness.daemon.fail_container_remove = None
    await harness.service.stop_box(ctx, box.id, "run_ended")
    assert harness.daemon.containers == {} and harness.daemon.networks == {}


# --- the diagnostic box (oaf-runner#58) ----------------------------------------------------------


def diagnostic(run_id: str, **kwargs: object) -> object:
    """M9's ``diagnostic_box_spec``: the diagnostic image, at most one provider route, no engine
    spec, no packages, no runner labels."""
    return spec(
        run_id=run_id,
        kind="diagnostic",
        image=DIAGNOSTIC_IMAGE,
        with_engine=False,
        **kwargs,  # type: ignore[arg-type]
    )


async def test_a_diagnostic_box_starts_under_its_own_runs_credential(harness: Harness) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    routes = [RouteBinding(route="llm", provider_id="prv_" + "5" * 32)]

    box = await harness.service.start_box(ctx, diagnostic(run_id, routes=routes))  # type: ignore[arg-type]

    assert box.status == "running" and box.run_id == run_id
    # The agent box's order: M1 issues the token, then binds it to the box's address.
    assert [step for step, _ in harness.tokens.calls] == ["issue", "bind"]
    container = harness.daemon.only_container()
    assert container["Config"]["Image"] == DIAGNOSTIC_IMAGE
    env = dict(e.split("=", 1) for e in container["Config"]["Env"])
    assert env["OAF_BOX_KIND"] == "diagnostic"
    assert env["OAF_BROKER_TOKEN"] == harness.tokens.issued[run_id]
    # Its provider route is brokered like an agent's (M9: "named as an agent's are").
    assert env["OAF_PROVIDER_BASE_URL"] == "http://broker:8080/c/llm"
    # No engine, so no spec.json: the box waits for its run token and fencing only.
    (_, _, files) = harness.daemon.archives[-1]
    assert [f.name for f in files] == ["run_token", "fencing"]
    assert (await harness.service.get_box(ctx, box.id)).id == box.id


async def test_a_diagnostic_box_for_another_run_is_refused(harness: Harness) -> None:
    ctx = run_context()
    other_run = new_id("run")
    assert other_run != ctx.actor.id

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, diagnostic(other_run))  # type: ignore[arg-type]

    assert (refused.value.code, refused.value.status) == ("auth.forbidden", 403)
    assert harness.daemon.networks == {} and harness.daemon.containers == {}
    assert harness.tokens.calls == []


async def test_a_diagnostic_box_needs_a_run_credential(harness: Harness) -> None:
    ctx = run_context().model_copy(update={"credential": "session"})

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, diagnostic(str(ctx.actor.id)))  # type: ignore[arg-type]

    assert refused.value.code == "auth.credential_kind_not_accepted"
    assert harness.daemon.networks == {} and harness.tokens.calls == []


async def test_a_diagnostic_box_of_an_older_fencing_generation_is_refused(
    harness: Harness,
) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    await harness.service.start_box(ctx, diagnostic(run_id, fencing=3))  # type: ignore[arg-type]

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, diagnostic(run_id, fencing=2))  # type: ignore[arg-type]

    assert refused.value.code == "box.stale_fencing"


# --- a run credential reaches only its own run ---------------------------------------------------


async def test_a_run_credential_cannot_start_a_box_for_another_run(harness: Harness) -> None:
    tenant = "ten_" + "3" * 32
    ctx = run_context(tenant_id=tenant)
    # Another run of the same tenant, named independently of ``ctx``.
    other_run = new_id("run")
    assert other_run != ctx.actor.id

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=other_run))

    assert (refused.value.code, refused.value.status) == ("auth.forbidden", 403)
    assert harness.daemon.networks == {} and harness.daemon.containers == {}
    assert harness.tokens.calls == []


async def test_a_run_credential_cannot_stop_or_read_another_runs_box_in_the_same_tenant(
    harness: Harness,
) -> None:
    tenant = "ten_" + "4" * 32
    run_a = run_context(tenant_id=tenant)
    run_b = run_context(tenant_id=tenant)
    box_b = await harness.service.start_box(run_b, spec(run_id=str(run_b.actor.id)))

    with pytest.raises(ApiError) as stopped:
        await harness.service.stop_box(run_a, box_b.id, "run_ended")
    with pytest.raises(ApiError) as read:
        await harness.service.get_box(run_a, box_b.id)

    assert (stopped.value.code, stopped.value.details) == ("box.not_found", {})
    assert (read.value.code, read.value.details) == ("box.not_found", {})
    assert len(harness.daemon.containers) == 1, "run A stopped run B's box"
    assert harness.tokens.revoked == []
    assert (await harness.service.get_box(run_b, box_b.id)).status == "running"


# --- a restart: the daemon is the durable record of a live box -----------------------------------


def restarted(harness: Harness) -> BoxService:
    """A new process on the same daemon: a fresh backend and an empty store."""
    backend = DockerBackend(
        harness.api,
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
        tokens=harness.tokens,
        allowed_images={AGENT_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
    )


async def test_after_a_restart_a_box_with_no_row_is_not_answered_from_its_labels(
    harness: Harness,
) -> None:
    """oaf-runner#67 review round 1: the daemon's labels carry no tenant, so they never answer a
    caller -- not even the box's own run. Without a row the box is the sweeper's."""
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id, fencing=2))
    after = restarted(harness)

    with pytest.raises(ApiError) as refused:
        await after.get_box(ctx, box.id)

    assert refused.value.code == "box.not_found"
    assert len(harness.daemon.containers) == 1  # untouched: the sweeper's to remove
    # Control: the process that started it still answers from its own record.
    assert (await harness.service.get_box(ctx, box.id)).status == "running"


async def test_after_a_restart_only_the_boxs_own_run_can_find_it(harness: Harness) -> None:
    tenant = "ten_" + "5" * 32
    owner = run_context(tenant_id=tenant)
    box = await harness.service.start_box(owner, spec(run_id=str(owner.actor.id)))
    after = restarted(harness)
    other_run = run_context(tenant_id=tenant)
    session = owner.model_copy(update={"credential": "session"})

    for ctx in (other_run, session):
        with pytest.raises(ApiError) as refused:
            await after.get_box(ctx, box.id)
        assert refused.value.code == "box.not_found"
    with pytest.raises(ApiError):
        await after.stop_box(other_run, box.id, "run_ended")
    assert len(harness.daemon.containers) == 1


async def test_after_a_restart_an_older_fencing_generation_is_still_refused(
    harness: Harness,
) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    await harness.service.start_box(ctx, spec(run_id=run_id, fencing=3))
    after = restarted(harness)

    with pytest.raises(ApiError) as refused:
        await after.start_box(ctx, spec(run_id=run_id, fencing=2))

    assert refused.value.code == "box.stale_fencing"


# --- get_box and the tenant wall -----------------------------------------------------------------


async def test_get_box_of_another_tenant_reads_as_not_found(harness: Harness) -> None:
    mine = run_context(tenant_id="ten_" + "1" * 32)
    theirs = run_context(tenant_id="ten_" + "2" * 32)
    box = await harness.service.start_box(mine, spec(run_id=str(mine.actor.id)))

    with pytest.raises(ApiError) as refused:
        await harness.service.get_box(theirs, box.id)

    assert (refused.value.code, refused.value.status) == ("box.not_found", 404)
    assert refused.value.details == {}, (
        "not found and not yours must read the same, or get_box says which box ids exist in "
        "another tenant"
    )


async def test_stop_box_of_another_tenant_reads_as_not_found_and_stops_nothing(
    harness: Harness,
) -> None:
    mine = run_context(tenant_id="ten_" + "1" * 32)
    theirs = run_context(tenant_id="ten_" + "2" * 32)
    box = await harness.service.start_box(mine, spec(run_id=str(mine.actor.id)))

    with pytest.raises(ApiError) as refused:
        await harness.service.stop_box(theirs, box.id, "run_ended")

    assert refused.value.code == "box.not_found"
    assert len(harness.daemon.containers) == 1
    assert harness.tokens.revoked == []


async def test_get_box_on_an_unknown_id_is_not_found(harness: Harness) -> None:
    ctx = run_context()
    with pytest.raises(ApiError) as refused:
        await harness.service.get_box(ctx, "box_" + "0" * 32)
    assert refused.value.code == "box.not_found"


async def test_each_run_gets_its_own_network_so_no_two_boxes_share_one(
    harness: Harness,
) -> None:
    first = run_context()
    second = run_context()
    await harness.service.start_box(first, spec(run_id=str(first.actor.id)))
    await harness.service.start_box(second, spec(run_id=str(second.actor.id)))

    networks = [list(c["NetworkSettings"]["Networks"]) for c in harness.daemon.containers.values()]
    assert [len(n) for n in networks] == [1, 1]
    assert networks[0] != networks[1], "one network per run is the isolation (ADR 0019)"
    subnets = [s for s in harness.daemon.subnets()]
    assert len(set(subnets)) == 2


# --- the broker's side of a run (G7, G9, G11) -----------------------------------------------------


async def test_the_run_is_opened_on_the_broker_before_the_box_exists(harness: Harness) -> None:
    """G7: the broker knows the run's routes and token before any box could call it."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    broker.observe_open = lambda: list(harness.daemon.containers)
    ctx = run_context()
    run_id = str(ctx.actor.id)
    routes = [RouteBinding(route="provider-prv_1", provider_id="prv_1")]

    await harness.service.start_box(ctx, spec(run_id=run_id, routes=routes))

    assert broker.observed_open == [[]], "the run must be open before the container exists"
    ((tenant, opened_run, opened_routes, address),) = broker.opened
    assert (tenant, opened_run, opened_routes) == (ctx.tenant_id, run_id, routes)
    # The token the broker was told about is the one the box holds.
    assert broker.opened_tokens == [harness.tokens.issued[run_id]]


async def test_the_broker_listens_on_its_own_address_on_the_runs_network(
    harness: Harness,
) -> None:
    """G11: the listen address is the broker's endpoint on this run's network, read from the
    daemon, and it is not the box's address."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)

    await harness.service.start_box(ctx, spec(run_id=run_id))

    (network,) = harness.daemon.networks.values()
    endpoint = network["Containers"]["broker"]
    listen_address = broker.opened[0][3]
    assert listen_address == endpoint["IPv4Address"].partition("/")[0]
    assert listen_address != harness.tokens.bindings[run_id].box_address
    # The box-facing host name resolves to the broker on this network only.
    assert endpoint["Aliases"] == []  # this harness's backend was given no aliases


async def test_start_order_is_issue_open_bind_then_files(harness: Harness) -> None:
    """G9: the token is bound, and the box recorded, before the box's files are written."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    seen_at_bind: list[int] = []
    bind = harness.tokens.bind_broker_token

    async def recording_bind(*args: object) -> None:
        seen_at_bind.append(len(harness.daemon.archives))
        await bind(*args)  # type: ignore[arg-type]

    harness.tokens.bind_broker_token = recording_bind  # type: ignore[method-assign]
    ctx = run_context()
    run_id = str(ctx.actor.id)

    await harness.service.start_box(ctx, spec(run_id=run_id))

    assert seen_at_bind == [0], "no file may reach the box before its token is bound"
    assert len(harness.daemon.archives) == 1
    assert [s for s, _ in broker.calls] == ["open"]
    assert [s for s, _ in harness.tokens.calls] == ["issue", "bind"]


async def test_a_broker_that_will_not_open_the_run_starts_no_box(harness: Harness) -> None:
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    broker.fail_open = ApiError("box.start_failed", status=503)
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert refused.value.code == "box.start_failed"
    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]
    # Closed anyway: the broker may have opened the run and lost its answer.
    assert broker.closed == [run_id]


async def test_a_failed_start_after_the_open_closes_the_run_on_the_broker(
    harness: Harness,
) -> None:
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    harness.daemon.fail_exec = 1
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(DockerError):
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert broker.closed == [run_id]
    assert harness.tokens.revoked == [run_id]
    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    # The box was recorded at its start and then torn down by us: it is not a live box.
    assert all(r.box.status == "gone" for r in harness.service.store.all())


async def test_a_broker_missing_from_the_network_starts_no_box(harness: Harness) -> None:
    async def nowhere(_network: object) -> None:
        return None

    harness.backend.broker_address = nowhere  # type: ignore[assignment,method-assign]
    ctx = run_context()

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    assert refused.value.code == "box.start_failed"
    assert harness.daemon.containers == {} and harness.daemon.networks == {}


async def test_stop_box_closes_the_run_on_the_broker_last(harness: Harness) -> None:
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    broker.calls.clear()
    harness.tokens.calls.clear()

    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert [s for s, _ in broker.calls] == ["drain", "close"]
    assert harness.tokens.revoked == [run_id]
    assert harness.daemon.containers == {}


async def test_every_started_box_is_shown_to_the_observer(harness: Harness) -> None:
    seen: list[str] = []

    class Observer:
        async def observe(self, record: object) -> None:
            seen.append(record.box.id)  # type: ignore[attr-defined]

    harness.service.observer = Observer()
    ctx = run_context()

    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    assert seen == [box.id]


@pytest.mark.parametrize(
    ("failure", "revoked"),
    [
        (TimeoutError(), True),
        (ApiError("platform.unavailable", status=503), True),
        (ApiError("auth.forbidden", status=403), False),
    ],
)
async def test_an_issue_whose_outcome_is_unknown_is_revoked_anyway(
    harness: Harness, failure: Exception, revoked: bool
) -> None:
    """A lost or 5xx answer may follow a token M1 did mint: revoke it. A refusal minted none."""
    harness.tokens.fail_issue = failure
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(type(failure)):
        await harness.service.start_box(ctx, spec(run_id=run_id))

    assert harness.tokens.revoked == ([run_id] if revoked else [])
    assert harness.daemon.networks == {}


async def test_a_workspace_above_the_maximum_or_with_none_allowed_is_refused(
    harness: Harness,
) -> None:
    """S10-3: a ``/w`` is bounded by the installation's maximum, and a maximum naming no
    workspace admits none; refused before anything exists, never an unbounded tmpfs."""
    ctx = run_context()
    asked = SMALL.model_copy(update={"workspace_mb": 512})
    with pytest.raises(ApiError) as refused:  # this harness's maximum names no workspace
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=asked))
    assert (refused.value.code, refused.value.details) == (
        "box.limit_above_maximum",
        {"limit": "workspace_mb"},
    )
    harness.service.maximum_limits = MAXIMUM.model_copy(update={"workspace_mb": 511})
    with pytest.raises(ApiError) as above:
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=asked))
    assert above.value.details == {"limit": "workspace_mb"}
    assert harness.daemon.containers == {} and harness.tokens.calls == []
    # The control: at the maximum it starts, with its /w.
    harness.service.maximum_limits = MAXIMUM.model_copy(update={"workspace_mb": 512})
    await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id), limits=asked))
    assert "/w" in harness.daemon.only_container()["HostConfig"]["Tmpfs"]


# --- cleanup under cancellation, lost answers and a failed close (oaf-runner#33) -----------------


async def test_a_start_cancelled_mid_way_still_destroys_the_box_revokes_and_closes(
    harness: Harness,
) -> None:
    """Item 4: ``asyncio.CancelledError`` is not an ``Exception``. A start cancelled while M1 binds
    the token (the box exists, the token is live, the run is open on the broker) must still undo
    all three."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    entered = asyncio.Event()

    async def hang(*_args: object) -> None:
        entered.set()
        await asyncio.Event().wait()

    harness.tokens.bind_broker_token = hang  # type: ignore[method-assign]
    ctx = run_context()
    run_id = str(ctx.actor.id)

    task = asyncio.create_task(harness.service.start_box(ctx, spec(run_id=run_id)))
    await asyncio.wait_for(entered.wait(), 2)
    assert harness.daemon.containers, "the box exists when the cancel lands"
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)

    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]
    assert broker.closed == [run_id] and broker.closed_boxes == broker.opened_boxes
    assert all(r.box.status == "gone" for r in harness.service.store.all())


async def test_a_second_cancel_during_the_cleanup_does_not_cut_it_short(
    harness: Harness,
) -> None:
    """The cleanup is shielded: cancelling the start again while it runs leaves it running."""
    entered, revoking, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    revoke = harness.tokens.revoke_broker_tokens

    async def hang(*_args: object) -> None:
        entered.set()
        await asyncio.Event().wait()

    async def slow_revoke(ctx: object, run_id: str) -> None:
        revoking.set()
        await release.wait()
        await revoke(ctx, run_id)  # type: ignore[arg-type]

    harness.tokens.bind_broker_token = hang  # type: ignore[method-assign]
    harness.tokens.revoke_broker_tokens = slow_revoke  # type: ignore[method-assign]
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)

    task = asyncio.create_task(harness.service.start_box(ctx, spec(run_id=run_id)))
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    await asyncio.wait_for(revoking.wait(), 2)
    task.cancel()  # the second cancel, mid-cleanup
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)
    release.set()
    for _ in range(50):
        if broker.closed:
            break
        await asyncio.sleep(0.01)

    assert harness.tokens.revoked == [run_id]
    assert broker.closed == [run_id]
    assert harness.daemon.containers == {} and harness.daemon.networks == {}


async def test_a_network_whose_create_answer_is_lost_to_a_cancel_is_removed(
    harness: Harness,
) -> None:
    """Item 4: the daemon made the network and the cancel landed before its answer did."""
    create = harness.backend.create_network

    async def made_then_cancelled(run_id: str, *, box_id: str | None = None) -> object:
        await create(run_id, box_id=box_id)
        raise asyncio.CancelledError

    harness.backend.create_network = made_then_cancelled  # type: ignore[assignment,method-assign]
    ctx = run_context()

    with pytest.raises(asyncio.CancelledError):
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    assert harness.daemon.networks == {}
    assert harness.tokens.calls == [], "no token was asked for"


async def test_an_issue_whose_answer_was_lost_is_revoked_again_after_a_delay(
    harness: Harness,
) -> None:
    """Item 2: M1 may mint the token after the first revoke. A second one follows."""
    harness.service.late_revoke_s = 0.01
    harness.tokens.fail_issue = TimeoutError()
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(TimeoutError):
        await harness.service.start_box(ctx, spec(run_id=run_id))
    assert harness.tokens.revoked == [run_id]
    await asyncio.gather(*harness.service._background)

    assert harness.tokens.revoked == [run_id, run_id]


async def test_the_late_revoke_spares_a_retry_that_started_the_run_meanwhile(
    harness: Harness,
) -> None:
    """The revoke takes every token of the run: once a retry has a live box, the late one would
    take the retry's token, so it is skipped."""
    harness.service.late_revoke_s = 0.05
    harness.tokens.fail_issue = TimeoutError()
    ctx = run_context()
    run_id = str(ctx.actor.id)
    with pytest.raises(TimeoutError):
        await harness.service.start_box(ctx, spec(run_id=run_id))
    harness.tokens.fail_issue = None

    await harness.service.start_box(ctx, spec(run_id=run_id))
    await asyncio.gather(*harness.service._background)

    assert harness.tokens.revoked == [run_id], "the retry's box keeps its token"


async def test_a_refused_issue_schedules_no_late_revoke(harness: Harness) -> None:
    harness.tokens.fail_issue = ApiError("auth.forbidden", status=403)
    ctx = run_context()
    with pytest.raises(ApiError):
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    assert harness.service._background == set()


async def test_a_close_the_broker_does_not_answer_keeps_the_box_stopping_until_a_retry(
    harness: Harness,
) -> None:
    """Item 5: a swallowed close left the run's listeners open until the broker restarted, with
    the box already marked gone, so no retry would ever close them."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    broker.fail_close = RuntimeError("broker is not there")

    with pytest.raises(ApiError) as failed:
        await harness.service.stop_box(ctx, box.id, "run_ended")

    assert failed.value.code == "platform.unavailable"
    assert (await harness.service.get_box(ctx, box.id)).status == "stopping"
    assert harness.daemon.containers == {} and harness.daemon.networks == {}
    assert harness.tokens.revoked == [run_id]

    broker.fail_close = None
    broker.calls.clear()
    await harness.service.stop_box(ctx, box.id, "run_ended")

    assert broker.closed == [run_id] and broker.closed_boxes == [box.id]
    assert [s for s, _ in broker.calls] == ["close"], "the retry only closes"
    assert harness.tokens.revoked == [run_id], "and does not revoke a second time"
    assert (await harness.service.get_box(ctx, box.id)).status == "gone"


async def test_every_broker_open_and_close_names_the_start_attempt(harness: Harness) -> None:
    """Item 3, the runner's half: the broker can only refuse a late open if the open and the close
    that undid it carry the same attempt id."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    harness.daemon.fail_exec = 1
    ctx = run_context()
    run_id = str(ctx.actor.id)
    with pytest.raises(DockerError):
        await harness.service.start_box(ctx, spec(run_id=run_id))
    harness.daemon.fail_exec = None
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    await harness.service.stop_box(ctx, box.id, "run_ended")

    first, second = broker.opened_boxes
    assert first != second and second == box.id
    assert broker.closed_boxes == [first, second]


async def test_shutdown_runs_a_waiting_late_revoke_now_instead_of_dropping_it(
    harness: Harness,
) -> None:
    """Review round 1: a late revoke cancelled at shutdown could leave a late-minted token live."""
    harness.tokens.fail_issue = TimeoutError()
    ctx = run_context()
    run_id = str(ctx.actor.id)
    with pytest.raises(TimeoutError):
        await harness.service.start_box(ctx, spec(run_id=run_id))
    assert len(harness.service._background) == 1  # waiting LATE_REVOKE_SECONDS (60 s)

    await asyncio.wait_for(harness.service.aclose(), 2)

    assert harness.service._background == set()
    assert harness.tokens.revoked == [run_id, run_id], "the second revoke ran at shutdown"


async def test_shutdown_is_bounded_when_a_late_revoke_hangs(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oaf_runner.boxes import service as service_module

    monkeypatch.setattr(service_module, "SHUTDOWN_SECONDS", 0.1)
    harness.tokens.fail_issue = TimeoutError()
    ctx = run_context()
    with pytest.raises(TimeoutError):
        await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))

    async def hang(*_args: object) -> None:
        await asyncio.Event().wait()

    harness.tokens.revoke_broker_tokens = hang  # type: ignore[method-assign]
    await asyncio.wait_for(harness.service.aclose(), 2)
    assert harness.service._background == set()


async def test_shutdown_also_runs_a_late_revoke_spawned_by_a_cleanup_still_running(
    harness: Harness,
) -> None:
    """Review round 2: a start whose issue answer was lost is still unwinding when shutdown
    begins; the late revoke its unwind spawns mid-shutdown completes before ``aclose`` returns."""
    entered, release = asyncio.Event(), asyncio.Event()
    abandon = harness.backend.abandon_run

    async def slow_abandon(run_id: str, box_id: str | None = None) -> None:
        entered.set()
        await release.wait()
        await abandon(run_id, box_id)

    revoke = harness.tokens.revoke_broker_tokens

    async def slow_revoke(ctx: object, run_id: str) -> None:
        # A real revoke is a network call: still running when the unwind that spawned it ends.
        await asyncio.sleep(0.05)
        await revoke(ctx, run_id)  # type: ignore[arg-type]

    harness.backend.abandon_run = slow_abandon  # type: ignore[method-assign]
    harness.tokens.revoke_broker_tokens = slow_revoke  # type: ignore[method-assign]
    harness.tokens.fail_issue = TimeoutError()
    ctx = run_context()
    run_id = str(ctx.actor.id)

    start = asyncio.create_task(harness.service.start_box(ctx, spec(run_id=run_id)))
    await asyncio.wait_for(entered.wait(), 2)
    closing = asyncio.create_task(harness.service.aclose())
    await asyncio.sleep(0)  # aclose has taken its first look: only the unwind is running
    release.set()  # the unwind goes on, revokes once and spawns the late revoke
    await asyncio.wait_for(closing, 2)

    assert harness.tokens.revoked == [run_id, run_id], "the late revoke ran before aclose returned"
    assert harness.service._background == set()
    with pytest.raises(TimeoutError):
        await start


async def test_each_start_attempt_is_stamped_newer_than_the_last_and_closes_with_its_stamp(
    harness: Harness,
) -> None:
    """The broker orders attempts by these stamps, so a retry's must be larger than the failed
    start's, and every close must carry its own attempt's stamp."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    harness.daemon.fail_exec = 1
    ctx = run_context()
    run_id = str(ctx.actor.id)
    with pytest.raises(DockerError):
        await harness.service.start_box(ctx, spec(run_id=run_id))
    harness.daemon.fail_exec = None
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    await harness.service.stop_box(ctx, box.id, "run_ended")

    (o1, b1, s1), (c1, cb1, cs1), (o2, b2, s2), (c2, cb2, cs2) = broker.stamps
    assert (o1, c1, o2, c2) == ("open", "close", "open", "close")
    assert (cb1, cs1) == (b1, s1) and (b2, cb2, cs2) == (box.id, box.id, s2)
    assert s2 > s1 > 0


async def test_start_box_gives_the_broker_the_limits_from_the_engine_spec(
    harness: Harness,
) -> None:
    """oaf-runner#64: the run's pinned models and max_steps reach the broker from the engine spec
    M9 built, never from the box; the diagnostic box gets its own explicit bound, never none."""
    from oaf_kernel.contracts.m10_runner import BoxSpec
    from pydantic import SecretStr

    from oaf_runner.broker.steps import ModelLimits
    from tests.test_broker_steps import limited_engine_spec

    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)
    document = limited_engine_spec(run=4)
    document["run_id"] = run_id
    agent = BoxSpec(
        run_id=run_id,
        fencing=1,
        kind="agent",
        image=AGENT_IMAGE,
        limits=SMALL,
        routes=[RouteBinding(route="provider-prv_1", provider_id="prv_1")],
        run_token=SecretStr("planted-run-token-" + "7" * 16),
        engine_spec=document,
        model_calls_used=3,
    )
    await harness.service.start_box(ctx, agent)
    diagnostic = run_context()
    await harness.service.start_box(
        diagnostic,
        spec(
            run_id=str(diagnostic.actor.id),
            kind="diagnostic",
            image=DIAGNOSTIC_IMAGE,
            with_engine=False,
        ),
    )

    pinned = frozenset({("prv_1", "model-a"), ("prv_2", "model-b")})
    # oaf-kernel#179: the run's count of earlier model calls rides with its limits.
    assert broker.model_limits == [
        ModelLimits(4, pinned, model_calls_used=3),
        ModelLimits.diagnostic(),
    ]


async def test_an_engine_box_without_model_calls_used_is_refused(harness: Harness) -> None:
    """oaf-kernel#179, fail closed: an engine box M9 could not count is never started, so the
    broker never starts a restarted run's step count at zero. Refused before a token, a network
    or a container exists, after the fencing check (the fake's order)."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=run_id, model_calls_used=None))

    assert refused.value.code == "box.start_failed"
    assert broker.opened == [] and harness.daemon.containers == {}
    assert harness.tokens.calls == [], "an uncountable box reached M1"
    # The control: the same spec with a count starts.
    await harness.service.start_box(ctx, spec(run_id=run_id, model_calls_used=0))
    assert len(harness.daemon.containers) == 1


async def test_a_spec_restoring_a_workspace_snapshot_is_refused_without_m18(
    harness: Harness,
) -> None:
    """oaf-runner#67: a service with no M18 cannot read the snapshot, so a resumed run is refused
    before anything exists, never started on a fresh workspace."""
    from oaf_kernel.contracts.m10_runner import WorkspaceSnapshot

    ctx = run_context()
    resumed = spec(run_id=str(ctx.actor.id)).model_copy(
        update={
            "workspace_snapshot": WorkspaceSnapshot(file_id="fil_1", digest="sha256:" + "a" * 64)
        }
    )

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, resumed)

    assert refused.value.code == "box.start_failed"
    assert harness.daemon.containers == {}


async def test_a_box_with_a_provider_route_and_no_engine_spec_is_refused(harness: Harness) -> None:
    """oaf-runner#64 round 1, fail closed: only an engine spec (or the diagnostic box's own bound)
    gives the broker model limits, so any other box asking for a provider route never starts."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    routes = [RouteBinding(route="provider-prv_1", provider_id="prv_1")]

    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(
            ctx, spec(run_id=str(ctx.actor.id), routes=routes, with_engine=False)
        )

    assert refused.value.code == "box.start_failed"
    assert broker.opened == [] and harness.daemon.containers == {}


# --- oaf-runner#94: a long-lived run's steps are per input ---------------------------------------


async def test_an_input_seq_rides_with_the_limits_and_needs_an_engine(harness: Harness) -> None:
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)
    with pytest.raises(ApiError) as refused:
        await harness.service.start_box(ctx, spec(run_id=run_id, with_engine=False, input_seq=2))
    assert refused.value.code == "box.start_failed" and broker.opened == []
    await harness.service.start_box(ctx, spec(run_id=run_id, model_calls_used=5, input_seq=2))
    limits = broker.model_limits[-1]
    assert limits is not None and (limits.model_calls_used, limits.input_seq) == (5, 2)


async def test_begin_input_checks_the_box_and_claim_before_it_tells_the_broker(
    harness: Harness,
) -> None:
    """Only the caller's run's running box at its own generation; a session credential, another
    run's box, a stale fencing and a stopped box tell the broker nothing."""
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box = await harness.service.start_box(ctx, spec(run_id=run_id))
    other = run_context()
    for caller, fencing, code in (
        (ctx, 2, "box.stale_fencing"),
        (other, 1, "box.not_found"),
    ):
        with pytest.raises(ApiError) as refused:
            await harness.service.begin_input(caller, box.id, fencing, 2, 0)
        assert refused.value.code == code
    with pytest.raises(ApiError):
        await harness.service.begin_input(
            run_context().model_copy(update={"credential": "session"}), box.id, 1, 2, 0
        )
    assert broker.inputs_begun == []
    await harness.service.begin_input(ctx, box.id, 1, 2, 4)
    assert broker.inputs_begun == [(run_id, box.id, 2, 4)]
    await harness.service.stop_box(ctx, box.id, "done")
    with pytest.raises(ApiError) as gone:
        await harness.service.begin_input(ctx, box.id, 1, 3, 0)
    assert gone.value.code == "box.not_found" and len(broker.inputs_begun) == 1


async def test_a_broker_that_cannot_be_told_answers_platform_unavailable(harness: Harness) -> None:
    broker: RecordingBrokerControl = harness.service.broker  # type: ignore[assignment]
    ctx = run_context()
    box = await harness.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    broker.fail_begin_input = RuntimeError("control unreachable")
    with pytest.raises(ApiError) as refused:
        await harness.service.begin_input(ctx, box.id, 1, 2, 0)
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
