# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every container is created with a bound on how much host disk its log may take.

The daemon writes a container's log outside the container -- under
``/var/lib/docker/containers/<id>/`` on the host -- so neither ``Memory`` nor the ``/tmp`` tmpfs
sized from ``spec.limits.disk_mb`` reaches it, and Docker's own default for ``json-file`` is
unlimited. A box writing to stdout in a loop would fill the host's disk having broken no limit the
backend sets.

The bound is stamped by :meth:`DockerApi.create_container`, so these tests are written at that
seam rather than against any one create body: there are four body builders already and the point of
putting it at the client is that a fifth is covered without anybody remembering. The last test here
is the one that proves it over a real box start, by reading what was posted rather than by trusting
the seam.
"""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import Limits
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.backends.docker import DockerBackend, ResolvedBoxSpec
from oaf_runner.backends.docker_api import DEFAULT_LOG_CONFIG, DockerApi
from oaf_runner.settings import Settings
from tests.boxes.doubles import TEST_INSTALL, spec
from tests.boxes.fake_daemon import FakeDaemon

POOL = "172.30.0.0/16"
PREFIX = 28
USER = "10001:10002"
PIDS = 256
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=2048)

#: A bound that is not the default, so a test asserting it cannot be satisfied by the constant.
OTHER_BOUND: dict[str, Any] = {"Type": "local", "Config": {"max-size": "1m", "max-file": "2"}}


class Recorder:
    """A daemon that answers every create and keeps the body it was sent."""

    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []

    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            self.bodies.append(dict(httpx.Response(200, content=request.content).json()))
            return httpx.Response(201, json={"Id": new_id("ctr"), "Warnings": []})

        return httpx.MockTransport(handle)


@pytest.fixture
async def recorded() -> AsyncIterator[tuple[DockerApi, Recorder]]:
    daemon = Recorder()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    try:
        yield api, daemon
    finally:
        await api.aclose()


# --- the seam ---------------------------------------------------------------------------------


async def test_a_create_body_naming_no_log_bound_is_sent_with_one(
    recorded: tuple[DockerApi, Recorder],
) -> None:
    """The case every body builder is in today: none of them sets a ``LogConfig``."""
    api, daemon = recorded
    await api.create_container("box", {"Image": "img", "HostConfig": {"NetworkMode": "none"}})
    (body,) = daemon.bodies
    assert body["HostConfig"]["LogConfig"] == DEFAULT_LOG_CONFIG
    # And the rest of the caller's HostConfig is still there: the bound is added, not substituted.
    assert body["HostConfig"]["NetworkMode"] == "none"


async def test_a_body_with_no_host_config_at_all_is_still_bounded(
    recorded: tuple[DockerApi, Recorder],
) -> None:
    """``HostConfig`` is optional in the API, so its absence must not mean an unbounded log."""
    api, daemon = recorded
    await api.create_container("box", {"Image": "img"})
    (body,) = daemon.bodies
    assert body["HostConfig"]["LogConfig"] == DEFAULT_LOG_CONFIG


async def test_the_bound_sent_is_the_one_the_client_was_built_with() -> None:
    """An installation that states its own driver gets its own, not the default.

    Asserted against ``OTHER_BOUND`` rather than the default, so a client that ignored its
    ``log_config`` argument and always stamped the constant fails here.
    """
    daemon = Recorder()
    api = DockerApi(
        "unix:///var/run/docker.sock", transport=daemon.transport(), log_config=OTHER_BOUND
    )
    try:
        await api.create_container("box", {"Image": "img"})
    finally:
        await api.aclose()
    (body,) = daemon.bodies
    assert body["HostConfig"]["LogConfig"] == OTHER_BOUND
    assert body["HostConfig"]["LogConfig"] != DEFAULT_LOG_CONFIG


async def test_a_body_that_sets_its_own_log_config_is_refused(
    recorded: tuple[DockerApi, Recorder],
) -> None:
    """Loudly, rather than by silently keeping one of the two.

    A good create lands first, so "the refused one was not sent" is a fact about this call and not
    about a list that is empty by default.
    """
    api, daemon = recorded
    await api.create_container("fine", {"Image": "img"})
    assert len(daemon.bodies) == 1

    with pytest.raises(ValueError, match="LogConfig"):
        await api.create_container(
            "mine", {"Image": "img", "HostConfig": {"LogConfig": OTHER_BOUND}}
        )
    assert len(daemon.bodies) == 1, "the refused body reached the daemon"


# --- over a real box start ----------------------------------------------------------------------


async def test_every_container_a_box_start_creates_carries_the_bound() -> None:
    """Read off what was posted, so this covers whatever builders the start path uses.

    Not a list of the four builders: it asserts the property of **every** create the start made, so
    a fifth builder added later is covered here without anybody adding a case. The count is
    asserted too -- a start that created nothing would otherwise satisfy "all of them are bounded".
    """
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    try:
        backend = DockerBackend(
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
        box_spec = ResolvedBoxSpec.resolve(spec(run_id=new_id("run")), MAXIMUM)
        backend.stage_run(box_spec.run_id, SecretStr("brk_planted_token"))
        network = await backend.create_network(box_spec.run_id)
        await backend.create_box(box_spec, network)
    finally:
        await api.aclose()

    created = daemon.created("/containers/create")
    assert created, "the start created no container, so this asserts nothing"
    unbounded = [
        body
        for body in created
        if (body.get("HostConfig") or {}).get("LogConfig") != DEFAULT_LOG_CONFIG
    ]
    assert not unbounded, f"{len(unbounded)} of {len(created)} creates carried no log bound"


# --- the settings -------------------------------------------------------------------------------


def test_the_default_settings_build_the_bounded_config() -> None:
    """An installation that says nothing about logging gets the bound, not the daemon's default."""
    assert Settings.model_construct().box_log_config() == DEFAULT_LOG_CONFIG


def test_the_settings_carry_an_operators_own_driver_through() -> None:
    settings = Settings.model_construct(
        box_log_driver="local", box_log_max_size="1m", box_log_max_file=2
    )
    assert settings.box_log_config() == OTHER_BOUND
