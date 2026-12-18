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
putting it at the client is that a fifth builder on these paths is covered without anybody
remembering. One test drives a real box start and reads what was posted, rather than trusting the
seam; the tests after it are about the settings that choose the bound.
"""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import Limits
from oaf_kernel.ids import new_id
from pydantic import SecretStr, ValidationError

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


@pytest.mark.parametrize("value", [{}, None], ids=["empty-mapping", "None"])
async def test_a_body_whose_log_config_is_empty_is_refused_too(
    recorded: tuple[DockerApi, Recorder], value: object
) -> None:
    """The refusal tests whether the KEY is there, not whether its value is truthy.

    The test above passes a populated ``LogConfig``, which a truthiness check and a presence check
    both refuse -- so it cannot tell the two apart, and an empty mapping or a ``None`` under that
    key used to be silently replaced with this client's bound while the docstring claimed they were
    refused. A caller writing either is saying something about logging; overriding it quietly is the
    same fault as overriding a populated one.
    """
    api, daemon = recorded
    await api.create_container("fine", {"Image": "img"})
    assert len(daemon.bodies) == 1

    with pytest.raises(ValueError, match="LogConfig"):
        await api.create_container("mine", {"Image": "img", "HostConfig": {"LogConfig": value}})
    assert len(daemon.bodies) == 1, "the refused create was sent anyway"


# --- over a real box start ----------------------------------------------------------------------


async def test_every_container_a_box_start_creates_carries_the_bound() -> None:
    """Read off what was posted, so this covers whatever builders the start path uses.

    Not a list of the four builders: it asserts the property of **every** create this start made, so
    a fifth builder **reached by this path** is covered without anybody adding a case. That is the
    limit worth stating -- a builder used only by some other entry point never appears in
    ``created`` and this test would stay green. What makes the bound hard to escape is that it is
    stamped at the client rather than per builder, not that this test watches every caller.

    The count is asserted too, because "all of them are bounded" is vacuously true of no creates.
    That assertion alone is weak -- an ordinary successful create makes the list non-empty whether
    or not the bound was stamped -- so it is the per-body assertion below that carries this test.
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


#: The fields a ``Settings`` cannot be built without, so these tests can use the real constructor.
#: ``model_construct`` skips every validator, which is exactly what the tests below are about.
REQUIRED = {"bind_address": "172.28.0.5", "egress_platform_networks": ["172.28.0.0/16"]}


def test_the_default_settings_build_the_bounded_config() -> None:
    """An installation that says nothing about logging gets the bound, not the daemon's default.

    Built through ``Settings(...)`` and not ``model_construct``: the latter skips validation, so it
    would assert what the field defaults are declared to be rather than what an installation that
    loads its settings normally actually ends up with.
    """
    assert Settings(**REQUIRED).box_log_config() == DEFAULT_LOG_CONFIG


def test_the_settings_carry_an_operators_own_driver_through() -> None:
    settings = Settings(
        **REQUIRED, box_log_driver="local", box_log_max_size="1m", box_log_max_file=2
    )
    assert settings.box_log_config() == OTHER_BOUND


def test_a_driver_with_its_own_vocabulary_is_configured_by_box_log_options() -> None:
    """``syslog`` does not read ``max-size``; sending it would make the daemon refuse every
    container. ``box_log_options`` replaces those two settings rather than joining them."""
    settings = Settings(
        **REQUIRED,
        box_log_driver="syslog",
        box_log_options={"syslog-address": "udp://logs.internal:514"},
    )
    assert settings.box_log_config() == {
        "Type": "syslog",
        "Config": {"syslog-address": "udp://logs.internal:514"},
    }


def test_json_file_with_no_size_bound_is_refused() -> None:
    """The one configuration that reads as deliberate and is the defect: ``json-file``'s own
    default is an unlimited host-side log file, so naming it with an empty options mapping asks
    for exactly what these settings exist to prevent."""
    with pytest.raises(ValidationError, match="unlimited log file"):
        Settings(**REQUIRED, box_log_driver="json-file", box_log_options={})


def test_the_refusal_names_the_setting_that_will_actually_clear_it() -> None:
    """The message has to send the operator somewhere that works.

    ``box_log_options`` replaces ``box_log_max_size``, so an operator told to set the latter while
    the former is given would change a value nothing reads. The first version of this message said
    exactly that.
    """
    with pytest.raises(ValidationError, match="put max-size in box_log_options") as held:
        Settings(**REQUIRED, box_log_driver="json-file", box_log_options={})
    assert "will not clear this" in str(held.value)


def test_an_empty_box_log_max_size_is_refused_by_the_field_and_not_by_the_validator() -> None:
    """Which guard answers matters, because they send the operator to different places.

    ``box_log_max_size`` carries ``min_length=1``, so the empty case never reaches the model
    validator above -- which is why that validator's message speaks only about ``box_log_options``.
    This asserts the field error by its pydantic type rather than by the field name: the name
    appears in both guards' messages, so matching on it would pass whichever one fired, which is how
    an earlier version of this test passed while the branch it was written for was unreachable.
    """
    with pytest.raises(ValidationError) as bare:
        Settings(**REQUIRED, box_log_driver="json-file", box_log_max_size="")
    assert [e["type"] for e in bare.value.errors()] == ["string_too_short"]
    assert "unlimited log file" not in str(bare.value)


@pytest.mark.parametrize("driver", ["local", "journald"])
def test_a_driver_other_than_json_file_may_name_no_size_bound(driver: str) -> None:
    """The refusal above is narrow on purpose, and this pins how narrow.

    Both cases matter and they are not the same case. ``local`` ships bounded by Docker's own
    default, so allowing it costs nothing. ``journald`` does **not** -- it writes to host disk under
    ``/var/log/journal``, bounded by ``journald.conf`` and by nothing in this process. It is allowed
    anyway, because an operator naming it has taken their logs somewhere we cannot verify and
    refusing would be us asserting a default we have not read.

    An earlier version of this test named only ``local``, so it demonstrated the harmless half of
    the policy and left the half with a real gap in it untested.
    """
    settings = Settings(**REQUIRED, box_log_driver=driver, box_log_options={})
    assert settings.box_log_config() == {"Type": driver, "Config": {}}


# --- the one line joining the settings to the client ----------------------------------------------


async def test_the_production_wiring_hands_the_settings_bound_to_the_client() -> None:
    """``local_boxes`` builds the only ``DockerApi`` this service creates, and this asserts it is
    built with the operator's bound rather than the module default.

    Written because that line had nothing on it. Measured: reverting it to
    ``DockerApi(settings.docker_host)`` left all fifteen tests in this file green, while an operator
    who set ``box_log_driver`` would have had their choice silently replaced by ``json-file``. The
    settings tests stopped at ``box_log_config()`` and the client tests built ``DockerApi`` by hand,
    so the two halves were each tested and the join between them was not.

    ``local`` with non-default sizes, so passing requires reading the settings -- the module default
    would give ``json-file`` 10m/3 and fail on every field.
    """
    from oaf_runner.boxes.wiring import local_boxes
    from tests.boxes.doubles import RecordingBrokerControl, RecordingReporter, StubBrokerTokens

    settings = Settings(
        **REQUIRED, box_log_driver="local", box_log_max_size="1m", box_log_max_file=2
    )
    built = local_boxes(
        settings,
        tokens=StubBrokerTokens(),
        reporter=RecordingReporter(),
        broker=RecordingBrokerControl(),
    )
    try:
        assert built.api.log_config == OTHER_BOUND
        assert built.api.log_config == settings.box_log_config()
    finally:
        await built.api.aclose()
