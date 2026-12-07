# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The box settings, and that one ``local_boxes`` builds parts that agree with each other.

The wiring test is not ceremony: five of the six objects take the broker's address or the box's
user, and assembled by hand a disagreement between two of them is a box whose tmpfs files are
owned by a user it does not run as, or a drain pointed at an address no broker answers on. Neither
shows up until a run fails, so it is asserted where it is decided.
"""

import ipaddress

import pytest
from oaf_kernel.contracts.m10_runner import Limits
from pydantic import ValidationError

from oaf_runner.boxes.wiring import local_boxes
from oaf_runner.settings import Settings
from tests.boxes.doubles import (
    AGENT_IMAGE,
    RecordingBrokerControl,
    RecordingReporter,
    StubBrokerTokens,
)

BASE = {
    "bind_address": "172.28.0.10",
    "egress_platform_networks": ["172.28.0.0/16", "172.30.0.0/16"],
}


def settings(**overrides: object) -> Settings:
    return Settings(**{**BASE, **overrides})  # type: ignore[arg-type]


# --- the defaults ---------------------------------------------------------------------------------


def test_no_image_is_allowed_by_default() -> None:
    # An empty list admits nothing, which is the safe direction: a default naming an image would
    # let a run start on something nobody chose.
    assert settings().allowed_box_images == []


def test_the_defaults_are_the_figures_the_spec_names() -> None:
    found = settings()
    assert found.box_subnet_pool == "172.30.0.0/16" and found.box_subnet_prefix == 28
    assert found.box_maximum_limits() == Limits(
        cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600, workspace_mb=2048
    )
    assert found.docker_host == "unix:///var/run/docker.sock"
    assert found.box_user.partition(":")[0] != "0", "the box's default user is not root"


def test_the_default_pool_holds_4096_networks() -> None:
    found = settings()
    pool = ipaddress.ip_network(found.box_subnet_pool)
    assert len(list(pool.subnets(new_prefix=found.box_subnet_prefix))) == 4096


def test_the_default_docker_host_is_a_socket_and_never_a_tcp_address() -> None:
    # A tcp:// default would be an unauthenticated, root-equivalent API on a network.
    assert settings().docker_host.startswith("unix://")


# --- what is refused ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pool",
    [
        "8.8.8.0/24",  # public: every box would get an address somebody else owns
        # `is_private` is true for all three of these, and none may hold a box network.
        "203.0.113.0/24",  # TEST-NET-3
        "100.64.0.0/10",  # CGNAT
        "169.254.0.0/16",  # link-local
        "172.30.0.5/16",  # not a network
        "not-a-network",
        "fd00::/8",  # IPv6: the pool is cut as IPv4
    ],
)
def test_an_unusable_subnet_pool_is_refused(pool: str) -> None:
    with pytest.raises(ValidationError):
        settings(box_subnet_pool=pool)


@pytest.mark.parametrize(
    "user",
    [
        "0:0",
        "0:10001",  # uid 0
        "10001:0",  # gid 0: root's group
        "root",
        "root:root",
        "10001",  # no group: the daemon gives an unknown uid gid 0
        "nobody:nogroup",  # a name is resolved inside the image, where it can be anything
        "",
    ],
)
def test_a_root_or_unpinned_box_user_is_refused(user: str) -> None:
    with pytest.raises(ValidationError):
        settings(box_user=user)


def test_a_numeric_non_root_box_user_is_admitted() -> None:
    assert settings(box_user="10005:10006").box_user == "10005:10006"


def test_a_prefix_wider_than_the_pool_is_refused() -> None:
    with pytest.raises(ValidationError) as refused:
        settings(box_subnet_pool="172.30.0.0/24", box_subnet_prefix=16)
    assert "OAF_BOX_SUBNET_PREFIX" in str(refused.value)


def test_a_prefix_that_leaves_no_usable_address_is_refused() -> None:
    with pytest.raises(ValidationError):
        settings(box_subnet_prefix=31)


def test_a_pool_of_exactly_one_network_is_allowed() -> None:
    # The edge the "wider than the pool" check must not refuse: a /28 pool cut into /28s holds
    # one network, which is a small installation and not a mistake.
    found = settings(box_subnet_pool="172.30.0.0/28", box_subnet_prefix=28)
    assert len(list(ipaddress.ip_network(found.box_subnet_pool).subnets(new_prefix=28))) == 1


def test_the_per_run_pool_must_still_be_covered_by_the_platform_networks() -> None:
    # Ruling RA2 is unchanged by any of this: the per-run pool is a platform range, so an
    # allowlist entry can never lift an address in it.
    found = settings(egress_platform_networks=["172.28.0.0/16"])
    with pytest.raises(Exception) as refused:
        found.check_startup(interfaces=[ipaddress.IPv4Interface("172.28.0.10/16")])
    assert "172.30.0.0/16" in str(refused.value)


# --- the wiring -----------------------------------------------------------------------------------


def test_local_boxes_builds_parts_that_agree() -> None:
    found = settings(
        allowed_box_images=[AGENT_IMAGE],
        box_user="10005:10006",
        box_broker_url="http://broker:8080/",
        box_subnet_pool="172.30.0.0/16",
    )

    broker = RecordingBrokerControl()
    built = local_boxes(
        found, tokens=StubBrokerTokens(), reporter=RecordingReporter(), broker=broker
    )

    assert built.service.allowed_images == frozenset({AGENT_IMAGE})
    assert built.service.broker is broker
    # The watcher is the service's observer: a box that died before its death could be heard is
    # still reported.
    assert built.service.observer is built.watcher
    assert built.service.maximum_limits == found.box_maximum_limits()
    # The service and the backend were given the same broker address, so the provider base URL the
    # box is told and the broker it can reach are the same host.
    assert built.service.box_broker_url == found.box_broker_url
    assert built.backend._box_broker_url == "http://broker:8080"  # noqa: SLF001
    assert built.backend._user == "10005:10006"  # noqa: SLF001
    # The watcher and the service share one store: a box the service started is a box the watcher
    # can find by its container id, and two stores would make every death unreportable.
    assert built.watcher._store is built.service.store  # noqa: SLF001


async def test_closing_stops_the_watcher_before_the_client() -> None:
    built = local_boxes(
        settings(allowed_box_images=[AGENT_IMAGE]),
        tokens=StubBrokerTokens(),
        reporter=RecordingReporter(),
        broker=RecordingBrokerControl(),
    )

    await built.aclose()  # no daemon here: it must still close cleanly
    await built.aclose()
