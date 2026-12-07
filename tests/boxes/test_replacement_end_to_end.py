# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A failed replacement start changes nothing the live box uses (oaf-runner#110, end to end).

The whole start path is real except the daemon and M1: ``BoxService`` on the Docker backend over
the fake daemon, the broker's control channel over HTTP into a real ``RunListeners`` and broker
(listening on loopback addresses, so the per-run addresses really bind), and M1 modelled per
token. A healthy box serves the run; a replacement start for the same run then fails. Afterwards
every piece the healthy box depends on must be as it was:

- its M1 broker token still resolves;
- the broker still listens on its address, knows its token and keeps its routes, and it is still
  the run's current attempt (its next input is applied);
- its network still exists and the broker is still attached to it;
- its container and its record are untouched.

And the failed attempt leaves nothing of its own behind: no container, no network, no listener.
"""

import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import Limits, NetworkHandle
from oaf_kernel.errors import ApiError

from oaf_runner.backends.docker import LABEL_BOX, LABEL_RUN, DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.broker.control import (
    BeginInput,
    HttpBrokerControl,
    RunListeners,
    create_control_app,
)
from oaf_runner.broker.core import token_digest_of
from tests.boxes.doubles import AGENT_IMAGE, TEST_INSTALL, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.boxes.test_failed_replacement import TokenModel
from tests.broker_harness import World, world
from tests.test_slice_wiring import POOL, TOKEN, _free_port

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)


@dataclass
class Stack:
    service: BoxService
    daemon: FakeDaemon
    tokens: TokenModel
    listeners: RunListeners
    world: World


@pytest.fixture
async def stack() -> AsyncIterator[Stack]:
    async with world() as w:
        listeners = RunListeners(
            w.broker, w.relay, POOL, broker_port=_free_port(), relay_port=_free_port()
        )
        control = HttpBrokerControl(
            "http://broker:8090",
            TOKEN,
            transport=httpx.ASGITransport(app=create_control_app(listeners, TOKEN)),
        )
        daemon = FakeDaemon()
        backend = DockerBackend(
            DockerApi("unix:///var/run/docker.sock", transport=daemon.transport()),
            # Loopback subnets: the broker's address on each run's network is one this host can
            # really bind, so the run listeners are real sockets.
            subnet_pool="127.77.0.0/16",
            subnet_prefix=28,
            broker_container="broker",
            box_broker_url="http://broker:8080",
            box_api_url="http://broker:8081",
            box_user="10001:10001",
            pids_limit=256,
            install_id=TEST_INSTALL,
        )
        tokens = TokenModel()
        service = BoxService(
            backend,
            tokens=tokens,
            allowed_images={AGENT_IMAGE},
            maximum_limits=MAXIMUM,
            box_broker_url="http://broker:8080",
            store=BoxStore(),
            broker=control,
            late_revoke_s=0.01,
        )
        try:
            yield Stack(service, daemon, tokens, listeners, w)
        finally:
            await service.aclose()
            await control.aclose()
            await listeners.aclose()


def _run_networks(daemon: FakeDaemon, run_id: str) -> dict[str, dict[str, object]]:
    return {
        nid: n
        for nid, n in daemon.networks.items()
        if (n.get("Labels") or {}).get(LABEL_RUN) == run_id
    }


def _listens(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=1):
            return True
    except OSError:
        return False


@pytest.mark.parametrize("failure", ["container_start", "container_create", "no_address"])
async def test_a_failed_replacement_start_changes_nothing_the_live_box_uses(
    stack: Stack, failure: str
) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    key = (ctx.tenant_id, run_id)
    healthy = await stack.service.start_box(ctx, spec(run_id=run_id, fencing=1))
    [token] = stack.tokens.by_run[run_id]
    [(network_id, _network)] = _run_networks(stack.daemon, run_id).items()
    [address] = stack.listeners.addresses()
    assert stack.listeners._current[key] == healthy.id
    routes_before = set(stack.world.broker._runs[key].routes)
    containers_before = set(stack.daemon.containers)

    if failure == "container_start":
        stack.daemon.fail_container_start = 500
    elif failure == "container_create":
        stack.daemon.fail_container_create = 500
    else:
        stack.daemon.address_override = ""
    with pytest.raises((DockerError, ApiError)):
        await stack.service.start_box(ctx, spec(run_id=run_id, fencing=2))
    stack.daemon.fail_container_start = stack.daemon.fail_container_create = None
    stack.daemon.address_override = None

    # M1: the healthy box's token still resolves.
    assert stack.tokens.resolves(token)
    # The broker: still listening for it, its current attempt, its token and routes kept.
    assert stack.listeners.addresses() == [address], "the healthy box's listener was ended"
    assert _listens(address, stack.listeners.broker_port)
    assert stack.listeners._current.get(key) == healthy.id
    assert stack.world.broker.carries_known_token(str(token))
    assert set(stack.world.broker._runs[key].routes) == routes_before
    assert await stack.listeners.begin_input(
        BeginInput(
            tenant_id=ctx.tenant_id,
            run_id=run_id,
            box_id=healthy.id,
            input_seq=2,
            model_calls_used=0,
        )
    )
    # The network: still there, the broker still on it.
    networks = _run_networks(stack.daemon, run_id)
    assert list(networks) == [network_id], "the healthy box's network was removed, or one leaked"
    assert "broker" in (networks[network_id].get("Containers") or {}), "broker detached"
    # The box: untouched, and nothing of the failed attempt left behind.
    assert set(stack.daemon.containers) == containers_before
    [live] = stack.service.store.live()
    assert live.box.id == healthy.id and live.box.status == "running"


async def test_the_failed_attempts_token_digest_does_not_stay_with_the_broker(stack: Stack) -> None:
    """The failed attempt's token digest goes with its close: the broker serves the live box."""
    ctx = run_context()
    run_id = str(ctx.actor.id)
    await stack.service.start_box(ctx, spec(run_id=run_id, fencing=1))
    stack.daemon.fail_container_start = 500
    with pytest.raises(DockerError):
        await stack.service.start_box(ctx, spec(run_id=run_id, fencing=2))
    _healthy, failed = stack.tokens.by_run[run_id]
    length, digest = token_digest_of(failed)
    assert f"{length}:{digest}" not in stack.world.broker.stored_token_material()


async def test_alone_on_its_run_a_failed_start_still_leaves_nothing(stack: Stack) -> None:
    """The control: with no live box, the failed start's close and teardown are as complete as
    before -- no listener, no network, no broker state, the token revoked."""
    ctx = run_context()
    run_id = str(ctx.actor.id)
    stack.daemon.fail_container_start = 500
    with pytest.raises(DockerError):
        await stack.service.start_box(ctx, spec(run_id=run_id))
    assert stack.listeners.addresses() == []
    assert (ctx.tenant_id, run_id) not in stack.world.broker._runs
    assert _run_networks(stack.daemon, run_id) == {}
    assert stack.tokens.revoked == [run_id]


class ContractOnlyBackend(DockerBackend):
    """A backend written to the kernel's ``RunnerBackend.create_network(run_id)`` and nothing
    more: it takes no start attempt, so its networks carry the run label alone."""

    async def create_network(self, run_id: str) -> NetworkHandle:  # type: ignore[override]
        return await super().create_network(run_id)


async def test_a_backend_with_only_the_contract_signature_still_works_and_keeps_the_rule(
    stack: Stack,
) -> None:
    """Review round 2 of the follow-up: ``start_box`` must not pass the attempt to a backend whose
    ``create_network`` is the contract's. It starts boxes, and a failed replacement still leaves
    the live box's network and broker -- the endpoint check, with no label to go on."""
    stack.service.backend.__class__ = ContractOnlyBackend
    ctx = run_context()
    run_id = str(ctx.actor.id)
    healthy = await stack.service.start_box(ctx, spec(run_id=run_id, fencing=1))
    [(network_id, network)] = _run_networks(stack.daemon, run_id).items()
    assert LABEL_BOX not in (network.get("Labels") or {})

    stack.daemon.fail_container_start = 500
    with pytest.raises(DockerError):
        await stack.service.start_box(ctx, spec(run_id=run_id, fencing=2))

    networks = _run_networks(stack.daemon, run_id)
    assert list(networks) == [network_id]
    assert "broker" in (networks[network_id].get("Containers") or {})
    assert (
        stack.listeners.addresses()
        and stack.listeners._current[(ctx.tenant_id, run_id)] == healthy.id
    )
