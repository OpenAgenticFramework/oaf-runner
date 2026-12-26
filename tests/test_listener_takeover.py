# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A run starts on an address a dead run's listeners still hold (oaf-runner#37).

A replaced runner never closes the runs the one before it opened, so the broker keeps listening on
their addresses. Docker then gives the same subnet to a new run. Every such open failed to bind
until the broker was restarted.
"""

import socket
from collections.abc import AsyncIterator

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import RouteBinding
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_runner.broker.control import HttpBrokerControl, RunListeners, create_control_app
from tests.broker_harness import World, world
from tests.test_slice_wiring import POOL, TOKEN, _free_port

REUSED = "127.0.0.9"
OTHER = "127.0.0.10"
OLD = SecretStr("brk_dead_run_token_1")
NEW = SecretStr("brk_new_run_token_2")

Control = tuple[RunListeners, HttpBrokerControl]


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


@pytest.fixture
async def control(w: World) -> AsyncIterator[Control]:
    listeners = RunListeners(w.broker, w.relay, POOL, broker_port=0, relay_port=0)
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    app = create_control_app(listeners, TOKEN)
    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=httpx.ASGITransport(app=app))
    try:
        yield listeners, client
    finally:
        await client.aclose()
        await listeners.aclose()


def _answers(listeners: RunListeners, address: str) -> bool:
    try:
        for port in (listeners.broker_port, listeners.relay_port):
            with socket.create_connection((address, port), timeout=1):
                pass
    except OSError:
        return False
    return True


async def test_a_new_run_starts_on_a_dead_runs_address(w: World, control: Control) -> None:
    listeners, client = control
    dead, tenant = w.tenant("A"), w.tenant("B")
    await client.open_run(dead, "run_old", [], REUSED, OLD, box_id="box_1", stamp=1)

    routes = [RouteBinding(route="llm", provider_id="prv_1")]
    await client.open_run(tenant, "run_new", routes, REUSED, NEW, box_id="box_2", stamp=2)

    assert listeners.addresses() == [REUSED]
    assert _answers(listeners, REUSED)
    assert set(w.broker._runs[(tenant, "run_new")].routes) == {"llm"}
    # Nothing of the dead run is left, its token least of all.
    assert (dead, "run_old") not in w.broker._runs
    assert not w.broker.carries_known_token(OLD.get_secret_value())
    assert w.broker.carries_known_token(NEW.get_secret_value())

    # A late close of the dead run does not reach the new one.
    await client.close_run(dead, "run_old", box_id="box_1", stamp=1)
    assert _answers(listeners, REUSED)
    assert w.broker.carries_known_token(NEW.get_secret_value())

    await client.close_run(tenant, "run_new", box_id="box_2", stamp=2)
    assert listeners.addresses() == []
    assert not _answers(listeners, REUSED)


async def test_a_run_with_a_live_box_elsewhere_loses_only_the_address(
    w: World, control: Control
) -> None:
    listeners, client = control
    tenant = w.tenant("A")
    routes = [RouteBinding(route="llm", provider_id="prv_1")]
    await client.open_run(tenant, "run_1", [], REUSED, OLD, box_id="box_1", stamp=1)
    # The run's next box, on a network of its own, started after the runner was replaced.
    live = SecretStr("brk_live_box_token_3")
    await client.open_run(tenant, "run_1", routes, OTHER, live, box_id="box_2", stamp=5)

    # Its stamp is older than the live box's: only the address's own stamp counts.
    await client.open_run(tenant, "run_2", [], REUSED, NEW, box_id="box_3", stamp=4)

    assert listeners.addresses() == [OTHER, REUSED]
    assert set(w.broker._runs[(tenant, "run_1")].routes) == {"llm"}
    assert w.broker.carries_known_token(live.get_secret_value())
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=5)
    assert listeners.addresses() == [REUSED]
    assert _answers(listeners, REUSED)


@pytest.mark.parametrize("stamp", [1, 2])
async def test_a_late_open_does_not_take_a_newer_runs_address(
    w: World, control: Control, stamp: int
) -> None:
    listeners, client = control
    tenant = w.tenant("A")
    await client.open_run(tenant, "run_new", [], REUSED, NEW, box_id="box_2", stamp=2)

    with pytest.raises(ApiError) as refused:
        await client.open_run(tenant, "run_old", [], REUSED, OLD, box_id="box_1", stamp=stamp)

    assert refused.value.code == "box.start_failed"
    assert _answers(listeners, REUSED)
    assert w.broker.carries_known_token(NEW.get_secret_value())
    assert not w.broker.carries_known_token(OLD.get_secret_value())
    assert (tenant, "run_old") not in w.broker._runs


async def test_an_open_the_broker_refuses_leaves_no_listener_taken_over(
    w: World, control: Control, monkeypatch: pytest.MonkeyPatch
) -> None:
    listeners, client = control
    tenant = w.tenant("A")
    await client.open_run(tenant, "run_old", [], REUSED, OLD, box_id="box_1", stamp=1)

    def refuse(*args: object, **kwargs: object) -> None:
        raise ApiError("request.validation", status=422)

    with monkeypatch.context() as patched:
        patched.setattr(w.broker, "open_run", refuse)
        with pytest.raises(ApiError):
            await client.open_run(tenant, "run_new", [], REUSED, NEW, box_id="box_2", stamp=2)
    assert listeners.addresses() == []
    assert not _answers(listeners, REUSED)

    await client.open_run(tenant, "run_new", [], REUSED, NEW, box_id="box_3", stamp=3)
    assert _answers(listeners, REUSED)
