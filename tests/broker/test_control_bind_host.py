# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Spike: ``bind_host`` across the runner-to-broker control channel (glue#55)."""

from collections.abc import AsyncIterator

import httpx
import pytest
from pydantic import SecretStr

from oaf_runner.broker.control import (
    BIND_HOST_PATH,
    HttpBrokerControl,
    RunListeners,
    create_control_app,
)
from tests.broker_harness import World, world
from tests.test_slice_wiring import POOL, TOKEN, _free_port

ADDRESS = "127.0.0.9"
HOST = "news.example.com"


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


@pytest.fixture
async def control(w: World) -> AsyncIterator[tuple[RunListeners, HttpBrokerControl, httpx.ASGITransport]]:
    listeners = RunListeners(w.broker, w.relay, POOL, broker_port=0, relay_port=0)
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    transport = httpx.ASGITransport(app=create_control_app(listeners, TOKEN))
    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=transport)
    try:
        yield listeners, client, transport
    finally:
        await client.aclose()
        await listeners.aclose()


async def _open(client: HttpBrokerControl, tenant: str, box_id: str, stamp: int) -> None:
    await client.open_run(
        tenant, "run_1", [], ADDRESS, SecretStr(f"brk_token_{box_id}"), box_id=box_id, stamp=stamp
    )


def _routes(w: World, tenant: str) -> set[str]:
    run = w.broker._runs.get((tenant, "run_1"))
    return set(run.routes) if run is not None else set()


async def test_bind_host_on_the_current_attempt_adds_the_route(w: World, control) -> None:
    _listeners, client, _t = control
    tenant = w.tenant("A")
    await _open(client, tenant, "box_1", 1)
    assert await client.bind_host(tenant, "run_1", HOST, box_id="box_1") is True
    assert f"free.{HOST}" in _routes(w, tenant)


async def test_bind_host_after_close_records_nothing(w: World, control) -> None:
    _listeners, client, _t = control
    tenant = w.tenant("A")
    await _open(client, tenant, "box_1", 1)
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)
    assert await client.bind_host(tenant, "run_1", HOST, box_id="box_1") is False
    assert f"free.{HOST}" not in _routes(w, tenant)


async def test_bind_host_from_an_older_attempt_records_nothing(w: World, control) -> None:
    _listeners, client, _t = control
    tenant = w.tenant("A")
    await _open(client, tenant, "box_1", 1)
    await client.open_run(
        tenant, "run_1", [], "127.0.0.10", SecretStr("brk_token_2"), box_id="box_2", stamp=2
    )
    assert await client.bind_host(tenant, "run_1", HOST, box_id="box_1") is False
    assert f"free.{HOST}" not in _routes(w, tenant)


async def test_bind_host_without_the_service_token_is_401(w: World, control) -> None:
    _listeners, _client, transport = control
    async with httpx.AsyncClient(transport=transport, base_url="http://broker:8090") as raw:
        answer = await raw.post(
            BIND_HOST_PATH,
            json={"tenant_id": "t", "run_id": "run_1", "box_id": "box_1", "host": HOST},
        )
    assert answer.status_code == 401
