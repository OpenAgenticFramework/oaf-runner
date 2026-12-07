# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The control client and a broker that closes idle connections (oaf-kernel#329).

Against a real uvicorn server with its default ``timeout_keep_alive``, as ``broker.main`` runs it.
"""

import asyncio
import threading
import time
from collections import Counter
from collections.abc import Iterator
from typing import Any

import pytest
import uvicorn
from pydantic import SecretStr

from oaf_runner.broker.control import BrokerControlFailed, HttpBrokerControl

BROKER_KEEP_ALIVE_S = 5.0
_ports: dict[str, list[int]] = {}  # per run id, the caller's port of each call


async def broker(scope: Any, receive: Any, send: Any) -> None:
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    run_id = body.decode().split('"run_id":"')[1].split('"')[0]
    _ports.setdefault(run_id, []).append(scope["client"][1])
    headers = [(b"content-type", b"application/json"), (b"content-length", b"2")]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": b"{}"})


@pytest.fixture(scope="module")
def broker_url() -> Iterator[str]:
    config = uvicorn.Config(
        broker, host="127.0.0.1", port=0, lifespan="off", log_config=None, access_log=False
    )
    # The premise of the test: a uvicorn that moves this default must fail here.
    assert config.timeout_keep_alive == BROKER_KEEP_ALIVE_S
    server = uvicorn.Server(config)
    sock = config.bind_socket()
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    for _ in range(1000):
        if server.started:
            break
        time.sleep(0.01)
    assert server.started
    yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    server.should_exit = True
    thread.join(timeout=10)
    sock.close()


async def test_a_call_at_the_brokers_keep_alive_limit_is_answered(broker_url: str) -> None:
    """Idle for just about the broker's limit, the second call is sent as the broker closes."""
    count = 400
    outcomes: Counter[str] = Counter()

    async def two_calls(run_id: str, idle: float) -> None:
        control = HttpBrokerControl(broker_url, SecretStr("svc-token"))
        try:
            await control.drain("ten_1", run_id)
            await asyncio.sleep(idle)
            try:
                await control.drain("ten_1", run_id)
            except BrokerControlFailed as failed:
                outcomes[str(failed)] += 1
            else:
                first, second = _ports[run_id]
                outcomes["reused" if first == second else "fresh"] += 1
        finally:
            await control.aclose()

    async with asyncio.TaskGroup() as group:
        for i in range(count):
            idle = BROKER_KEEP_ALIVE_S - 0.010 + 0.015 * i / count
            group.create_task(two_calls(f"run_limit_{i}", idle))
            await asyncio.sleep(0.004)  # one at a time: a burst is late for the limit, not at it
    assert outcomes == {"fresh": count}


async def test_a_connection_is_kept_between_close_calls_and_not_for_half_the_limit(
    broker_url: str,
) -> None:
    control = HttpBrokerControl(broker_url, SecretStr("svc-token"))
    try:
        await control.drain("ten_1", "run_kept")
        await control.drain("ten_1", "run_kept")
        await asyncio.sleep(BROKER_KEEP_ALIVE_S / 2)
        await control.drain("ten_1", "run_kept")
    finally:
        await control.aclose()
    first, soon, later = _ports["run_kept"]
    assert soon == first
    assert later != first
