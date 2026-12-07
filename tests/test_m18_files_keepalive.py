# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The snapshot's content client and an M18 that closes idle connections (oaf-kernel#329).

Against a real uvicorn server with its default ``timeout_keep_alive``, as oaf-api serves M18's
content routes. A transfer that fails as the server closes is ``SnapshotTransferFailed``: the
pause answers ``box.snapshot_failed``, or the resume ``box.start_failed``.
"""

import asyncio
import threading
import time
from collections import Counter
from collections.abc import Iterator
from datetime import timedelta
from typing import Any, cast

import pytest
import uvicorn
from oaf_kernel.contracts.m18_files import FilesInternalV1, Link
from oaf_kernel.ids import new_id
from oaf_kernel.time import utcnow

from oaf_runner.files import M18SnapshotFiles, SnapshotTransferFailed

M18_KEEP_ALIVE_S = 5.0
_ports: dict[str, list[int]] = {}  # per link secret, the caller's port of each transfer


async def m18(scope: Any, receive: Any, send: Any) -> None:
    while (await receive()).get("more_body"):
        pass
    _ports.setdefault(scope["query_string"].decode(), []).append(scope["client"][1])
    headers = [(b"content-type", b"application/octet-stream"), (b"content-length", b"7")]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": b"archive"})


@pytest.fixture(scope="module")
def content_url() -> Iterator[str]:
    config = uvicorn.Config(
        m18, host="127.0.0.1", port=0, lifespan="off", log_config=None, access_log=False
    )
    # The premise of the test: a uvicorn that moves this default must fail here.
    assert config.timeout_keep_alive == M18_KEEP_ALIVE_S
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


def client(content_url: str) -> M18SnapshotFiles:
    # ``fetch`` asks M18 for nothing: the link is already in hand.
    return M18SnapshotFiles(cast(FilesInternalV1, None), content_url)


def link(tag: str) -> Link:
    return Link(
        url=f"https://files.planted.test/v1/files/{new_id('fil')}/content?secret={tag}",
        method="GET",
        expires_at=utcnow() + timedelta(minutes=10),
    )


async def test_a_transfer_at_m18s_keep_alive_limit_is_answered(content_url: str) -> None:
    """Idle for just about M18's limit, the second transfer is sent as M18 closes."""
    count = 400
    outcomes: Counter[str] = Counter()

    async def two_transfers(tag: str, idle: float) -> None:
        files = client(content_url)
        try:
            assert await files.fetch(link(tag), 100) == b"archive"
            await asyncio.sleep(idle)
            try:
                await files.fetch(link(tag), 100)
            except SnapshotTransferFailed as failed:
                outcomes[str(failed)] += 1
            else:
                first, second = _ports[f"secret={tag}"]
                outcomes["reused" if first == second else "fresh"] += 1
        finally:
            await files.aclose()

    async with asyncio.TaskGroup() as group:
        for i in range(count):
            idle = M18_KEEP_ALIVE_S - 0.010 + 0.015 * i / count
            group.create_task(two_transfers(f"limit_{i}", idle))
            await asyncio.sleep(0.004)  # one at a time: a burst is late for the limit, not at it
    assert outcomes == {"fresh": count}


async def test_a_connection_is_kept_between_close_transfers_and_not_for_half_the_limit(
    content_url: str,
) -> None:
    files = client(content_url)
    try:
        await files.fetch(link("kept"), 100)
        await files.fetch(link("kept"), 100)
        await asyncio.sleep(M18_KEEP_ALIVE_S / 2)
        await files.fetch(link("kept"), 100)
    finally:
        await files.aclose()
    first, soon, later = _ports["secret=kept"]
    assert soon == first
    assert later != first
