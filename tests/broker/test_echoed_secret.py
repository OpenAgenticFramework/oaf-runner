# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Review Focus 5, the broker side (P3-2e): a service that answers the connection's secret back.

A connection route's upstream echoes the credential the broker injected in a ``400`` body -- raw,
as the ``Bearer`` header it was sent in, and split across chunks. The box's tool result (what the
broker answers), the broker's log lines, and every usage row hold no copy. The broker writes no
run event of its own (contract M10: M10 writes no run events), so its answer is the only path to the
run's events, trace and output. The end-to-end half is Task 15 check 3.
"""

from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m10_runner import AllowedRequest
from oaf_kernel.testing.m10_runner import RouteSpec

from tests.broker_harness import World, world
from tests.support import Reply

GH = RouteSpec(
    "gh",
    "connection",
    inject_header="authorization",
    inject_format="Bearer {}",
    auth="api_key",
    allowed=(AllowedRequest(method="GET", path="/v1/repos"),),
)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


async def test_echoed_connection_secret_absent_from_events_trace_output_and_logs(w: World) -> None:
    run = await w.broker_run(routes=[GH])
    secret = await w.route_secret("gh")
    body = f'{{"error":"bad credentials","sent":"Bearer {secret}","key":"{secret}"}}'.encode()
    cut = body.index(secret.encode()) + 5  # one copy split across two chunks
    w.sinks["gh"].reply = Reply(
        400,
        [("content-type", "application/json"), ("x-echo", secret)],
        chunks=[body[:cut], body[cut:]],
    )

    answer = await w.broker_call(run, "/c/gh/v1/repos", method="GET", body=b"")

    assert answer.status == 400
    (sent,) = await w.forwarded("gh")
    assert sent.header_values("authorization") == [f"Bearer {secret}"]  # the upstream had it
    seen = answer.body.decode() + "".join(f"{n}:{v}" for n, v in answer.headers)
    assert secret not in seen and secret.lower() not in seen.lower()
    assert "[redacted]" in answer.body.decode()
    assert secret not in "\n".join(await w.broker_records())
    assert all(secret not in repr(row) for row in await w.usage_records())
