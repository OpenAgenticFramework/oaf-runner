# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M09's side of the broker's ``HostAccess`` port, recorded (OpenAgenticFramework#55)."""

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import HostAccessAnswer

from oaf_runner.broker.credential_free import FreeHostRoutes
from tests.broker.test_credential_free import DOCS
from tests.broker_harness import HARNESS_LIMITS, World, world


class FakeHostAccess:
    """One card per (run, host), as M9 keeps them. ``answer`` is what the person said (None: the
    card is still open); ``fail_with`` makes every ask raise, as an unreachable M9 does."""

    def __init__(self) -> None:
        self.asked: list[tuple[str, int, str]] = []
        self.reported: list[tuple[str, int, str]] = []
        self.cards: dict[tuple[str, str], None] = {}
        self.answer: HostAccessAnswer | None = None
        self.fail_with: Exception | None = None
        self.delay_s = 0.0
        self.inside: dict[str, int] = {}
        self.most_inside = 0

    async def ask_host(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> HostAccessAnswer:
        self.asked.append((run_id, fencing, host))
        self.inside[host] = self.inside.get(host, 0) + 1
        self.most_inside = max(self.most_inside, self.inside[host])
        try:
            await asyncio.sleep(self.delay_s)  # a round trip: lets a second request overlap
        finally:
            self.inside[host] -= 1
        if self.fail_with is not None:
            raise self.fail_with
        self.cards.setdefault((run_id, host), None)
        return self.answer or "pending"

    async def report_host_refused(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> None:
        self.reported.append((run_id, fencing, host))
        if self.fail_with is not None:
            raise self.fail_with


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


async def web_run(
    w: World,
    fake: FakeHostAccess | None,
    *,
    mode: str = "ask",
    fencing: int = 3,
    free: list[str] | None = None,
) -> Any:
    """A run opened under ``mode``, with ``free`` as its listed ``free.<host>`` names (none by
    default) and ``fake`` as M9. Its free routes reach the harness upstream over http."""
    run = await w.broker_run(routes=[DOCS], bound=[])
    w.host_access = fake
    w.broker._host_access = fake
    w.broker._credential_free = FreeHostRoutes(scheme="http", port=DOCS.port)
    tenant_id = w._runs[run.run_id].tenant_id
    w.broker.open_run(
        tenant_id,
        run.run_id,
        [],
        free or [],
        model_limits=HARNESS_LIMITS,
        web_access=mode,
        fencing=fencing,
    )
    return run
