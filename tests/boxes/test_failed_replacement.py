# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A failed replacement start leaves the healthy box of the same run alone (oaf-runner#110).

M1's ``revoke_broker_tokens`` takes a run, not an attempt: it revokes **every** broker token the
run holds. So when a start fails beside a box that is still serving the run, the failed start's
immediate revoke would take the healthy box's token too. ``_revoke_late`` has always skipped its
revoke when the run has another start in progress or a live box; the immediate one now does the
same. The double below models M1 per token, so "the healthy box's token still resolves" is a
statement about that token, not about a count of revoke calls.
"""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import Limits
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)


@dataclass
class TokenModel(StubBrokerTokens):
    """M1's broker tokens, per token: a revoke of a run revokes every token that run holds."""

    by_run: dict[str, list[str]] = field(default_factory=dict, repr=False)
    revoked_tokens: set[str] = field(default_factory=set, repr=False)

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        token = await super().issue_broker_token(ctx, run_id)
        self.by_run.setdefault(run_id, []).append(token.get_secret_value())
        return token

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        await super().revoke_broker_tokens(ctx, run_id)
        self.revoked_tokens.update(self.by_run.get(run_id, []))

    def resolves(self, token: str) -> bool:
        return token in self.bound_tokens and token not in self.revoked_tokens


@pytest.fixture
async def service() -> AsyncIterator[tuple[BoxService, FakeDaemon, TokenModel]]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    backend = DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        install_id=TEST_INSTALL,
    )
    tokens = TokenModel()
    svc = BoxService(
        backend,
        tokens=tokens,
        allowed_images={AGENT_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
        late_revoke_s=0.01,
    )
    try:
        yield svc, daemon, tokens
    finally:
        await svc.aclose()


async def _healthy(svc: BoxService, tokens: TokenModel, ctx: TenantContext) -> str:
    run_id = str(ctx.actor.id)
    await svc.start_box(ctx, spec(run_id=run_id, fencing=1))
    [token] = tokens.by_run[run_id]
    assert tokens.resolves(token)
    return token


async def test_a_failed_replacement_start_keeps_the_healthy_boxs_token(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    svc, daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    healthy = await _healthy(svc, tokens, ctx)

    daemon.fail_container_start = 500  # the replacement's box will not start
    with pytest.raises(DockerError):
        await svc.start_box(ctx, spec(run_id=run_id, fencing=2))

    # At M1 only: the broker and network side of this path is in test_replacement_end_to_end.py.
    assert tokens.resolves(healthy), "a failed start revoked the healthy box's M1 broker token"
    assert [r.box.fencing for r in svc.store.live()] == [1]


async def test_a_failed_replacement_whose_issue_answer_was_lost_also_spares_it_later(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    """The lost-answer path: neither the immediate revoke nor the late one takes the healthy
    box's token."""
    svc, _daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    healthy = await _healthy(svc, tokens, ctx)

    tokens.fail_issue = TimeoutError()
    with pytest.raises(TimeoutError):
        await svc.start_box(ctx, spec(run_id=run_id, fencing=2))
    await svc.aclose()  # runs the late revoke now

    assert tokens.resolves(healthy)
    assert tokens.revoked == []


async def test_a_failed_start_with_no_other_box_still_revokes_at_once(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    """The control: alone on its run, a failed start's token is revoked as before."""
    svc, daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    daemon.fail_container_start = 500
    with pytest.raises(DockerError):
        await svc.start_box(ctx, spec(run_id=run_id))
    assert tokens.revoked == [run_id]
    assert all(t in tokens.revoked_tokens for t in tokens.by_run[run_id])


async def test_a_failed_bind_with_no_other_box_still_revokes_at_once(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    svc, _daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    tokens.fail_bind = ApiError("auth.forbidden", status=403)
    with pytest.raises(ApiError):
        await svc.start_box(ctx, spec(run_id=run_id))
    assert tokens.revoked == [run_id]


async def test_a_replacement_issued_while_the_failed_starts_revoke_is_in_flight_keeps_its_token(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    """Review round 1: the busy check and M1's run-wide revoke must be one step. A start fails
    alone, finds the run idle and sends the revoke; while that call is in flight a replacement
    starts and gets its token from M1. If the revoke lands after the issue, it takes the
    replacement's token -- M1 revokes the run, not the attempt. The replacement's issue waits for
    the revoke instead."""
    svc, daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    in_flight = asyncio.Event()
    land = asyncio.Event()
    revoke = TokenModel.revoke_broker_tokens

    async def slow_revoke(self: TokenModel, c: TenantContext, r: str) -> None:
        in_flight.set()
        await land.wait()  # M1 has not answered yet
        await revoke(self, c, r)

    tokens.revoke_broker_tokens = slow_revoke.__get__(tokens)  # type: ignore[method-assign]

    daemon.fail_container_start = 500
    failed = asyncio.ensure_future(svc.start_box(ctx, spec(run_id=run_id, fencing=1)))
    await asyncio.wait_for(in_flight.wait(), 5)
    daemon.fail_container_start = None
    replacement = asyncio.ensure_future(svc.start_box(ctx, spec(run_id=run_id, fencing=2)))
    await asyncio.sleep(0.2)  # the replacement would have its token by now, were it not held
    land.set()
    with pytest.raises(DockerError):
        await failed
    await asyncio.wait_for(replacement, 5)

    issued = tokens.by_run[run_id]
    assert len(issued) == 2
    assert tokens.resolves(issued[1]), "the in-flight revoke took the replacement's token"
    assert not tokens.resolves(issued[0])


async def test_two_starts_failing_together_leave_no_token_behind(
    service: tuple[BoxService, FakeDaemon, TokenModel],
) -> None:
    """Review round 2: two starts of one run fail at the same time with no live box. Each must not
    count the other as a reason to skip the run-wide revoke -- the other is failing too, so neither
    token has a box. Both unwinds are held until both have reached teardown, so they overlap."""
    svc, daemon, tokens = service
    ctx = run_context()
    run_id = str(ctx.actor.id)
    abandon = svc.backend.abandon_run
    arrived = 0
    both = asyncio.Event()

    async def together(run: str, box_id: str | None = None) -> None:
        nonlocal arrived
        arrived += 1
        if arrived == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 5)
        await abandon(run, box_id)

    svc.backend.abandon_run = together  # type: ignore[method-assign]
    daemon.fail_container_start = 500
    first = asyncio.ensure_future(svc.start_box(ctx, spec(run_id=run_id, fencing=1)))
    second = asyncio.ensure_future(svc.start_box(ctx, spec(run_id=run_id, fencing=2)))
    for start in (first, second):
        with pytest.raises(DockerError):
            await start
    await svc.aclose()

    issued = tokens.by_run[run_id]
    assert len(issued) == 2
    assert not any(tokens.resolves(t) for t in issued)
    assert set(issued) <= tokens.revoked_tokens, "a failed start's token survived with no box"
