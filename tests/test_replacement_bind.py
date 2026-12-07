# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A replacement open whose bind fails leaves the run's healthy attempt as it was (oaf-runner#110).

``RunListeners.open`` used to make the new attempt current and replace the broker's run state
(routes, MCP servers, limits) **before** it bound the new address, and undid that only when the run
held no other listener. Beside a healthy attempt the failure left ``_current`` naming a box that
never started -- so the healthy attempt's ``begin_input`` was refused from then on -- and the run's
routes and limits replaced by the failed attempt's. The open now binds first and commits only once
the bind has succeeded.
"""

import socket
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import RouteBinding
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_runner.broker.control import (
    BeginInput,
    HttpBrokerControl,
    RunListeners,
    create_control_app,
)
from oaf_runner.broker.steps import ModelLimits
from tests.broker_harness import World, world
from tests.test_slice_wiring import POOL, TOKEN, _free_port

HEALTHY = "127.0.0.9"
REPLACEMENT = "127.0.0.10"


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


@pytest.fixture
async def control(w: World) -> AsyncIterator[tuple[RunListeners, HttpBrokerControl]]:
    listeners = RunListeners(w.broker, w.relay, POOL, broker_port=0, relay_port=0)
    listeners.broker_port, listeners.relay_port = _free_port(), _free_port()
    app = create_control_app(listeners, TOKEN)
    client = HttpBrokerControl("http://broker:8090", TOKEN, transport=httpx.ASGITransport(app=app))
    try:
        yield listeners, client
    finally:
        await client.aclose()
        await listeners.aclose()


@contextmanager
def occupied(address: str, port: int) -> Iterator[None]:
    """Something else already listens on ``address:port``, so the broker's bind there fails."""
    with socket.socket() as squatter:
        squatter.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        squatter.bind((address, port))
        squatter.listen(1)
        yield


def _limits(max_steps: int) -> ModelLimits:
    return ModelLimits(max_steps=max_steps, models=frozenset({("prv_1", "model-1")}))


def _routes(w: World, tenant: str) -> set[str]:
    run = w.broker._runs[(tenant, "run_1")]
    return set(run.routes)


async def test_a_failed_replacement_bind_keeps_the_healthy_attempt_current_and_its_routes(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    listeners, client = control
    tenant = w.tenant("A")
    healthy, replacement = SecretStr("brk_healthy_token_1"), SecretStr("brk_replacement_token_2")
    await client.open_run(
        tenant,
        "run_1",
        [RouteBinding(route="llm", provider_id="prv_1")],
        HEALTHY,
        healthy,
        box_id="box_1",
        stamp=1,
        model_limits=_limits(5),
    )

    with occupied(REPLACEMENT, listeners.broker_port), pytest.raises(ApiError) as refused:
        await client.open_run(
            tenant,
            "run_1",
            [RouteBinding(route="other", provider_id="prv_2")],
            REPLACEMENT,
            replacement,
            box_id="box_2",
            stamp=2,
            model_limits=_limits(1),
        )
    assert refused.value.code == "box.start_failed"  # the control client's word for its 503

    # The healthy attempt is still the run's current one: its next input is applied.
    applied = await listeners.begin_input(
        BeginInput(
            tenant_id=tenant, run_id="run_1", box_id="box_1", input_seq=2, model_calls_used=0
        )
    )
    assert applied, "the healthy attempt's begin_input was refused after a failed replacement"
    # And the broker still serves it with its own routes, limits and token.
    assert _routes(w, tenant) == {"llm"}
    run_limits = w.broker._runs[(tenant, "run_1")].limits
    assert run_limits is not None and run_limits.max_steps == 5
    assert w.broker.carries_known_token(healthy.get_secret_value())
    assert not w.broker.carries_known_token(replacement.get_secret_value())
    assert listeners.addresses() == [HEALTHY]
    with socket.create_connection((HEALTHY, listeners.broker_port), timeout=1):
        pass

    # A later close of the healthy attempt still closes the whole run.
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)
    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []


async def test_a_failed_bind_with_no_other_listener_still_leaves_nothing(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """The existing behaviour: alone on its run, a bind failure cleans up fully."""
    listeners, client = control
    tenant = w.tenant("A")
    token = SecretStr("brk_alone_token_3")

    with occupied(HEALTHY, listeners.broker_port), pytest.raises(ApiError):
        await client.open_run(
            tenant,
            "run_1",
            [RouteBinding(route="llm", provider_id="prv_1")],
            HEALTHY,
            token,
            box_id="box_1",
            stamp=1,
        )

    assert listeners.addresses() == []
    assert w.broker.stored_token_material() == []
    assert (tenant, "run_1") not in w.broker._runs
    assert listeners._current == {}

    # The control: the run's next attempt opens once the address is free.
    await client.open_run(tenant, "run_1", [], HEALTHY, token, box_id="box_2", stamp=2)
    assert listeners.addresses() == [HEALTHY]
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)
    assert listeners.addresses() == []


async def test_a_stale_close_still_ends_only_what_its_attempt_opened(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """The existing behaviour beside the fix: a delayed close of an older attempt leaves the
    current attempt's listener, routes and token."""
    listeners, client = control
    tenant = w.tenant("A")
    old, new = SecretStr("brk_old_token_4"), SecretStr("brk_new_token_5")
    await client.open_run(tenant, "run_1", [], HEALTHY, old, box_id="box_1", stamp=1)
    await client.open_run(
        tenant,
        "run_1",
        [RouteBinding(route="llm", provider_id="prv_1")],
        REPLACEMENT,
        new,
        box_id="box_2",
        stamp=2,
    )
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)

    assert listeners.addresses() == [REPLACEMENT]
    assert _routes(w, tenant) == {"llm"}
    assert w.broker.carries_known_token(new.get_secret_value())
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)
    assert listeners.addresses() == []


async def test_an_open_the_broker_refuses_after_the_bind_leaves_no_listener(
    w: World, control: tuple[RunListeners, HttpBrokerControl], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The broker's own refusal now comes after the bind: the listener the bind made is closed
    again, and nothing of the attempt is committed."""
    listeners, client = control
    tenant = w.tenant("A")

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise ValueError("refused by the broker")

    monkeypatch.setattr(w.broker, "open_run", refuse)
    # The in-process transport hands the app's exception straight back.
    with pytest.raises(ValueError, match="refused by the broker"):
        await client.open_run(
            tenant, "run_1", [], HEALTHY, SecretStr("brk_refused_token_6"), box_id="box_1", stamp=1
        )
    assert listeners.addresses() == []
    assert listeners._current == {}
    assert (tenant, "run_1") not in listeners._newest
    with pytest.raises(OSError), socket.create_connection((HEALTHY, listeners.broker_port), 1):
        pass


async def test_a_failed_replacement_closes_the_run_when_its_earlier_attempt_is_gone(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """oaf-runner#110: the run goes back to the earlier attempt only while that attempt still
    listens. Once its own close has ended it, a failed replacement's close ends the run."""
    listeners, client = control
    tenant = w.tenant("A")
    await client.open_run(
        tenant, "run_1", [], HEALTHY, SecretStr("brk_a_7"), box_id="box_1", stamp=1
    )
    await client.open_run(
        tenant, "run_1", [], REPLACEMENT, SecretStr("brk_b_8"), box_id="box_2", stamp=2
    )
    await client.close_run(tenant, "run_1", box_id="box_1", stamp=1)  # stale: ends box_1's own
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2, failed_start=True)

    assert listeners.addresses() == []
    assert (tenant, "run_1") not in w.broker._runs
    assert listeners._prior == {}


async def test_a_close_of_a_box_that_ran_still_ends_the_run(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Only a failed start gives the run back: the current attempt's ordinary close (its box ran
    and is being stopped) ends every listener, as it always has."""
    listeners, client = control
    tenant = w.tenant("A")
    await client.open_run(
        tenant, "run_1", [], HEALTHY, SecretStr("brk_a_9"), box_id="box_1", stamp=1
    )
    await client.open_run(
        tenant, "run_1", [], REPLACEMENT, SecretStr("brk_b_10"), box_id="box_2", stamp=2
    )
    await client.close_run(tenant, "run_1", box_id="box_2", stamp=2)

    assert listeners.addresses() == []
    assert listeners._prior == {}


async def test_an_intermediate_attempts_close_keeps_the_newest_attempts_way_back(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Review round 1 of the follow-up: A is live, B opens, C opens, B fails while C is current.
    B's close is stale and ends only B's listener. If C then fails too, the run goes back to A,
    with A's routes -- B's close must not have taken C's way back."""
    listeners, client = control
    tenant = w.tenant("A")
    third = "127.0.0.11"
    a = SecretStr("brk_a_11")
    await client.open_run(
        tenant,
        "run_1",
        [RouteBinding(route="llm_a", provider_id="prv_1")],
        HEALTHY,
        a,
        box_id="box_a",
        stamp=1,
    )
    await client.open_run(
        tenant,
        "run_1",
        [RouteBinding(route="llm_b", provider_id="prv_1")],
        REPLACEMENT,
        SecretStr("brk_b_12"),
        box_id="box_b",
        stamp=2,
    )
    await client.open_run(
        tenant,
        "run_1",
        [RouteBinding(route="llm_c", provider_id="prv_1")],
        third,
        SecretStr("brk_c_13"),
        box_id="box_c",
        stamp=3,
    )

    await client.close_run(tenant, "run_1", box_id="box_b", stamp=2, failed_start=True)
    assert sorted(listeners.addresses()) == sorted([HEALTHY, third])
    assert listeners._current[(tenant, "run_1")] == "box_c"

    await client.close_run(tenant, "run_1", box_id="box_c", stamp=3, failed_start=True)
    assert listeners.addresses() == [HEALTHY]
    assert listeners._current[(tenant, "run_1")] == "box_a"
    assert _routes(w, tenant) == {"llm_a"}
    assert w.broker.carries_known_token(a.get_secret_value())
    assert listeners._prior == {}


async def test_a_rollback_keeps_token_digests_the_run_learned_after_the_replacement_opened(
    w: World, control: tuple[RunListeners, HttpBrokerControl]
) -> None:
    """Review round 2 of the follow-up: the rollback must not put back the token digests as they
    were when the replacement opened. While the replacement was starting, the live box's run went on
    -- here a rotated token of it, which the broker records on its first request (``Broker.handle``
    adds the digest of every token it resolves for the run). The failed replacement's own digest
    goes; everything else the run knows stays."""
    from oaf_runner.broker.core import token_digest_of

    listeners, client = control
    tenant = w.tenant("A")
    live, replacement = SecretStr("brk_live_14"), SecretStr("brk_replacement_15")
    await client.open_run(tenant, "run_1", [], HEALTHY, live, box_id="box_a", stamp=1)
    await client.open_run(tenant, "run_1", [], REPLACEMENT, replacement, box_id="box_b", stamp=2)
    rotated = "brk_live_rotated_16"
    w.broker._runs[(tenant, "run_1")].tokens.add(token_digest_of(rotated))  # seen on a request

    await client.close_run(tenant, "run_1", box_id="box_b", stamp=2, failed_start=True)

    assert w.broker.carries_known_token(rotated), "the rollback dropped a digest learned since"
    assert w.broker.carries_known_token(live.get_secret_value())
    assert not w.broker.carries_known_token(replacement.get_secret_value())
