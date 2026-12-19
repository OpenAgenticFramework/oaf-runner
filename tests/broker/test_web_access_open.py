# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run's web access mode and fencing reach the broker (OpenAgenticFramework#55).

M10 *Amendments (2026-12-19, OpenAgenticFramework#55)*: ``BoxSpec.web_access`` is the run's mode,
absent meaning ``listed_only``. The broker needs it to decide an unbound ``free.<host>``, and the
fencing to ask M9 about one.
"""

from typing import Any

import pytest
from oaf_kernel.contracts.m10_runner import BoxSpec
from pydantic import ValidationError

from oaf_runner.broker.control import OpenRun
from oaf_runner.broker.core import Broker
from tests.boxes.doubles import RecordingBrokerControl, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.broker_harness import world
from tests.phase3_doubles import service_for

BASE: dict[str, Any] = {
    "tenant_id": "ten_1",
    "run_id": "run_1",
    "box_id": "box_x",
    "stamp": 1,
    "listen_address": "172.30.0.3",
    "token_length": 10,
    "token_sha256": "0" * 64,
}


def test_open_run_defaults_to_listed_only() -> None:
    request = OpenRun(**BASE)
    assert request.web_access == "listed_only"
    assert request.fencing is None


@pytest.mark.parametrize("mode", ["ask", "any_public", "none"])
def test_open_run_refuses_a_browsing_mode_without_fencing(mode: str) -> None:
    with pytest.raises(ValidationError):
        OpenRun(**BASE, web_access=mode)
    assert OpenRun(**BASE, web_access=mode, fencing=3).fencing == 3


def test_open_run_refuses_an_unknown_mode() -> None:
    with pytest.raises(ValidationError):
        OpenRun(**BASE, web_access="all", fencing=1)


def _with_mode(box: BoxSpec, mode: str | None) -> BoxSpec:
    return type(box).model_validate(
        {**box.model_dump(), "run_token": box.run_token, "web_access": mode}
    )


async def test_start_box_passes_the_specs_mode_and_fencing() -> None:
    daemon = FakeDaemon()
    broker = RecordingBrokerControl()
    api, service = service_for(daemon, broker=broker)
    try:
        ctx = run_context()
        run_id = str(ctx.actor.id)
        await service.start_box(ctx, _with_mode(spec(run_id=run_id, fencing=4), "ask"))
        assert broker.web_access == ["ask"]
        assert broker.fencing == [4]
        # A spec without the field: today's behaviour, and the fencing still travels.
        other = run_context()
        await service.start_box(other, spec(run_id=str(other.actor.id), fencing=2))
        assert broker.web_access[-1] == "listed_only"
        assert broker.fencing[-1] == 2
    finally:
        await service.aclose()
        await api.aclose()


async def test_open_run_keeps_the_mode_and_fencing_and_a_reopen_replaces_them() -> None:
    async with world() as w:
        broker_for_open: Broker = w.broker
        broker_for_open.open_run("ten_1", "run_1", [], [], web_access="ask", fencing=3)
        run = broker_for_open._runs[("ten_1", "run_1")]
        assert (run.web_access, run.fencing) == ("ask", 3)
        broker_for_open.open_run("ten_1", "run_1", [], [], web_access="listed_only", fencing=4)
        assert broker_for_open._runs[("ten_1", "run_1")] is run
        assert (run.web_access, run.fencing) == ("listed_only", 4)
        broker_for_open.open_run("ten_1", "run_2", [], [])
        other = broker_for_open._runs[("ten_1", "run_2")]
        assert (other.web_access, other.fencing) == ("listed_only", None)
