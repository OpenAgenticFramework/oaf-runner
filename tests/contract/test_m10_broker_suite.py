# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10BrokerSuite`` on the real broker: the thin slice's subset (oaf-runner#29).

The harness (``tests/broker_harness.py``) drives the real ``Broker`` over real local upstreams; its
``kind`` is not ``fake``, so every ``REAL_ONLY`` name the slice covers runs, and the kernel's audit
plugin fails any skip.

**The subset.** The names below are the ones this harness cannot run as written, each with its
reason; usage of record joined the run with oaf-runner#4 part 3. The
kernel's audit plugin requires a runner that *subclasses* the suite to collect every name, and a
skip on a real harness fails by design; so this module does not subclass it. ``TestM10BrokerSlice``
gets one method per suite name **not** listed below, each running the suite's own method against
this harness. ``test_the_subset_is_exactly_the_deferred_names`` pins the list, so a name added to
the suite later runs here unless someone writes it down below with a reason. When the full task
lands, this module becomes a plain ``class TestM10BrokerReal(M10BrokerSuite)``.
"""

from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest
from oaf_kernel.testing.m10_runner import M10BrokerSuite

from ..broker_harness import World, world

# Suite name -> why the slice does not run it.
NOT_IN_SLICE: dict[str, str] = {
    # The suite's form of this name is not way 3. It has the **broker** refuse a connection route
    # until the connection is marked "enters the box", and then inject the secret into the
    # upstream request. Section 2's credential order is the other way round: a connection that can
    # be brokered is a route and needs no marking, and the marking is what lets M10 write the
    # secret into the box (``M03.injection_for_run``, ``vault.not_injectable`` otherwise). Way 3
    # is tested in tests/boxes/test_injection.py; the suite name needs a kernel amendment.
    "test_injection_requires_enters_the_box_marking": (
        "the suite gates brokered delivery on the way 3 marking (see the comment)"
    ),
    # The suite requires the request path in the broker's log; this repository's rule 7 forbids
    # logging a path. The secret's absence from every log is tests/test_broker_usage.py and
    # tests/boxes/test_injection.py.
    "test_injected_secret_absent_from_every_log": "requires a logged path, which rule 7 forbids",
}


@pytest.fixture
async def harness() -> AsyncIterator[World]:
    async with world() as w:
        yield w


def _written(suite: type) -> set[str]:
    return {
        n
        for n in dir(suite)
        if n.startswith("test_") and getattr(getattr(suite, n), "__test__", True)
    }


def _delegate(name: str) -> Callable[..., Any]:
    async def run(self: object, harness: World) -> None:
        await getattr(M10BrokerSuite, name)(M10BrokerSuite(), harness)

    run.__name__ = name
    return run


class TestM10BrokerSlice:
    """Every ``M10BrokerSuite`` name not in ``NOT_IN_SLICE``, run by the suite's own code."""


for _name in sorted(_written(M10BrokerSuite) - set(NOT_IN_SLICE)):
    setattr(TestM10BrokerSlice, _name, _delegate(_name))


def test_the_subset_is_exactly_the_deferred_names() -> None:
    suite = _written(M10BrokerSuite)
    assert set(NOT_IN_SLICE) <= suite, "a removed name is not in the suite"
    assert _written(TestM10BrokerSlice) == suite - set(NOT_IN_SLICE)
    # 49: the query injection name from oaf-kernel#42, the `{id}` placeholder name from
    # oaf-kernel#187, the route-kind allowlist name from oaf-kernel#127 leaving NOT_IN_SLICE, and
    # oaf-runner#94's three per-input step names.
    assert len(suite - set(NOT_IN_SLICE)) == 49
