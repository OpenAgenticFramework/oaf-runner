# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10ChatDeliveryFetchSuite`` against the runner's own ``proxy_fetch`` (oaf-runner#83).

M13 delivers a pending action to a chat channel through ``proxy_fetch`` route kind
``chat_delivery``: one POST, from service ``api`` under the ``run`` credential that owns the action,
following no redirect, with the allowlist tenant taken from that credential (R30; oaf-kernel#231).
The harness is the token refresh's (``test_oauth_refresh_suite.py``) with the suite's chat servers:
``RunnerInternal.proxy_fetch`` over the real ``EgressProxy``, each server a local TLS server reached
only through ``MappingBackend``. Its allowlist reader hands the check every entry, other tenants'
and other route kinds' included, so the check's own refusal of one is what is measured. The same
admission over the real listener and database is ``tests/test_proxy_fetch_chat.py``.
"""

import tempfile
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from pathlib import Path

import pytest
from oaf_kernel.testing.m10_runner import M10ChatDeliveryFetchSuite

from .test_oauth_refresh_suite import RunnerRefreshHarness

#: The suite's chat servers, each with an address of its own; ``chat.internal.test`` is the one
#: the suite moves to a refused range.
CHAT_HOSTS = {
    "chat.example.test": "93.184.215.60",
    "elsewhere.example.test": "93.184.215.61",
    "chat.internal.test": "93.184.215.62",
}


@pytest.fixture
async def harness() -> AsyncIterator[RunnerRefreshHarness]:
    with tempfile.TemporaryDirectory() as tmp:
        async with AsyncExitStack() as stack:
            built = RunnerRefreshHarness(
                Path(tmp), stack, hosts=CHAT_HOSTS, private_host="chat.internal.test"
            )
            await built.start()
            yield built


class TestRunnerChatDeliveryFetch(M10ChatDeliveryFetchSuite):
    """M10 section 7 *Chat delivery* on the handler the listener mounts."""
