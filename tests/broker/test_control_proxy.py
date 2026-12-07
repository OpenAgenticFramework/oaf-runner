# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The control client and ambient proxy settings (oaf-runner#108).

`HttpBrokerControl` carries the runner's service token in an `Authorization` header on every
call. httpx defaults `trust_env` to true, so without `trust_env=False` an ambient `HTTP_PROXY`
sends that credential to whatever host the variable names.

These tests plant a real listener and assert on whether anything connects to it, rather than
reading `trust_env` back off the client. The flag is the mechanism; "the service token does not
reach the planted host" is the property, and only the property stays true if the mechanism is
ever swapped for another one.

Measured before the test was written, with `HTTP_PROXY` and `ALL_PROXY` planted, by reading back
which transport the client picks for its own base URL:

| client                                    | transport            | proxy                |
| ----------------------------------------- | -------------------- | -------------------- |
| no `transport`, `trust_env` default       | `AsyncHTTPTransport` | `http://127.0.0.1:9` |
| injected `transport`, `trust_env` default | `MockTransport`      | none                 |
| injected `transport`, `trust_env=False`   | `MockTransport`      | none                 |
| no `transport`, `trust_env=False`         | `AsyncHTTPTransport` | none                 |

So an injected transport already protected, and every other test in this repository injects one.
The defect lived only on the `transport=None` path, which is what production uses. That is why
these tests build the client with no transport: a test that injects one cannot measure this,
whatever it asserts.
"""

import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest
from pydantic import SecretStr

from oaf_runner.broker.control import BrokerControlFailed, HttpBrokerControl

#: A reserved TLD, so it does not resolve. Without a proxy a call fails at the name lookup; with
#: one it is handed to the proxy instead. Both end in `BrokerControlFailed`, so the exception is
#: not the measurement -- the listener is.
UNREACHABLE_BROKER = "http://broker.test:8080/c/r-provider"

_PROXY_VARS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


@pytest.fixture
async def planted_proxy() -> AsyncIterator[tuple[str, list[str]]]:
    """A listener standing in for a proxy, and the list of connections it saw."""
    seen: list[str] = []

    async def handle(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(str(writer.get_extra_info("peername")))
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield f"http://127.0.0.1:{port}", seen


def _plant(monkeypatch: pytest.MonkeyPatch, proxy: str) -> None:
    for name in _PROXY_VARS:
        monkeypatch.setenv(name, proxy)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)


async def test_the_listener_can_see_a_connection(
    planted_proxy: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive control. A client that DOES trust the environment reaches the planted proxy.

    Without this, the next test's assertion ("nothing connected") would hold just as well if the
    listener could never have been reached at all -- the same result for the opposite reason.
    """
    proxy, seen = planted_proxy
    _plant(monkeypatch, proxy)
    async with httpx.AsyncClient(timeout=2.0) as trusting:  # trust_env defaults to true
        with pytest.raises(httpx.HTTPError):
            await trusting.post(f"{UNREACHABLE_BROKER}/drain", json={})
    await asyncio.sleep(0.05)
    assert seen, "the planted proxy was never reached, so this file's assertions prove nothing"


async def test_the_control_client_does_not_send_the_service_token_through_an_ambient_proxy(
    planted_proxy: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The finding. With `trust_env` left at its default this connects to the planted proxy."""
    proxy, seen = planted_proxy
    _plant(monkeypatch, proxy)
    control = HttpBrokerControl(UNREACHABLE_BROKER, SecretStr("svc-token"))
    try:
        with pytest.raises(BrokerControlFailed):
            await control.drain("ten_1", "run_proxy")
    finally:
        await control.aclose()
    await asyncio.sleep(0.05)
    assert seen == [], f"the service token was sent to the planted proxy: {seen}"


async def test_an_injected_transport_is_still_used(
    planted_proxy: tuple[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fix must not disturb what the rest of the suite relies on.

    Every other test here injects a transport. If `trust_env=False` had been added in a way that
    changed transport selection, those would break in ways that look unrelated to this ticket.
    """
    proxy, seen = planted_proxy
    _plant(monkeypatch, proxy)
    calls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={})

    control = HttpBrokerControl(
        UNREACHABLE_BROKER, SecretStr("svc-token"), transport=httpx.MockTransport(answer)
    )
    try:
        await control.drain("ten_1", "run_injected")
    finally:
        await control.aclose()
    await asyncio.sleep(0.05)
    assert len(calls) == 1, f"the injected transport was not used: {calls}"
    assert seen == [], "an injected transport must not be bypassed by the environment"
