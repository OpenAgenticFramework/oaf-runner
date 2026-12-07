# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""One upstream exchange, streamed (contract M10 section 3 *Routes*, section 2 *The address check*).

``open_exchange`` sends one request and returns once the upstream's status and headers are in; the
body then arrives chunk by chunk through ``Exchange.chunks``. The exchange runs in a task of its
own (the *pump*), so the connection is opened, read and closed inside one task, and ``cut`` can end
it from anywhere: ``stop_box``'s drain uses that after its 10 seconds.

The connection is opened only to an address the caller checked (``addresses``), with the URL's
host kept for TLS SNI, certificate verification and ``Host``; each exchange gets a fresh pool of one
connection, so no connection checked for one host carries a request for another. There is no
redirect handling at all: a 3xx is an answer like any other. No cookie jar, no environment proxy.

A request body is either bytes or a stream (``AsyncIterable[bytes]``, slice 2's git bodies). A
stream is sent as it is read, never collected first: with ``Content-Length`` when the box declared
one (``body_length``), with chunked coding otherwise.
"""

import asyncio
import contextlib
import ssl
from collections.abc import AsyncIterable, AsyncIterator, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpcore
from oaf_kernel.contracts.m10_runner import CONNECT_TIMEOUT_S, MAX_RESPONSE_HEADER_BYTES

from oaf_runner.broker.rules import Header
from oaf_runner.egress.address_check import IPAddress

__all__ = [
    "READ_TIMEOUT_S",
    "Exchange",
    "Target",
    "Body",
    "UpstreamFailed",
    "open_exchange",
]

# Between two reads of a streamed answer: a model can think for a while before its next token.
READ_TIMEOUT_S = 120.0
_DEFAULT_PORT = {"http": 80, "https": 443}
_EOF = object()

#: A request body: bytes, a stream sent as it is read, or none.
Body = bytes | AsyncIterable[bytes] | None


class UpstreamFailed(Exception):
    """The upstream could not be reached or answered outside HTTP. ``cause`` names a rule for the
    log line, never a value."""

    def __init__(self, cause: str, *, sent: bool = True) -> None:
        super().__init__(cause)
        self.cause = cause
        # Whether the request may have reached the upstream. False only when no connection was
        # ever opened (every address refused the connect): then nothing was sent. Anything after
        # a connection opened -- a read timeout, a reset, a malformed head -- may have been
        # received and charged, so it counts as sent (the usage of record writes a row for it).
        self.sent = sent


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str  # lower-case, IPv6 without brackets
    port: int
    target: bytes  # path and query, as sent

    @property
    def host_header(self) -> bytes:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port != _DEFAULT_PORT[self.scheme]:
            host = f"{host}:{self.port}"
        return host.encode("ascii")


@dataclass(eq=False)
class Exchange:
    """A started exchange: the upstream's status and headers, then its body."""

    status: int
    headers: list[Header]
    _queue: "asyncio.Queue[object]" = field(repr=False)
    _pump: "asyncio.Task[None]" = field(repr=False)
    _cut: bool = field(default=False, repr=False)

    async def chunks(self) -> AsyncIterator[bytes]:
        """The body as it arrives. Raises ``UpstreamFailed`` if the exchange fails or is cut
        before the end, so a listener never frames a truncated body as a complete one."""
        try:
            while True:
                item = await self._queue.get()
                if item is _EOF:
                    return
                if isinstance(item, BaseException):
                    raise UpstreamFailed(type(item).__name__)
                assert isinstance(item, bytes)
                yield item
        finally:
            await self.cut()

    async def cut(self) -> None:
        """End the exchange now; idempotent."""
        if not self._pump.done():
            self._pump.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await self._pump
        # A consumer still waiting is released with the cut, not left hanging: what was queued and
        # not yet read is dropped, so the failure is the next thing it reads.
        if self._cut:
            return
        self._cut = True
        while not self._queue.empty():
            self._queue.get_nowait()
        self._queue.put_nowait(UpstreamFailed("cut"))


async def open_exchange(
    *,
    addresses: Sequence[IPAddress],
    target: Target,
    method: str,
    headers: Sequence[Header],
    body: Body,
    ssl_context: ssl.SSLContext,
    network_backend: httpcore.AsyncNetworkBackend | None,
    cancel: asyncio.Event | None = None,
    body_length: int | None = None,
) -> Exchange:
    """Send the request to the first checked address that accepts a connection; return once the
    head is in. Raises ``UpstreamFailed`` for anything that is not an HTTP answer, and
    ``UpstreamFailed("cut")`` when ``cancel`` is set before the head arrives: a drain does not wait
    for an upstream that has not started answering."""
    head: asyncio.Future[tuple[int, list[Header]]] = asyncio.get_running_loop().create_future()
    queue: asyncio.Queue[object] = asyncio.Queue(maxsize=8)

    async def pump() -> None:
        try:
            await _run(
                addresses,
                target,
                method,
                headers,
                body,
                body_length,
                ssl_context,
                network_backend,
                head,
                queue,
            )
        except asyncio.CancelledError:
            if not head.done():
                head.set_exception(UpstreamFailed("cut"))
            raise
        except Exception as exc:  # every failure looks the same to the box
            if not head.done():
                sent = not (isinstance(exc, UpstreamFailed) and not exc.sent)
                head.set_exception(UpstreamFailed(_cause(exc), sent=sent))
            else:
                await queue.put(exc)

    task = asyncio.create_task(pump())
    try:
        if cancel is not None:
            stop: asyncio.Future[Any] = asyncio.ensure_future(cancel.wait())
            either: set[asyncio.Future[Any]] = {head, stop}
            try:
                await asyncio.wait(either, return_when=asyncio.FIRST_COMPLETED)
            finally:
                stop.cancel()
            if not head.done():
                raise UpstreamFailed("cut")
        status, response_headers = await head
    except BaseException:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
        if head.done() and not head.cancelled():
            head.exception()  # read: a caller cancelled mid-wait leaves no unread failure behind
        raise
    return Exchange(status, response_headers, queue, task)


def _cause(exc: Exception) -> str:
    return exc.cause if isinstance(exc, UpstreamFailed) else type(exc).__name__


async def _run(
    addresses: Sequence[IPAddress],
    target: Target,
    method: str,
    headers: Sequence[Header],
    body: Body,
    body_length: int | None,
    ssl_context: ssl.SSLContext,
    network_backend: httpcore.AsyncNetworkBackend | None,
    head: "asyncio.Future[tuple[int, list[Header]]]",
    queue: "asyncio.Queue[object]",
) -> None:
    wire = [
        (b"Host", target.host_header),
        *((n.encode("latin-1"), v.encode("latin-1")) for n, v in headers),
    ]
    content: bytes | AsyncIterable[bytes] | None
    if isinstance(body, bytes):
        wire.append((b"Content-Length", str(len(body)).encode()))
        content = body
    elif body is not None:
        if body_length is not None:
            wire.append((b"Content-Length", str(body_length).encode()))
        else:
            wire.append((b"Transfer-Encoding", b"chunked"))
        content = _nonempty(body)
    else:
        content = None
    last: Exception | None = None
    for address in addresses:
        url = httpcore.URL(
            scheme=target.scheme.encode(),
            host=str(address).encode("ascii"),
            port=target.port,
            target=target.target,
        )
        extensions = {
            "timeout": {
                "connect": float(CONNECT_TIMEOUT_S),
                "read": READ_TIMEOUT_S,
                "write": READ_TIMEOUT_S,
                "pool": None,
            },
            "sni_hostname": target.host.rstrip("."),
        }
        # A pool per exchange and per address: its one connection is opened to this address alone.
        async with httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            network_backend=network_backend,
            retries=0,
            max_connections=1,
            http1=True,
            http2=False,
        ) as pool:
            try:
                async with pool.stream(
                    method, url, headers=wire, content=content, extensions=extensions
                ) as response:
                    if not 200 <= response.status <= 599:
                        raise UpstreamFailed("status")
                    raw = response.headers
                    if sum(len(k) + len(v) for k, v in raw) > MAX_RESPONSE_HEADER_BYTES:
                        raise UpstreamFailed("response-headers")
                    # Asked for identity: a coded body would hide an echoed key from the redactor.
                    codings = {
                        c.strip().lower()
                        for k, v in raw
                        if k.lower() == b"content-encoding"
                        for c in v.decode("latin-1").split(",")
                    }
                    if codings - {"", "identity"}:
                        raise UpstreamFailed("content-encoding")
                    decoded = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in raw]
                    head.set_result((response.status, decoded))
                    async for chunk in response.aiter_stream():
                        if chunk:
                            await queue.put(bytes(chunk))
                    await queue.put(_EOF)
                    return
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                # Nothing was sent, a stream not yet read either: the next address may be tried.
                last = exc
    raise UpstreamFailed(type(last).__name__ if last is not None else "connect", sent=False)


async def _nonempty(body: AsyncIterable[bytes]) -> AsyncIterator[bytes]:
    """The stream without empty pieces: an empty chunk in chunked coding is the end marker."""
    async for chunk in body:
        if chunk:
            yield chunk
