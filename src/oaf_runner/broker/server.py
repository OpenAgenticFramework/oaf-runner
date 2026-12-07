# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's two HTTP/1.1 listeners: ``:8080`` (``/c/…``) and ``:8081`` (the API relay).

Built on ``h11`` directly rather than an ASGI server, because the broker's rules are about the
request **as it was on the wire**: the request-target untouched (an ASGI server normalises
absolute-form and decodes the path), ``CONNECT`` seen as ``CONNECT``, every header in order with
duplicates and original case, the connection's own source address, and a body that is not read at
all until the handler asks for it. The handler takes the body whole (``read_body``, bounded by the
listener's ``max_body_bytes``) or as a stream (``stream_body``, bounded by the handler: slice 2's
git bodies, which are forwarded as they arrive).

So a refused request is answered and the connection closed **without reading its body**. An
answered one streams back chunk by chunk (chunked transfer coding, since redaction can change the
length); if the upstream fails or is cut mid-body the connection is closed without the final chunk,
so the box never mistakes a truncated answer for a complete one. A request ``h11`` cannot parse
(a broken request line, CR or LF inside a header, headers above the cap) is refused 403
``broker.request_form_refused`` like any other request-form case.
"""

import asyncio
import contextlib
import ipaddress
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass

import h11

from oaf_runner.broker.core import MAX_BODY_BYTES, BoxRequest, BoxResponse, Broker, refusal
from oaf_runner.broker.relay import ApiRelay
from oaf_runner.broker.rules import Header

__all__ = [
    "BROKER_PORT",
    "MAX_HEAD_BYTES",
    "RELAY_PORT",
    "BrokerListeners",
    "Handler",
    "Listener",
    "serve",
    "serve_broker",
]

logger = logging.getLogger("oaf_runner.broker.server")

# The request line and headers h11 will buffer; the handler's own cap (16 KiB of names and values)
# is the one that answers, this only bounds memory before it can.
MAX_HEAD_BYTES = 65_536
_READ = 65_536
# Contract M10 section 3: the broker on :8080, the API relay on :8081, on each per-run network.
BROKER_PORT = 8080
RELAY_PORT = 8081

Handler = Callable[[BoxRequest], Awaitable[BoxResponse]]


class _Closed(Exception):
    """The peer went away, or the connection must end now."""


def _source(peer: object) -> str:
    host = str(peer[0]) if isinstance(peer, tuple) and peer else ""
    host = host.partition("%")[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


class Listener:
    """Serves one listener's connections, handing each request to ``handle``."""

    def __init__(self, handle: Handler, *, max_body_bytes: int) -> None:
        self._handle = handle
        self._max_body = max_body_bytes

    async def connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEAD_BYTES)
        source = _source(writer.get_extra_info("peername"))
        # The broker's own address on the run's network: per run (each run has its own subnet),
        # so two runs whose boxes share an address are still told apart (refusal budgets).
        listener = _source(writer.get_extra_info("sockname"))
        try:
            while True:
                event = await self._next(conn, reader)
                if isinstance(event, h11.ConnectionClosed):
                    return
                if not isinstance(event, h11.Request):
                    return
                keep = await self._exchange(conn, reader, writer, event, source, listener)
                if not keep or conn.our_state is not h11.DONE:
                    return
                if conn.their_state is not h11.DONE:
                    return
                conn.start_next_cycle()
        except h11.RemoteProtocolError:
            await self._refuse_unparsed(conn, writer)
        except (_Closed, ConnectionError, h11.LocalProtocolError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    @staticmethod
    async def _next(conn: h11.Connection, reader: asyncio.StreamReader) -> object:
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await reader.read(_READ)
                conn.receive_data(data)  # b"" marks the end
                continue
            return event

    @staticmethod
    async def _refuse_unparsed(conn: h11.Connection, writer: asyncio.StreamWriter) -> None:
        """A request h11 could not parse: answered as a request-form refusal, then closed."""
        if conn.our_state not in (h11.IDLE, h11.SEND_RESPONSE):
            return
        response = refusal("broker.request_form_refused", "en")
        body = b"".join([chunk async for chunk in response.body])
        head = [f"HTTP/1.1 {response.status} ", *(f"{n}: {v}" for n, v in response.headers)]
        head += [f"Content-Length: {len(body)}", "Connection: close"]
        with contextlib.suppress(Exception):
            writer.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()

    async def _exchange(
        self,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        request: h11.Request,
        source: str,
        listener: str = "",
    ) -> bool:
        consumed = False
        started = False

        async def stream_body() -> AsyncIterator[bytes]:
            """The body as it arrives, never collected: the caller bounds it. A client waiting
            on ``Expect: 100-continue`` is told to send only now, after every refusal passed."""
            nonlocal consumed, started
            if started:
                raise _Closed("body read twice")
            started = True
            if conn.they_are_waiting_for_100_continue:
                writer.write(conn.send(h11.InformationalResponse(status_code=100, headers=[])))
                await writer.drain()
            while True:
                event = await self._next(conn, reader)
                if isinstance(event, h11.Data):
                    if event.data:
                        yield bytes(event.data)
                    continue
                if isinstance(event, h11.EndOfMessage):
                    consumed = True
                    return
                raise _Closed("no body")

        async def read_body() -> bytes:
            body = bytearray()
            async for chunk in stream_body():
                body += chunk
                if len(body) > self._max_body:
                    raise _Closed("body too large")
            return bytes(body)

        raw_headers = request.headers.raw_items()
        box_request = BoxRequest(
            method=request.method.decode("ascii", "replace"),
            target=request.target.decode("latin-1"),
            source=source,
            listener=listener,
            headers=[(n.decode("latin-1"), v.decode("latin-1")) for n, v in raw_headers],
            read_body=read_body,
            stream_body=stream_body,
        )
        try:
            if request.http_version != b"1.1":
                # HTTP/1.0 frames a body by closing the connection, so a cut answer would read as
                # a complete one: only HTTP/1.1, whose chunked coding has an end marker.
                response = refusal("broker.request_form_refused", "en")
            else:
                response = await self._handle(box_request)
        except _Closed:
            raise
        except Exception as exc:  # never a traceback with a header value in it
            logger.info("broker listener failed: cause=%s", type(exc).__name__)
            response = refusal("broker.upstream_unreachable", "en")
        # A refused request's body was never read, so its connection cannot carry the next one.
        close = response.code is not None or not consumed
        await self._send(conn, writer, response, close=close)
        return not close

    @staticmethod
    async def _send(
        conn: h11.Connection, writer: asyncio.StreamWriter, response: BoxResponse, *, close: bool
    ) -> None:
        headers: list[Header] = list(response.headers)
        if close:
            headers.append(("Connection", "close"))
        try:
            conn_headers = [(n.encode("latin-1"), v.encode("latin-1")) for n, v in headers]
            writer.write(conn.send(h11.Response(status_code=response.status, headers=conn_headers)))
            await writer.drain()
            async for chunk in response.body:
                if chunk:
                    data = conn.send(h11.Data(data=chunk))
                    if data:
                        writer.write(data)
                        await writer.drain()
            end = conn.send(h11.EndOfMessage())
            if end:
                writer.write(end)
            await writer.drain()
        except Exception as exc:
            # The upstream failed or was cut mid-body, or the box went away: end the connection
            # without the final chunk, so the answer reads as truncated.
            raise _Closed(type(exc).__name__) from None
        finally:
            with contextlib.suppress(Exception):
                await response.aclose()


async def serve(listener: Listener, host: str, port: int) -> asyncio.Server:
    """Start one listener on ``host:port``; the caller serves it (``serve_forever``)."""
    return await asyncio.start_server(listener.connection, host, port)


@dataclass(frozen=True)
class BrokerListeners:
    """The two started listeners; the caller serves and closes both."""

    broker: asyncio.Server
    relay: asyncio.Server


async def serve_broker(
    broker: Broker,
    relay: ApiRelay,
    host: str,
    *,
    max_body_bytes: int = MAX_BODY_BYTES,
    broker_port: int = BROKER_PORT,
    relay_port: int = RELAY_PORT,
) -> BrokerListeners:
    """Start the broker on ``host:8080`` and the API relay on ``host:8081``.

    ``host`` has no default: the broker binds the address it has on the per-run networks, never a
    wildcard. The ports are parameters only so a test can bind free ones."""
    broker_server = await serve(
        Listener(broker.handle, max_body_bytes=max_body_bytes), host, broker_port
    )
    try:
        relay_server = await serve(
            Listener(relay.handle, max_body_bytes=max_body_bytes), host, relay_port
        )
    except BaseException:
        broker_server.close()
        raise
    return BrokerListeners(broker=broker_server, relay=relay_server)
