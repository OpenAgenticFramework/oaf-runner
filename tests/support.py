# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Test seams for the egress proxy: a scripted upstream, a DNS stub and a recording backend.

* :class:`Upstream` is a small HTTP/1.1 server on ``127.0.0.1`` (optionally TLS) that answers with
  a scripted :class:`Reply` and records every request it sees, and the SNI name of each TLS
  handshake.
* :class:`MappingBackend` is the network backend the proxy opens sockets through. It records the
  address and port **the proxy asked for** and connects to a local upstream only when a route was
  declared for that exact address. So a test proves which checked address was used, and an
  address with no route can never be reached by accident.
* :class:`StubDNS` answers names from a table (a list per call, for rebinding) and resolves only
  numeric literals otherwise, so no test ever asks a real resolver.
"""

import asyncio
import datetime
import ipaddress
import socket
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import httpcore
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from oaf_runner.egress.address_check import IPAddress, normalise_host


@dataclass
class Seen:
    method: str
    target: str
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> str | None:
        values = [v for k, v in self.headers if k.lower() == name.lower()]
        return values[0] if values else None

    def names(self) -> set[str]:
        return {k.lower() for k, _ in self.headers}


@dataclass
class Reply:
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    delay: float = 0.0
    raw: bytes | None = None  # the whole response, sent as is
    chunks: list[bytes] | None = None  # sent with chunked coding, ``gap`` seconds apart
    gap: float = 0.0
    hold: "asyncio.Event | None" = None  # the reply waits for this before it is sent


Handler = Callable[[Seen], Reply]


class Upstream:
    def __init__(self, handler: Handler | Reply, *, tls: ssl.SSLContext | None = None) -> None:
        self._handler = handler if callable(handler) else (lambda _seen, r=handler: r)
        self._tls = tls
        self.seen: list[Seen] = []
        self.sni: list[str | None] = []
        self.port = 0
        self._server: asyncio.Server | None = None
        self._handlers: set[asyncio.Task[None]] = set()
        if tls is not None:
            tls.sni_callback = self._record_sni

    def _record_sni(self, _obj: ssl.SSLObject, name: str | None, _ctx: ssl.SSLContext) -> None:
        self.sni.append(name)

    async def __aenter__(self) -> "Upstream":
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=self._tls)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        self._server.close()
        for task in list(self._handlers):  # a reply still held or sleeping ends with the server
            task.cancel()
        await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._handlers.add(task)
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = [
                (k.strip(), v.strip())
                for k, _, v in (line.partition(":") for line in lines[1:] if line)
            ]
            length = next((int(v) for k, v in headers if k.lower() == "content-length"), 0)
            chunked = any(
                k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers
            )
            if chunked:
                body = await _read_chunked(reader)
            else:
                body = await reader.readexactly(length) if length else b""
            seen = Seen(method, target, headers, body)
            self.seen.append(seen)
            reply = self._handler(seen)
            if reply.delay:
                await asyncio.sleep(reply.delay)
            if reply.hold is not None:
                await reply.hold.wait()
            if reply.chunks is not None:
                out = [f"HTTP/1.1 {reply.status} X", *(f"{k}: {v}" for k, v in reply.headers)]
                out += ["Transfer-Encoding: chunked", "Connection: close"]
                writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
                for index, chunk in enumerate(reply.chunks):
                    if index and reply.gap:
                        await asyncio.sleep(reply.gap)
                    writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    await writer.drain()
                writer.write(b"0\r\n\r\n")
            elif reply.raw is not None:
                writer.write(reply.raw)
            else:
                out = [f"HTTP/1.1 {reply.status} X"]
                out += [f"{k}: {v}" for k, v in reply.headers]
                if not any(
                    k.lower() in ("content-length", "transfer-encoding") for k, _ in reply.headers
                ):
                    out.append(f"Content-Length: {len(reply.body)}")
                out.append("Connection: close")
                writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
                if method != "HEAD":
                    writer.write(reply.body)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, asyncio.CancelledError):
            pass
        finally:
            self._handlers.discard(task)
            writer.close()


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    """A chunked request body, decoded (trailers read and dropped)."""
    body = bytearray()
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size = int(size_line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            while (await reader.readuntil(b"\r\n")) != b"\r\n":
                pass
            return bytes(body)
        body += await reader.readexactly(size)
        await reader.readexactly(2)


class MappingBackend(httpcore.AsyncNetworkBackend):
    """Connects ``(address, port)`` to a local upstream only when a route names that pair."""

    def __init__(self) -> None:
        self._real = httpcore.AnyIOBackend()
        self.routes: dict[tuple[str, int], int] = {}
        self.connects: list[tuple[str, int]] = []

    def route(self, address: str, port: int, upstream: Upstream) -> None:
        self.routes[(str(ipaddress.ip_address(address)), port)] = upstream.port

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ) -> httpcore.AsyncNetworkStream:
        key = (str(ipaddress.ip_address(host)), port)
        self.connects.append(key)
        real = self.routes.get(key)
        if real is None:
            raise httpcore.ConnectError("no route in the test backend")
        return await self._real.connect_tcp("127.0.0.1", real, timeout=timeout)

    async def connect_unix_socket(self, *args: object, **kw: object) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("no unix sockets")

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


class StubDNS:
    """Answers from ``table``: a list of addresses, or a list of such lists (one per lookup, the
    last repeated). Names not in the table resolve only when they are numeric literals."""

    def __init__(self, table: dict[str, Sequence[str] | Sequence[Sequence[str]]] | None = None):
        self.table: dict[str, Sequence[str] | Sequence[Sequence[str]]] = dict(table or {})
        self.calls: list[str] = []
        self._turn: dict[str, int] = {}

    async def __call__(self, host: str) -> list[IPAddress]:
        self.calls.append(host)
        name = normalise_host(host)
        answer = self.table.get(name)
        if answer is None:
            return _numeric(host)
        if answer and not isinstance(answer[0], str):
            turn = self._turn.get(name, 0)
            self._turn[name] = turn + 1
            answer = answer[min(turn, len(answer) - 1)]  # type: ignore[assignment]
        return [ipaddress.ip_address(a) for a in answer]  # type: ignore[arg-type]


def _numeric(host: str) -> list[IPAddress]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
    except (OSError, UnicodeError):
        return []
    found: list[IPAddress] = []
    for *_rest, sockaddr in infos:
        address = ipaddress.ip_address(str(sockaddr[0]).partition("%")[0])
        if address not in found:
            found.append(address)
    return found


@dataclass
class Authority:
    """A throwaway certificate authority and one server certificate for ``names``."""

    client: ssl.SSLContext
    server: ssl.SSLContext


def make_ca(tmp: Path, names: Sequence[str]) -> Authority:
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "oaf-runner test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    (tmp / "server.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server.load_cert_chain(tmp / "server.pem")
    client = ssl.create_default_context(cadata=ca_pem.decode())
    client.minimum_version = ssl.TLSVersion.TLSv1_2
    return Authority(client=client, server=server)
