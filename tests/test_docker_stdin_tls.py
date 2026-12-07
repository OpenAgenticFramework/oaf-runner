# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``socket_hijack`` over TLS (review round 2): an upgraded exec start whose stream cannot
half-close still completes, because nothing waits for end of file.

A local TLS server plays the daemon: it answers ``101 UPGRADED``, reads exactly the bytes the
command would (as ``head -c <N>`` does), answers some output and closes. It never sees end of file
from the client -- asyncio's TLS transport has no half-close (``can_write_eof()`` is False).
"""

import asyncio
import tempfile
from pathlib import Path

from oaf_runner.backends.docker_api import socket_hijack

from .support import make_ca


async def test_an_upgraded_start_over_tls_completes_without_end_of_file() -> None:
    stdin = b'{"value":"minted-planted"}'
    seen: dict[str, object] = {}

    async def daemon(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
        seen["body"] = await reader.readexactly(length)
        seen["can_write_eof"] = writer.can_write_eof()
        writer.write(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
        await writer.drain()
        seen["stdin"] = await reader.readexactly(len(stdin))  # the command's exact read
        writer.write(b"\x01\x00\x00\x00\x00\x00\x00\x02ok")
        await writer.drain()
        writer.close()

    with tempfile.TemporaryDirectory() as tmp:
        ca = make_ca(Path(tmp), ["localhost"])
        server = await asyncio.start_server(daemon, "127.0.0.1", 0, ssl=ca.server)
        port = server.sockets[0].getsockname()[1]
        try:
            hijack = socket_hijack(f"https://localhost:{port}", ssl_context=ca.client)
            await asyncio.wait_for(hijack("/exec/abc/start", b"{}", stdin), timeout=5)
        finally:
            server.close()
            await server.wait_closed()
    assert seen["stdin"] == stdin and seen["body"] == b"{}"
    assert seen["can_write_eof"] is False  # the server side of a TLS stream, as the client's
