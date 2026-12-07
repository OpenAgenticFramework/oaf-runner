# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 for the workspace snapshot, over ``FilesInternalV1`` (oaf-kernel#181).

``M18SnapshotFiles`` is the production ``oaf_runner.workspace.SnapshotFiles``. M18 runs in
``oaf-api``, and the internal adapter carries one JSON body each way, so the bytes never cross it:

* **store**: ``create_run_file`` reserves a ``pending`` file of the caller's own run and answers a
  single-use ``PUT`` link for exactly the archive's size; this process then ``PUT``\\ s the bytes to
  it. The link lives at most 15 minutes (``LINK_MAX_LIFETIME``), and the upload is bounded by
  **the link's own** ``expires_at``: an upload that fails or would run past it raises, so the
  snapshot answers ``box.snapshot_failed`` and the box is resumed (``BoxService._snapshot``).
* **restore**: ``get_file``, then ``issue_download_link``, then this process's ``GET`` of the link,
  read only up to the byte bound it is given.

**Whose credential.** Every M18 call is made under the ``TenantContext`` it is given, bound for that
call alone with ``bind_credential``: the run credential the snapshot or the restore was called with.
M18 takes the owner from that credential, never from the request, and ``store_file`` refuses any
owner but the caller's own run before anything is sent.

**Where the links go.** From this process only, never from a box and never through the broker or
the egress allowlist. M18 writes its public origin into a link, which the runner may not be able
to reach on the platform network, so the request goes to ``files_content_url``
(``OAF_FILES_CONTENT_URL``, oaf-api's own service port) with only the link's path and query
kept. A link whose path is not exactly M18's content route ``/v1/files/<file id>/content`` (no
percent-escape, nothing after) is refused rather than sent anywhere. No redirect is followed,
no proxy is taken from the environment, and anything but ``200`` is a failure.

**A link is a secret** (its query carries the 256-bit link secret). It is never logged, stored or
put in an exception: failures name the step and the exception type or status only, and httpx's own
request lines, which print the whole URL, are dropped before any handler sees them.
"""

import asyncio
import logging
import re
from collections.abc import AsyncIterator, Callable
from datetime import datetime
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import (
    CreateRunFile,
    FileMeta,
    FilesInternalV1,
    GetFile,
    IssueDownloadLink,
    Link,
    LinkMethod,
    OwnerRef,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.http import CLIENT_LIMITS
from oaf_kernel.time import utcnow
from pydantic import ValidationError

__all__ = ["M18SnapshotFiles", "SnapshotTransferFailed", "content_origin"]

logger = logging.getLogger("oaf_runner.files")

#: M18's content route (``uploadFileContent`` and ``downloadFileContent`` share one path), exactly:
#: the fixed prefix, one file id (``fil_`` and 32 lowercase hex, ``oaf_kernel.ids``) and nothing
#: after. Matched against the raw path, which must also hold no percent-escape at all, so neither
#: ``..`` nor ``/`` nor ``\`` can arrive encoded.
_CONTENT_ROUTE = re.compile(r"/v1/files/(fil_[0-9a-f]{32})/content")
#: A bound on connecting to oaf-api, inside the link's own deadline.
_CONNECT_TIMEOUT_S = 10.0
#: The upload's answer is one ``FileMeta``; anything longer is not one.
_ANSWER_LIMIT = 64 * 1024


class _NoRequestLines(logging.Filter):
    """httpx logs every request at INFO with its full URL, and a link's URL is its secret. Drop
    everything below WARNING from the ``httpx`` logger, whatever level the process configures:
    a filter on the logger itself runs before any handler, unlike a level someone can lower."""

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno >= logging.WARNING


_REQUEST_LINES = _NoRequestLines()
if not any(isinstance(f, _NoRequestLines) for f in logging.getLogger("httpx").filters):
    logging.getLogger("httpx").addFilter(_REQUEST_LINES)
logging.getLogger("httpcore").setLevel(logging.WARNING)  # its trace names addresses and headers


class SnapshotTransferFailed(Exception):
    """An upload or download through a link did not complete. The message names the step and a
    status or an exception type, never the link."""


def content_origin(url: str) -> str:
    """``files_content_url`` as an origin: ``http`` or ``https``, a host, nothing after it.
    ``ValueError`` otherwise, so a mistyped setting fails at start rather than at the first
    pause."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("the files content URL must be an http or https origin")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError("the files content URL must be an origin with no path, query or user")
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


async def _joined(data: AsyncIterator[bytes]) -> bytes:
    return b"".join([chunk async for chunk in data])


class M18SnapshotFiles:
    """``SnapshotFiles`` over M18's internal listener and its content routes (module docstring)."""

    def __init__(
        self,
        m18: FilesInternalV1,
        content_url: str,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._m18 = m18
        self._origin = content_origin(content_url)
        self._clock = clock
        # The kernel client's limits: oaf-api's uvicorn closes a connection idle for 5 s, and at
        # httpx's own 5 s a transfer could be sent as it did and fail the pause or the resume
        # (oaf-kernel#329).
        self._http = httpx.AsyncClient(
            transport=transport,
            limits=CLIENT_LIMITS,
            trust_env=False,  # no proxy, no netrc from the environment
            follow_redirects=False,
            timeout=httpx.Timeout(None, connect=_CONNECT_TIMEOUT_S),
        )

    def __repr__(self) -> str:
        return "M18SnapshotFiles()"

    async def aclose(self) -> None:
        await self._http.aclose()

    # --- M18's three internal operations ------------------------------------------------------

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta:
        """Reserve a file of the caller's run, upload the bytes before the link dies, and return
        the stored file as the upload answers it."""
        own = OwnerRef(kind="run", id=ctx.actor.id)
        if ctx.credential != "run" or ctx.actor.kind != "run" or owner != own:
            # M18 would take the owner from the credential anyway; a caller asking for another
            # one is a bug, refused before anything is reserved.
            raise ApiError("auth.forbidden", status=403)
        body = await _joined(data)
        with bind_credential(ctx):
            created = await self._m18.create_run_file(
                CreateRunFile(name=name, content_type=content_type, size=len(body))
            )
        if created.file.owner != own or created.file.state != "pending":
            raise SnapshotTransferFailed("create_run_file: not a pending file of this run")
        response = await self._send(
            "upload",
            created.upload,
            "PUT",
            content=body,
            headers={"Content-Type": "application/octet-stream"},
            limit=_ANSWER_LIMIT,
            file_id=created.file.id,
        )
        if len(response) > _ANSWER_LIMIT:
            raise SnapshotTransferFailed("upload: the answer is not a file")
        try:
            stored = FileMeta.model_validate_json(response)
        except ValidationError:
            raise SnapshotTransferFailed("upload: the answer is not a file") from None
        if (
            stored.id != created.file.id
            or stored.owner != own
            or stored.state != "stored"
            or stored.size != len(body)
        ):
            raise SnapshotTransferFailed("upload: the answer is not this file, stored")
        return stored

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta:
        with bind_credential(ctx):
            return await self._m18.get_file(GetFile(file_id=file_id))

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link:
        """A ``GET`` link to ``file_id``, refused unless its path names exactly that file: a link
        to another file would restore the wrong workspace (the restore's digest check is a second
        guard)."""
        with bind_credential(ctx):
            link = await self._m18.issue_download_link(IssueDownloadLink(file_id=file_id))
        self._target("download", link, "GET", file_id=file_id)
        return link

    async def fetch(self, link: Link, limit: int) -> bytes:
        """The bytes behind a ``GET`` link, read up to ``limit + 1`` bytes and no further, so the
        caller sees an oversized file as one without this process holding all of it."""
        return await self._send("download", link, "GET", limit=limit)

    # --- the runner's own request to a link -------------------------------------------------

    def _target(
        self, step: str, link: Link, method: LinkMethod, *, file_id: str | None = None
    ) -> str:
        """The URL this process sends: ``files_content_url`` plus the link's path and query, once
        the path is exactly M18's content route (of ``file_id``, when the caller knows it)."""
        if link.method != method:
            raise SnapshotTransferFailed(f"{step}: the link is not a {method} link")
        refused = SnapshotTransferFailed(f"{step}: the link is not an M18 content route")
        # A URL that does not parse (a malformed bracketed host, say) raises ValueError naming
        # parts of it. Nothing of it may travel: the refusal is made after the block, unchained.
        parsed: tuple[str, str] | None
        try:
            parts = urlsplit(link.url)
            parsed = (parts.path, parts.query) if not parts.fragment else None
        except (ValueError, TypeError, UnicodeError):
            parsed = None
        if parsed is None:
            refused.__cause__ = refused.__context__ = None
            raise refused
        path, query = parsed
        route = _CONTENT_ROUTE.fullmatch(path)
        if (
            unquote(path) != path  # any percent-escape: %2e, %2f, %5c and every other
            or "\\" in path
            or route is None
            or (file_id is not None and route.group(1) != file_id)
            or not query
            or "#" in link.url
        ):
            raise refused
        return f"{self._origin}{path}?{query}"

    async def _send(
        self,
        step: str,
        link: Link,
        method: LinkMethod,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        limit: int,
        file_id: str | None = None,
    ) -> bytes:
        url = self._target(step, link, method, file_id=file_id)
        remaining = (link.expires_at - self._clock()).total_seconds()
        if remaining <= 0:
            raise SnapshotTransferFailed(f"{step}: the link has expired")
        # The failure is raised **after** the ``except`` block, never inside it: an exception
        # made there keeps the caught one as ``__context__`` (``from None`` only hides it), and an
        # httpx error carries its request, whose URL is the link.
        reason: str
        try:
            # The whole exchange inside the link's life: httpx's own timeouts bound each read, so
            # a body trickling in or out a byte at a time would never trip them on their own.
            async with asyncio.timeout(remaining):
                request = self._http.build_request(method, url, content=content, headers=headers)
                response = await self._http.send(request, stream=True)
                try:
                    if response.status_code == 200:
                        return await _read(response, limit)
                    reason = f"{step}: {response.status_code}"
                finally:
                    await response.aclose()
        except TimeoutError:
            reason = f"{step}: past the link's life"
        except httpx.HTTPError as exc:
            reason = f"{step}: {type(exc).__name__}"
            del exc
        failed = SnapshotTransferFailed(reason)
        failed.__cause__ = failed.__context__ = None
        raise failed


async def _read(response: httpx.Response, limit: int) -> bytes:
    got = bytearray()
    async for chunk in response.aiter_bytes():
        got += chunk
        if len(got) > limit:
            return bytes(got[: limit + 1])  # one byte past the bound is enough to refuse it
    return bytes(got)
