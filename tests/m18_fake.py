# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The kernel's M18 fake as the runner reaches it in production (oaf-kernel#181).

``FakeM18`` holds ``FakeFiles``, serves ``FilesInternalV1`` with the kernel's ``FakeFilesInternal``
(which reads the credential ``bind_credential`` binds, exactly as a handler behind
``mount_internal`` does), and plays M18's two content routes behind an ``httpx.MockTransport``:
a ``PUT`` is the fake's ``redeem_file_link`` then ``complete_link_upload``, a ``GET`` its
``redeem_file_link`` then ``download_through_link``. ``client`` is the production
``M18SnapshotFiles`` over both, so a test drives the runner's own code and only M18 is the fake.

Links come in oaf-api's shape (``RealShapedLinks``). The content routes answer only at
``CONTENT_URL``, never at the fake's public origin written into each link: a request the runner
sent to the link's own origin is answered ``421``.

One extension, ``RetainingFakeFiles``: M18 derives a run-owned file's ``expires_at`` from the run
(null while it lives, then its ``retain_until``, oaf-kernel#178), including for a file made after
M9 pushed the run's retention. ``FakeFiles`` applies ``set_owner_expiry`` to the files that exist
at the time only, so this subclass remembers each run's push and applies it to a file created later.
"""

import re
from datetime import datetime
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import httpx
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import (
    CreateRunFile,
    FileMeta,
    GetFile,
    IssueDownloadLink,
    Link,
    OwnerRef,
    RunFileCreated,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal, FakeObjectStore
from oaf_kernel.time import utcnow

from oaf_runner.files import M18SnapshotFiles

CONTENT_URL = "http://api.platform.test:8000"


class RetainingFakeFiles(FakeFiles):
    """``FakeFiles`` whose run-owned files take their run's ``retain_until`` when created."""

    def __init__(self, clock: FakeClock) -> None:
        super().__init__(clock, store=FakeObjectStore(clock))
        self.retained: dict[tuple[str, OwnerRef], datetime | None] = {}

    async def set_owner_expiry(
        self, ctx: TenantContext, owner: OwnerRef, expires_at: datetime | None
    ) -> int:
        self.retained[(ctx.tenant_id, owner)] = expires_at
        return await super().set_owner_expiry(ctx, owner, expires_at)

    async def create_file(
        self, ctx: TenantContext, owner: OwnerRef, name: str, content_type: str, max_size: int
    ) -> tuple[FileMeta, Link]:
        meta, link = await super().create_file(ctx, owner, name, content_type, max_size)
        if (ctx.tenant_id, owner) in self.retained:
            await super().set_owner_expiry(ctx, owner, self.retained[(ctx.tenant_id, owner)])
        return meta, link


class RealShapedLinks:
    """``FakeFilesInternal`` with each link in oaf-api's shape,
    ``<origin>/v1/files/<file id>/content?link=<id>&secret=...&sig=...`` (``oaf_api.m18_files``),
    instead of the fake's own ``/v1/files/links/<id>``, so the client's route check is the one
    production meets. ``FakeM18._serve`` maps the request back onto the fake's link."""

    def __init__(self, inner: FakeFilesInternal, fake: FakeFiles) -> None:
        self.inner = inner
        self.fake = fake

    def _reshaped(self, link: Link, file_id: str) -> Link:
        query = parse_qs(urlsplit(link.url).query)
        shaped = urlencode(
            {
                "link": self.fake.link_id_of(link),
                "secret": query["secret"][0],
                "sig": query["sig"][0],
            }
        )
        url = f"{self.fake.api_origin()}/v1/files/{file_id}/content?{shaped}"
        return link.model_copy(update={"url": url})

    async def create_run_file(self, request: CreateRunFile) -> RunFileCreated:
        created = await self.inner.create_run_file(request)
        return created.model_copy(
            update={"upload": self._reshaped(created.upload, created.file.id)}
        )

    async def get_file(self, request: GetFile) -> FileMeta:
        return await self.inner.get_file(request)

    async def issue_download_link(self, request: IssueDownloadLink) -> Link:
        link = await self.inner.issue_download_link(request)
        return self._reshaped(link, request.file_id)


class FakeM18:
    def __init__(self) -> None:
        # Starts at the wall clock: BoxService compares a file's expiry with utcnow().
        self.clock = FakeClock(utcnow())
        self.fake = RetainingFakeFiles(self.clock)
        self.internal = RealShapedLinks(FakeFilesInternal(self.fake), self.fake)
        self.requests: list[httpx.Request] = []
        # The next content request is answered with this instead of reaching the fake: a status, or
        # an exception to raise (an unreachable M18), or a coroutine function to await first.
        self.next_answer: list[Any] = []
        self.client = M18SnapshotFiles(
            self.internal,
            CONTENT_URL,
            transport=httpx.MockTransport(self._serve),
            clock=self.clock.now,
        )
        self._sessions: dict[str, TenantContext] = {}

    def session(self, tenant_id: str) -> TenantContext:
        """A session of the tenant, for the harness's own reads and M9's retention push."""
        if tenant_id not in self._sessions:
            self._sessions[tenant_id] = self.fake.context(tenant_id, "session")
        return self._sessions[tenant_id]

    def add_run(self, tenant_id: str) -> str:
        return self.fake.add_run(tenant_id)

    def stored_files(self) -> dict[str, str]:
        return {k: v for k, v in self.fake.file_row_states().items() if v == "stored"}

    async def _serve(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = await request.aread()
        if self.next_answer:
            answer = self.next_answer.pop(0)
            if isinstance(answer, int):
                # A redirect points back at the same route, so following it would be answered.
                where = {"Location": str(request.url)} if 300 <= answer < 400 else {}
                return httpx.Response(answer, json={"code": "planted"}, headers=where)
            if isinstance(answer, BaseException):
                raise answer
            if answer == "raise_naming_the_url":
                # As httpx's own errors do: the request, and so the link, travels with it.
                raise httpx.ReadError(f"planted failure for {request.url}", request=request)
            await answer()
        if f"{request.url.scheme}://{request.url.netloc.decode()}" != CONTENT_URL:
            return httpx.Response(421, json={"code": "planted.wrong_origin"})
        route = re.fullmatch(r"/v1/files/(fil_[0-9a-f]{32})/content", request.url.path)
        query = parse_qs(request.url.query.decode())
        if route is None or not {"link", "secret", "sig"} <= set(query):
            return httpx.Response(404, json={"code": "planted.no_route"})
        own = urlencode({"secret": query["secret"][0], "sig": query["sig"][0]}, quote_via=quote)
        link = Link(
            url=f"{self.fake.api_origin()}/v1/files/links/{query['link'][0]}?{own}",
            method="PUT" if request.method == "PUT" else "GET",
            expires_at=self.clock.now(),
        )
        try:
            redeemed = await self.fake.redeem_file_link(link)
            if request.method == "PUT":
                meta = await self.fake.complete_link_upload(redeemed, body)
                return httpx.Response(200, content=meta.model_dump_json())
            data, headers = await self.fake.download_through_link(redeemed)
            return httpx.Response(200, content=data, headers=headers)
        except ApiError as refused:
            return httpx.Response(refused.status, json={"code": refused.code})
