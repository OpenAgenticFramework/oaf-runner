# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M18SnapshotFiles``, the workspace snapshot's M18 client (oaf-kernel#181), against the kernel's
M18 fake (``tests.m18_fake``): ``FakeFilesInternal`` behind ``FilesInternalV1`` and the fake's link
redemption behind M18's two content routes.

The first half drives the client alone; the second drives ``BoxService`` on the planted daemon with
the client as its ``files``, so #68's rules (quiesce, the resume after a failed store, M18 read on
every restore) are shown over the real client and not only over ``MemoryFiles``. The seven
snapshot names of the kernel's M10 suite run over the same client on a real daemon in
``tests/contract/test_m10_snapshot_real.py``.
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import LINK_MAX_LIFETIME, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.files import M18SnapshotFiles, SnapshotTransferFailed
from oaf_runner.workspace import ARCHIVE_CONTENT_TYPE, ARCHIVE_NAME
from tests.boxes.doubles import run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.boxes.test_workspace_snapshot import WITH_WORKSPACE, Harness
from tests.m18_fake import CONTENT_URL, FakeM18

ARCHIVE = b"an archive of the workspace" * 100


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


@pytest.fixture
async def m18() -> AsyncIterator[FakeM18]:
    built = FakeM18()
    try:
        yield built
    finally:
        await built.client.aclose()


def _run(m18: FakeM18, tenant_id: str | None = None) -> TenantContext:
    """A run credential of a run the fake knows, as M9 calls the runner with."""
    tenant = tenant_id or new_id("ten")
    return run_context(tenant_id=tenant, run_id=m18.add_run(tenant))


def _own(ctx: TenantContext) -> OwnerRef:
    return OwnerRef(kind="run", id=ctx.actor.id)


async def _store(m18: FakeM18, ctx: TenantContext, data: bytes = ARCHIVE):  # type: ignore[no-untyped-def]
    return await m18.client.store_file(
        ctx, _own(ctx), ARCHIVE_NAME, ARCHIVE_CONTENT_TYPE, _one(data)
    )


def _secrets(m18: FakeM18) -> list[str]:
    """Every link secret the runner sent, from the requests M18 saw."""
    found = []
    for request in m18.requests:
        found += parse_qs(urlsplit(str(request.url)).query).get("secret", [])
    return found


# --- the client against the fake -------------------------------------------------------------


async def test_a_stored_snapshot_is_a_file_of_the_run_read_back_through_a_download_link(
    m18: FakeM18,
) -> None:
    ctx = _run(m18)

    meta = await _store(m18, ctx)

    assert meta.owner == _own(ctx) and meta.state == "stored" and meta.size == len(ARCHIVE)
    assert (await m18.client.get_file(ctx, meta.id)) == meta
    link = await m18.client.issue_download_link(ctx, meta.id)
    assert await m18.client.fetch(link, len(ARCHIVE)) == ARCHIVE
    # One PUT and one GET, both from this process to the configured origin, never the link's own.
    assert [(r.method, f"{r.url.scheme}://{r.url.netloc.decode()}") for r in m18.requests] == [
        ("PUT", CONTENT_URL),
        ("GET", CONTENT_URL),
    ]
    assert not link.url.startswith(CONTENT_URL), "the fake's link names its public origin"


async def test_a_file_of_another_run_or_tenant_is_not_found(m18: FakeM18) -> None:
    ctx = _run(m18)
    meta = await _store(m18, ctx)
    sibling = _run(m18, ctx.tenant_id)
    foreign = run_context(tenant_id=new_id("ten"), run_id=ctx.actor.id)

    for other in (sibling, foreign):
        for call in (m18.client.get_file, m18.client.issue_download_link):
            with pytest.raises(ApiError) as refused:
                await call(other, meta.id)
            assert refused.value.code == "file.not_found"
    # Control: the run's own credential reads it.
    assert (await m18.client.get_file(ctx, meta.id)).id == meta.id


async def test_store_refuses_any_owner_but_the_callers_run_before_anything_is_reserved(
    m18: FakeM18,
) -> None:
    ctx = _run(m18)
    sibling = _run(m18, ctx.tenant_id)
    session = m18.session(ctx.tenant_id)
    for caller, owner in (
        (ctx, OwnerRef(kind="run", id=sibling.actor.id)),
        (ctx, OwnerRef(kind="agent", id=new_id("agt"))),
        (session, OwnerRef(kind="run", id=ctx.actor.id)),
    ):
        with pytest.raises(ApiError) as refused:
            await m18.client.store_file(
                caller, owner, ARCHIVE_NAME, ARCHIVE_CONTENT_TYPE, _one(b"x")
            )
        assert refused.value.code == "auth.forbidden"
    assert m18.fake.file_row_states() == {}
    assert m18.requests == []


async def test_a_failed_upload_fails_the_store_and_leaves_no_stored_file(m18: FakeM18) -> None:
    ctx = _run(m18)
    for failure in (503, httpx.ConnectError("planted")):
        m18.next_answer.append(failure)
        with pytest.raises(SnapshotTransferFailed):
            await _store(m18, ctx)
    assert m18.stored_files() == {}
    # Control: the next store, answered by M18, succeeds.
    assert (await _store(m18, ctx)).state == "stored"


async def test_an_upload_link_already_past_its_life_is_never_sent(m18: FakeM18) -> None:
    ctx = _run(m18)

    async def expire() -> None:
        m18.fake.advance(LINK_MAX_LIFETIME)

    # Between create_run_file and the PUT the link's 15 minutes run out.
    original = m18.internal.create_run_file

    async def create_then_wait(request):  # type: ignore[no-untyped-def]
        created = await original(request)
        await expire()
        return created

    m18.internal.create_run_file = create_then_wait  # type: ignore[method-assign]
    with pytest.raises(SnapshotTransferFailed) as failed:
        await _store(m18, ctx)

    assert "expired" in str(failed.value)
    assert m18.requests == [] and m18.stored_files() == {}


async def test_an_upload_still_running_when_the_link_dies_fails(m18: FakeM18) -> None:
    """The deadline is the link's own ``expires_at``: an upload the server is still taking when
    the link's 15 minutes end fails, rather than finishing on a dead link."""
    ctx = _run(m18)
    original = m18.internal.create_run_file

    async def create_with_little_left(request):  # type: ignore[no-untyped-def]
        created = await original(request)
        m18.fake.advance(LINK_MAX_LIFETIME - timedelta(milliseconds=200))
        return created

    async def slow() -> None:
        await asyncio.sleep(5)

    m18.internal.create_run_file = create_with_little_left  # type: ignore[method-assign]
    m18.next_answer.append(slow)
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(SnapshotTransferFailed) as failed:
        await _store(m18, ctx)

    assert "past the link's life" in str(failed.value)
    assert loop.time() - started < 2
    assert m18.stored_files() == {}


async def test_an_upload_answer_that_is_not_this_file_stored_fails_the_store(m18: FakeM18) -> None:
    ctx = _run(m18)
    other = await _store(m18, ctx)  # the same run's earlier file: only the id tells them apart

    async def answer_with_another_file(request: httpx.Request) -> httpx.Response:
        await request.aread()
        return httpx.Response(200, content=other.model_dump_json())

    client = M18SnapshotFiles(
        m18.internal,
        CONTENT_URL,
        transport=httpx.MockTransport(answer_with_another_file),
        clock=m18.clock.now,
    )
    try:
        with pytest.raises(SnapshotTransferFailed):
            await client.store_file(
                ctx, _own(ctx), ARCHIVE_NAME, ARCHIVE_CONTENT_TYPE, _one(ARCHIVE)
            )
    finally:
        await client.aclose()


async def test_no_redirect_is_followed(m18: FakeM18) -> None:
    ctx = _run(m18)
    meta = await _store(m18, ctx)
    link = await m18.client.issue_download_link(ctx, meta.id)
    m18.requests.clear()
    m18.next_answer.append(307)

    with pytest.raises(SnapshotTransferFailed):
        await m18.client.fetch(link, len(ARCHIVE))

    assert len(m18.requests) == 1
    assert m18.client._http.trust_env is False  # noqa: SLF001 - no proxy from the environment


async def test_a_link_that_is_not_an_m18_content_route_or_method_is_refused(m18: FakeM18) -> None:
    ctx = _run(m18)
    meta = await _store(m18, ctx)
    link = await m18.client.issue_download_link(ctx, meta.id)
    m18.requests.clear()
    query = urlsplit(link.url).query
    fid = meta.id
    paths = (
        "/v1/runs/x",
        "/v1/files/../runs",
        # Traversal and separators arriving percent-encoded, in either case.
        "/v1/files/%2e%2e/runs/x",
        "/v1/files/%2E%2E/runs/x",
        "/v1/files/.%2e/runs/x",
        f"/v1/files/{fid}%2fcontent",
        f"/v1/files/{fid}/content%2f..%2f..%2fruns",
        f"/v1/files/{fid}%5c..%5cruns/content",
        f"/v1/files/{fid}\\..\\runs/content",
        # Any escape at all, even of an ordinary character.
        f"/v1/files/%66{fid[1:]}/content",
        # Not exactly the route: something after it, an id of another shape, the fake's own form.
        f"/v1/files/{fid}/content/extra",
        f"/v1/files/{fid}/content/",
        f"/v1/files/{fid}/../{fid}/content",
        f"/v1/files/{fid.upper()}/content",
        f"/v1/files/{fid}0/content",
        "/v1/files/links/lnk_0123456789abcdef0123456789abcdef",
        f"//elsewhere.test/v1/files/{fid}/content",
    )
    wrongs = [link.model_copy(update={"url": f"https://api.test{p}?{query}"}) for p in paths]
    wrongs += [
        link.model_copy(update={"url": f"https://api.test/v1/files/{fid}/content"}),  # no query
        link.model_copy(update={"url": f"{link.url}#frag"}),
        link.model_copy(update={"method": "PUT"}),
    ]
    for wrong in wrongs:
        with pytest.raises(SnapshotTransferFailed):
            await m18.client.fetch(wrong, len(ARCHIVE))
    assert m18.requests == [], "a refused link was sent"
    # Control: the link as issued is fetched.
    assert await m18.client.fetch(link, len(ARCHIVE)) == ARCHIVE


async def test_fetch_reads_no_more_than_one_byte_past_the_bound(m18: FakeM18) -> None:
    ctx = _run(m18)
    meta = await _store(m18, ctx)
    link = await m18.client.issue_download_link(ctx, meta.id)

    got = await m18.client.fetch(link, 10)

    assert got == ARCHIVE[:11]


async def test_no_link_reaches_a_log_or_an_error(
    m18: FakeM18, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="httpx")
    caplog.set_level(logging.DEBUG, logger="httpcore")
    ctx = _run(m18)
    meta = await _store(m18, ctx)
    link = await m18.client.issue_download_link(ctx, meta.id)
    await m18.client.fetch(link, len(ARCHIVE))
    errors = []
    for failure in (500, httpx.ReadError("planted")):
        m18.next_answer.append(failure)
        with pytest.raises(SnapshotTransferFailed) as failed:
            await m18.client.fetch(link, len(ARCHIVE))
        errors.append(f"{failed.value!s} {failed.value!r}")

    secrets = _secrets(m18)
    assert len(secrets) == 4 and all(len(s) >= 32 for s in secrets)
    logged = [r.getMessage() for r in caplog.records]
    for secret in secrets:
        assert not any(secret in line for line in logged + errors)
    assert not any("/v1/files/" in line for line in logged + errors)


# --- BoxService over the client (#68's rules, on the planted daemon) -------------------------


@pytest.fixture
async def service(m18: FakeM18) -> AsyncIterator[Harness]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    built = Harness(daemon, api, m18.client)  # type: ignore[arg-type]
    try:
        yield built
    finally:
        await built.service.aclose()
        await api.aclose()


async def _start(harness: Harness, ctx: TenantContext):  # type: ignore[no-untyped-def]
    box = await harness.service.start_box(
        ctx, spec(run_id=str(ctx.actor.id), limits=WITH_WORKSPACE)
    )
    harness.claims[box.run_id] = box.fencing
    return box


async def test_a_snapshot_over_m18_is_restored_in_a_fresh_box(
    service: Harness, m18: FakeM18
) -> None:
    ctx = _run(m18)
    box = await _start(service, ctx)

    snapshot = await service.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert service.paused(box.id)
    stored = await m18.client.get_file(ctx, snapshot.file_id)
    assert stored.owner == _own(ctx) and stored.state == "stored"
    await service.service.stop_box(ctx, box.id, "paused")
    resumed, fresh = await service.resume(ctx, snapshot, box.fencing + 1)
    assert fresh.status == "running"
    assert [r.method for r in m18.requests] == ["PUT", "GET"]


async def test_an_upload_that_fails_resumes_the_box_it_quiesced(
    service: Harness, m18: FakeM18
) -> None:
    ctx = _run(m18)
    box = await _start(service, ctx)
    m18.next_answer.append(503)

    with pytest.raises(ApiError) as failed:
        await service.service.snapshot_workspace(ctx, box.id, box.fencing)

    assert failed.value.code == "box.snapshot_failed"
    assert not service.paused(box.id)
    assert m18.stored_files() == {}
    # Control: the next snapshot is stored and quiesces the box.
    assert (await service.service.snapshot_workspace(ctx, box.id, box.fencing)).file_id
    assert service.paused(box.id)


async def test_a_restore_of_a_file_m18_no_longer_serves_is_refused_with_nothing_made(
    service: Harness, m18: FakeM18
) -> None:
    ctx = _run(m18)
    box = await _start(service, ctx)
    snapshot = await service.service.snapshot_workspace(ctx, box.id, box.fencing)
    await service.service.stop_box(ctx, box.id, "paused")
    await m18.fake.delete_file(m18.session(ctx.tenant_id), snapshot.file_id)
    before = service.boxes()

    with pytest.raises(ApiError) as refused:
        await service.resume(ctx, snapshot, box.fencing + 1)

    assert refused.value.code == "box.start_failed"
    assert service.boxes() == before


async def test_a_failure_carries_no_link_in_its_chain(m18: FakeM18) -> None:
    """httpx's errors hold their request, whose URL is the link. The failure raised for one must not
    keep it as ``__cause__`` or ``__context__``, not even suppressed, nor anywhere in a formatted
    traceback."""
    import traceback

    ctx = _run(m18)
    meta = await _store(m18, ctx)
    link = await m18.client.issue_download_link(ctx, meta.id)
    secret = parse_qs(urlsplit(link.url).query)["secret"][0]
    for failure in ("raise_naming_the_url", 503):
        m18.next_answer.append(failure)
        with pytest.raises(SnapshotTransferFailed) as failed:
            await m18.client.fetch(link, len(ARCHIVE))
        raised = failed.value
        assert raised.__cause__ is None and raised.__context__ is None
        shown = "".join(traceback.format_exception(raised))
        assert secret not in shown and secret not in repr(raised.args)
    # The upload's failure too, with the PUT link's secret.
    m18.next_answer.append("raise_naming_the_url")
    with pytest.raises(SnapshotTransferFailed) as upload:
        await _store(m18, ctx)
    assert upload.value.__cause__ is None and upload.value.__context__ is None
    put_secret = _secrets(m18)[-1]
    assert put_secret not in "".join(traceback.format_exception(upload.value))


async def test_a_download_link_to_another_file_is_refused(m18: FakeM18) -> None:
    """The link must name exactly the file asked for: M18 answering with another file's link (of
    the same run, so every other check passes) is refused before anything is fetched. The
    restore's digest check would be a second guard; this is the first."""
    ctx = _run(m18)
    mine = await _store(m18, ctx)
    other = await _store(m18, ctx)
    inner = m18.internal.issue_download_link

    async def answer_for_the_other_file(request):  # type: ignore[no-untyped-def]
        return await inner(request.model_copy(update={"file_id": other.id}))

    m18.internal.issue_download_link = answer_for_the_other_file  # type: ignore[method-assign]
    m18.requests.clear()
    with pytest.raises(SnapshotTransferFailed):
        await m18.client.issue_download_link(ctx, mine.id)
    assert m18.requests == []
    # Control: M18 answering for the file asked for is accepted and fetched.
    m18.internal.issue_download_link = inner  # type: ignore[method-assign]
    link = await m18.client.issue_download_link(ctx, mine.id)
    assert await m18.client.fetch(link, len(ARCHIVE)) == ARCHIVE


async def test_a_link_that_does_not_parse_reaches_no_exception(m18: FakeM18) -> None:
    """``urlsplit`` refuses a malformed bracketed host with a ValueError naming the host. The
    refusal must carry no part of the URL, in its message or its chain."""
    import traceback

    ctx = _run(m18)
    meta = await _store(m18, ctx)
    good = await m18.client.issue_download_link(ctx, meta.id)
    secret = "planted-s3cr3t-0123456789abcdef"
    m18.requests.clear()
    for url in (
        f"https://[{secret}]/v1/files/{meta.id}/content?link=x&secret={secret}&sig=y",
        f"https://[{secret}/v1/files/{meta.id}/content?secret={secret}",
    ):
        with pytest.raises(SnapshotTransferFailed) as failed:
            await m18.client.fetch(good.model_copy(update={"url": url}), len(ARCHIVE))
        raised = failed.value
        assert raised.__cause__ is None and raised.__context__ is None
        assert secret not in "".join(traceback.format_exception(raised))
    assert m18.requests == []
