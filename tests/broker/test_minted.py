# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Minted credentials in ``start_box`` (P3-2e; design 6.3 way 2; ``oaf_runner.broker.minted``).

Over the real ``BoxService`` and ``DockerBackend`` on ``FakeDaemon``, with the kernel's
``FakeVault`` minting. The kernel's own name, ``test_minted_credential_expires_within_one_hour``,
runs ``M10RunnerSuite``'s method against :class:`tests.phase3_doubles.Phase3Harness`.
"""

import json
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from oaf_kernel.contracts.m10_runner import ConnectionRef, RouteBinding
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import M10RunnerSuite
from oaf_kernel.time import utcnow

from oaf_runner.broker.minted import minted_env, minted_file
from oaf_runner.broker.rules import secret_digests
from tests.boxes.doubles import RecordingBrokerControl, run_context, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.phase3_doubles import Minting, Packages, Phase3Harness, StubMinter, service_for

CONNECTION = "con_" + "1a" * 16
OTHER = "con_" + "2b" * 16


@pytest.fixture
async def minting() -> Minting:
    found = Minting()
    await found.start()
    return found


@pytest.fixture
async def harness(minting: Minting) -> AsyncIterator[Phase3Harness]:
    found = Phase3Harness(FakeDaemon(), minting, Packages())
    try:
        yield found
    finally:
        await found.boxes.aclose()
        await found.api.aclose()


def minted_spec(run_id: str, *connections: str, **kw: object):  # type: ignore[no-untyped-def]
    return spec(run_id=run_id, **kw).model_copy(  # type: ignore[arg-type]
        update={"minted": [ConnectionRef(connection_id=c, route=None) for c in connections]}
    )


async def test_minted_credential_expires_within_one_hour(harness: Phase3Harness) -> None:
    """M10's name: a token is at most an hour; M3's refusal is unchanged and leaves no box and no
    live token of that start; a failure after the mints revokes them; another start's live box
    keeps its own (oaf-kernel#168)."""
    await M10RunnerSuite.test_minted_credential_expires_within_one_hour(M10RunnerSuite(), harness)


async def test_the_minted_token_enters_the_box_only_as_its_tmpfs_file(
    harness: Phase3Harness,
) -> None:
    box = await harness.start_box_minting([CONNECTION])
    (token,) = [m for m in harness.minting.vault.minted if m.run_id == box.run_id]
    value = harness.minting.vault._open_minted(token).decode()
    container = harness.daemon.only_container()
    env = dict(e.split("=", 1) for e in container["Config"]["Env"])
    # The setting names the file; the value is in no setting, label or create body.
    assert env[minted_env(CONNECTION)] == f"/run/oaf/{minted_file(CONNECTION)}"
    # Every request the daemon got: the file's content travels on an exec's stdin only.
    assert value not in json.dumps([body for _m, _p, _q, body in harness.daemon.calls])
    (_cid, where, files) = harness.daemon.archives[0]
    written = {f.name: f for f in files}
    assert where == "/run/oaf"
    document = json.loads(written[minted_file(CONNECTION)].content)
    assert document["value"] == value
    assert written[minted_file(CONNECTION)].mode == 0o400
    assert written[minted_file(CONNECTION)].uid == 10001
    # Before spec.json, the box's signal that its files are all there.
    names = [f.name for f in files]
    assert names.index(minted_file(CONNECTION)) < names.index("spec.json")
    # The broker holds its digests (never the value), to keep it out of usage rows.
    broker: RecordingBrokerControl = harness.boxes.broker  # type: ignore[assignment]
    assert set(secret_digests(value)) <= set(broker.injected_digests[-1])


async def test_no_secret_file_travels_in_an_execs_environment_or_arguments(
    harness: Phase3Harness,
) -> None:
    """Review round 1: while an exec runs, another process of the box user can read its
    ``/proc/<pid>/environ`` and ``cmdline``. The minted token, the run token and every file they
    are written in reach the box on an exec's stdin, and in no exec's environment or arguments --
    neither raw nor in any encoding the writer could use."""
    import base64

    box = await harness.start_box_minting([CONNECTION])
    (token,) = [m for m in harness.minting.vault.minted if m.run_id == box.run_id]
    value = harness.minting.vault._open_minted(token).decode()
    run_token = spec(run_id=box.run_id).run_token.get_secret_value()
    files = {f.name: f.content for _c, _w, fs in harness.daemon.archives for f in fs}
    exposed = harness.daemon.exec_exposure()
    for secret in (value, run_token):
        assert secret not in exposed
        assert base64.b64encode(secret.encode()).decode()[:16] not in exposed
    for name in (minted_file(CONNECTION), "run_token"):
        content = files[name]
        assert base64.b64encode(content).decode()[:24] not in exposed, name
        # Delivered on stdin, the writer's one stream.
        assert any(content in stdin for stdin in harness.daemon.exec_stdin.values()), name


async def test_a_token_past_the_hour_is_refused_and_revoked() -> None:
    daemon = FakeDaemon()
    minter = StubMinter(expires_at=utcnow() + timedelta(hours=1, minutes=1))
    api, service = service_for(daemon, minter=minter)
    try:
        ctx = run_context()
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, minted_spec(str(ctx.actor.id), CONNECTION))
        assert refused.value.code == "box.start_failed"
        assert minter.revoked == [["mnt_planted_1"]]
        assert daemon.containers == {} and daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_an_expired_token_or_one_with_no_record_is_refused() -> None:
    for minter, revoked in (
        (StubMinter(expires_at=utcnow() - timedelta(seconds=1)), [["mnt_planted_1"]]),
        # Two connections: the first token is fine and revocable, the second has no record --
        # it cannot be revoked by itself, so the start fails and the first is revoked.
        (StubMinter(expires_at=utcnow() + timedelta(minutes=30), minted_id=None), []),
    ):
        daemon = FakeDaemon()
        api, service = service_for(daemon, minter=minter)
        try:
            ctx = run_context()
            with pytest.raises(ApiError) as refused:
                await service.start_box(ctx, minted_spec(str(ctx.actor.id), CONNECTION, OTHER))
            assert refused.value.code == "box.start_failed"
            assert minter.minted == [CONNECTION]  # stopped at the first bad token
            assert minter.revoked == revoked
            assert daemon.containers == {}
        finally:
            await service.aclose()
            await api.aclose()


async def test_an_oauth_connection_is_not_minted_in_phase_3(
    harness: Phase3Harness, minting: Minting
) -> None:
    """oaf-api#40: M3 refuses to mint for an OAuth connection (``vault.mint_not_supported``);
    start_box answers it unchanged and leaves nothing behind."""
    ctx = run_context(harness.tenant("A"))
    run_id = str(ctx.actor.id)
    await minting.plant(ctx.tenant_id, run_id, CONNECTION, mintable=False)
    with pytest.raises(ApiError) as m3:
        await minting.vault.mint_for_run(ctx, CONNECTION)  # M3's own answer, for comparison
    with pytest.raises(ApiError) as refused:
        await harness.boxes.start_box(ctx, minted_spec(run_id, CONNECTION))
    assert refused.value.code == "vault.mint_not_supported"
    assert (refused.value.code, refused.value.status) == (m3.value.code, m3.value.status)
    assert harness.daemon.containers == {} and harness.daemon.networks == {}


async def test_a_start_that_fails_after_minting_revokes_what_it_minted(minting: Minting) -> None:
    """The broker refusing the open (after the network exists) is a failure after the mint."""
    daemon = FakeDaemon()
    broker = RecordingBrokerControl(fail_open=ApiError("box.start_failed", status=503))
    api, service = service_for(daemon, minter=minting.vault, broker=broker)
    try:
        ctx = run_context(new_id("ten"))
        run_id = str(ctx.actor.id)
        await minting.plant(ctx.tenant_id, run_id, CONNECTION)
        with pytest.raises(ApiError):
            await service.start_box(ctx, minted_spec(run_id, CONNECTION))
        assert minting.revoked(run_id) == [True]
        assert daemon.containers == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_a_daemon_refusing_the_box_after_minting_revokes_what_was_minted(
    minting: Minting,
) -> None:
    daemon = FakeDaemon()
    daemon.fail_container_create = 500
    api, service = service_for(daemon, minter=minting.vault)
    try:
        ctx = run_context(new_id("ten"))
        run_id = str(ctx.actor.id)
        await minting.plant(ctx.tenant_id, run_id, CONNECTION)
        await minting.plant(ctx.tenant_id, run_id, OTHER)
        with pytest.raises(Exception):  # noqa: B017 - the daemon's refusal, as in phase 2
            await service.start_box(ctx, minted_spec(run_id, CONNECTION, OTHER))
        assert minting.revoked(run_id) == [True, True]
        assert daemon.containers == {} and daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_no_minter_refuses_a_minted_connection() -> None:
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    try:
        ctx = run_context()
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, minted_spec(str(ctx.actor.id), CONNECTION))
        assert refused.value.code == "box.start_failed"
        assert daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize(
    "update",
    [
        # A connection named two ways: brokered and minted (design 6.3: one way per connection).
        {
            "routes": [RouteBinding(route=f"{CONNECTION}.api", connection_id=CONNECTION)],
            "minted": [ConnectionRef(connection_id=CONNECTION, route=None)],
        },
        {
            "minted": [ConnectionRef(connection_id=CONNECTION, route=None)],
            "injected": [ConnectionRef(connection_id=CONNECTION, route=None)],
        },
        # A minted id that could not name a file in the box.
        {"minted": [ConnectionRef(connection_id="../run_token", route=None)]},
    ],
)
async def test_a_minted_connection_named_twice_or_badly_is_refused_before_minting(
    update: dict[str, object],
) -> None:
    daemon = FakeDaemon()
    minter = StubMinter(expires_at=utcnow() + timedelta(minutes=30))
    api, service = service_for(daemon, minter=minter)
    try:
        ctx = run_context()
        wanted = spec(run_id=str(ctx.actor.id)).model_copy(update=update)
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, wanted)
        assert refused.value.code == "box.start_failed"
        assert minter.minted == [] and daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_a_box_starts_over_a_stream_that_cannot_half_close(minting: Minting) -> None:
    """Review round 2: over an HTTPS daemon the exec's stdin cannot be half-closed
    (``can_write_eof()`` is False), so a writer waiting for end of file would hang every start.
    Each file is read to its exact length, and the start completes."""
    from oaf_runner.backends.docker_api import DockerApi

    daemon = FakeDaemon(stdin_can_eof=False)
    packages = Packages()
    api, service = service_for(daemon, minter=minting.vault, packages=packages)
    await api.aclose()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport(), stdin_timeout_s=2)
    service.backend._api = api  # type: ignore[attr-defined]
    try:
        from oaf_kernel.contracts.m09_orchestrator import PackagePin

        pin = PackagePin(
            package="acme.tools", version="1.0.0", identity_digest="sha256:" + "9e" * 32
        )
        packages.plant(pin)
        ctx = run_context(new_id("ten"))
        run_id = str(ctx.actor.id)
        packages.pin_run(run_id, [pin])
        await minting.plant(ctx.tenant_id, run_id, CONNECTION)
        wanted = minted_spec(run_id, CONNECTION).model_copy(update={"packages": [pin]})
        box = await service.start_box(ctx, wanted)
        assert box.status == "running"
        written = {f.name for _c, _w, files in daemon.archives for f in files}
        assert {minted_file(CONNECTION), "run_token", "spec.json", "trust.json"} <= written
    finally:
        await service.aclose()
        await api.aclose()
