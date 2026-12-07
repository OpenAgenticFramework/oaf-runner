# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Way 3, "enters the box" (contract M10 section 2 *Credential order*; M03 ``injection_for_run``;
oaf-runner#4, oaf-kernel#150), over the real ``DockerBackend`` and a planted daemon.

What is pinned: only the connections ``BoxSpec.injected`` names are asked for, under the run's own
credential and never for a remote runner; M3's refusal (``vault.not_injectable`` and the rest) is
answered before anything exists; and the planted secret reaches the box's ``/run/oaf`` tmpfs file
and **nowhere else** the runner writes -- not the container's create body (``Env``, labels,
command), not another file, not the broker's open call, not the record, not a log line.
"""

import base64
import json
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m10_runner import ConnectionRef, Limits, RouteBinding
from oaf_kernel.errors import ApiError

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from oaf_runner.broker.rules import secret_digests
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
SECRET = "inj-PLANTED-secret-3c9e1a"
CONNECTION = "con_" + "3" * 32
OTHER = "con_" + "4" * 32
ROUTED = "con_" + "5" * 32


@dataclass
class StubInjections:
    """M3's ``injection_for_run``: records every ask; refuses with ``refuse`` when set."""

    calls: list[tuple[TenantContext, str, bool]] = field(default_factory=list)
    refuse: tuple[str, int] | None = None
    fail: Exception | None = None

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue:
        self.calls.append((ctx, connection_id, on_remote_runner))
        if self.fail is not None:
            raise self.fail
        if self.refuse is not None:
            raise ApiError(self.refuse[0], status=self.refuse[1])
        return SecretValue(
            kind="key_value", fields={"token": f"{SECRET}-{connection_id[-4:]}", "user": "bot"}
        )


@dataclass
class World:
    daemon: FakeDaemon
    api: DockerApi
    service: BoxService
    injections: StubInjections
    broker: RecordingBrokerControl
    tokens: StubBrokerTokens


def _service(daemon: FakeDaemon, api: DockerApi, **kw: object) -> BoxService:
    backend = DockerBackend(
        api,
        subnet_pool="172.30.0.0/16",
        subnet_prefix=28,
        broker_container="broker",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user="10001:10001",
        pids_limit=256,
        install_id=TEST_INSTALL,
    )
    return BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
        **kw,  # type: ignore[arg-type]
    )


@pytest.fixture
async def w() -> AsyncIterator[World]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    injections = StubInjections()
    service = _service(daemon, api, injections=injections)
    try:
        yield World(
            daemon,
            api,
            service,
            injections,
            service.broker,  # type: ignore[arg-type]
            service.tokens,  # type: ignore[arg-type]
        )
    finally:
        await service.aclose()
        await api.aclose()


def _injected_spec(run_id: str, *refs: ConnectionRef, **over: object) -> object:
    base = spec(
        run_id=run_id, routes=[RouteBinding(route=f"{ROUTED}.github_api", connection_id=ROUTED)]
    )
    return base.model_copy(update={"injected": list(refs), **over})


def _forms(secret: str) -> list[str]:
    """The secret and the reversible forms a leak would take on the wire."""
    return [secret, base64.b64encode(secret.encode()).decode(), json.dumps(secret)]


async def test_the_secret_is_written_only_to_its_tmpfs_file(
    w: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box_spec = _injected_spec(run_id, ConnectionRef(connection_id=CONNECTION, route=None))

    box = await w.service.start_box(ctx, box_spec)  # type: ignore[arg-type]

    # Asked once, under the run's own credential, for a local box.
    assert w.injections.calls == [(ctx, CONNECTION, False)]
    secret = f"{SECRET}-{CONNECTION[-4:]}"
    # The tmpfs file: 0400, the box user's, the value whole, before spec.json.
    ((_, directory, files),) = w.daemon.archives
    assert directory == "/run/oaf"
    names = [f.name for f in files]
    assert names == ["run_token", "fencing", f"injected.{CONNECTION}.json", "spec.json"]
    written = {f.name: f for f in files}[f"injected.{CONNECTION}.json"]
    assert (written.mode, written.uid) == (0o400, 10001)
    assert json.loads(written.content) == {
        "kind": "key_value",
        "fields": {"token": secret, "user": "bot"},
    }
    # Nowhere else. The exec writer's chunks carry the file's own base64 (as the run token's do);
    # every other request the runner made to the daemon is scanned whole.
    file_b64 = base64.b64encode(written.content).decode()
    for method, path, _query, body in w.daemon.calls:
        text = json.dumps(body) if body is not None else ""
        if path.endswith("/exec") and file_b64 in text:
            continue
        for form in _forms(secret):
            assert form not in text, (method, path)
    for name, content in ((f.name, f.content) for f in files):
        if name != f"injected.{CONNECTION}.json":
            assert secret.encode() not in content, name
    container = w.daemon.only_container()
    assert secret not in json.dumps(container)
    assert secret not in repr(w.broker.calls) and secret not in repr(w.service.store)
    assert secret not in repr(box)
    log = "\n".join(r.getMessage() for r in caplog.records)
    assert secret not in log
    # The broker got digests of it (to keep it out of usage rows), never the value.
    (digests,) = w.broker.injected_digests
    assert set(secret_digests(secret)) <= set(digests)
    assert set(secret_digests("bot")) <= set(digests), "every field of the secret"
    # And the backend no longer holds it once the start returned.
    assert w.service.backend._staged == {}  # type: ignore[attr-defined]


async def test_only_the_connections_injected_names_are_asked_for(w: World) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    box_spec = _injected_spec(
        run_id,
        ConnectionRef(connection_id=CONNECTION, route=None),
        ConnectionRef(connection_id=OTHER, route=None),
        ConnectionRef(connection_id=CONNECTION, route="again"),  # one ask per connection
    )

    await w.service.start_box(ctx, box_spec)  # type: ignore[arg-type]

    # The routed connection is brokered: it is never asked for and never enters the box.
    assert [c[1] for c in w.injections.calls] == [CONNECTION, OTHER]
    assert all(c[2] is False for c in w.injections.calls)
    names = {f.name for f in w.daemon.archives[-1][2]}
    assert f"injected.{ROUTED}.json" not in names
    assert {f"injected.{CONNECTION}.json", f"injected.{OTHER}.json"} <= names


async def test_a_box_with_nothing_injected_asks_m3_nothing(w: World) -> None:
    ctx = run_context()
    await w.service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
    assert w.injections.calls == []
    assert {f.name for f in w.daemon.archives[-1][2]} == {"run_token", "fencing", "spec.json"}


@pytest.mark.parametrize(
    ("refusal", "status"),
    [
        ("vault.not_injectable", 409),
        ("vault.not_bound_to_run", 403),
        ("vault.no_injection_on_remote_runner", 409),
    ],
)
async def test_m3s_refusal_is_answered_before_anything_exists(
    w: World, refusal: str, status: int
) -> None:
    ctx = run_context()
    w.injections.refuse = (refusal, status)

    with pytest.raises(ApiError) as refused:
        await w.service.start_box(
            ctx,
            _injected_spec(str(ctx.actor.id), ConnectionRef(connection_id=CONNECTION, route=None)),  # type: ignore[arg-type]
        )

    assert (refused.value.code, refused.value.status) == (refusal, status)
    assert w.daemon.networks == {} and w.daemon.containers == {}
    assert w.tokens.calls == [] and w.broker.calls == []


async def test_a_vault_that_fails_is_box_start_failed_and_leaves_nothing(w: World) -> None:
    ctx = run_context()
    for failure in (ApiError("vault.unavailable", status=503), ConnectionError("lost")):
        w.injections.fail = failure
        with pytest.raises(ApiError) as refused:
            await w.service.start_box(
                ctx,
                _injected_spec(
                    str(ctx.actor.id), ConnectionRef(connection_id=CONNECTION, route=None)
                ),  # type: ignore[arg-type]
            )
        assert refused.value.code == "box.start_failed"
    assert w.daemon.networks == {} and w.daemon.containers == {} and w.tokens.calls == []


async def test_a_remote_target_is_refused_before_m3_is_asked(w: World) -> None:
    """ADR 0017 point 12: never into a box on a remote runner. The spec is refused by M10 itself,
    and M3 -- which would refuse it too -- is never asked."""
    ctx = run_context()
    for over in ({"runner_labels": ["gpu"]}, {"runner_group_id": "rgp_" + "1" * 32}):
        box_spec = _injected_spec(
            str(ctx.actor.id), ConnectionRef(connection_id=CONNECTION, route=None), **over
        )
        with pytest.raises(ApiError) as refused:
            await w.service.start_box(ctx, box_spec)  # type: ignore[arg-type]
        assert refused.value.code == "box.injection_refused_remote"
    assert w.injections.calls == [] and w.daemon.networks == {}


async def test_without_injection_or_with_a_malformed_id_the_spec_is_refused(w: World) -> None:
    ctx = run_context()
    run_id = str(ctx.actor.id)
    for bad in ("../run_token", "con_..", "CON_" + "3" * 32, "con_" + "3" * 31 + "/"):
        with pytest.raises(ApiError) as refused:
            await w.service.start_box(
                ctx, _injected_spec(run_id, ConnectionRef(connection_id=bad, route=None))
            )  # type: ignore[arg-type]
        assert refused.value.code == "box.start_failed", bad
    assert w.injections.calls == []

    plain = _service(w.daemon, w.api)  # built without M3's injection_for_run
    try:
        with pytest.raises(ApiError) as refused:
            await plain.start_box(
                ctx, _injected_spec(run_id, ConnectionRef(connection_id=CONNECTION, route=None))
            )  # type: ignore[arg-type]
        assert refused.value.code == "box.start_failed"
    finally:
        await plain.aclose()
    assert w.daemon.networks == {}


async def test_a_start_that_fails_after_the_fetch_drops_the_secrets(w: World) -> None:
    ctx = run_context()
    w.daemon.fail_container_start = 500

    with pytest.raises(DockerError):
        await w.service.start_box(
            ctx,
            _injected_spec(str(ctx.actor.id), ConnectionRef(connection_id=CONNECTION, route=None)),  # type: ignore[arg-type]
        )

    assert w.service.backend._staged == {}  # type: ignore[attr-defined]
    assert w.daemon.archives == [], "no file was written to a box that never started"


async def test_a_diagnostic_box_never_takes_an_injected_connection(w: World) -> None:
    """oaf-runner#58: M9's diagnostic box makes its calls through the broker and holds no secret,
    so a diagnostic spec naming an injected connection is refused before M3 is asked -- even on a
    service that could inject one."""
    ctx = run_context()
    asked = _injected_spec(
        str(ctx.actor.id),
        ConnectionRef(connection_id=CONNECTION, route=None),
        kind="diagnostic",
        engine_spec=None,
    )

    with pytest.raises(ApiError) as refused:
        await w.service.start_box(ctx, asked)  # type: ignore[arg-type]

    assert refused.value.code == "box.start_failed"
    assert w.injections.calls == []
    assert w.daemon.networks == {} and w.daemon.containers == {} and w.tokens.calls == []
