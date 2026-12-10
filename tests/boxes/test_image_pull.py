# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An admitted image the host does not hold is pulled by its digest before anything exists.

The ``pull-*`` one-shots pull only the current release's images, and the daemon does not pull on
create. An agent version frozen against an older release generation still names that generation's
engine image, so a pruned cache or a restore onto a new host left it unable to start until it was
migrated. ``start_box`` now pulls exactly the digest the run's generation admitted, and a host
that cannot fetch it refuses with ``box.start_failed`` naming the image (``image_unavailable``),
never a box that starts and exits.
"""

import logging
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.errors import ApiError

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService
from oaf_runner.boxes.store import BoxStore
from tests.boxes.doubles import (
    AGENT_IMAGE,
    TEST_INSTALL,
    RecordingBrokerControl,
    StubBrokerTokens,
    run_context,
    spec,
)
from tests.boxes.fake_daemon import FakeDaemon
from tests.boxes.test_box_service import MAXIMUM
from tests.boxes.test_generation_images import (
    GEN_NEW,
    GEN_OLD,
    OLD_IMAGE,
    OTHER_IMAGE,
    Generations,
    Pins,
    _generation,
)

Boxes = tuple[BoxService, Pins, FakeDaemon, DockerApi]


@pytest.fixture
async def boxes() -> AsyncIterator[Boxes]:
    daemon = FakeDaemon()
    api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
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
    pins = Pins()
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE, OTHER_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
        run_pins=pins,
        generations=Generations(_generation(GEN_OLD, OLD_IMAGE), _generation(GEN_NEW, OTHER_IMAGE)),
    )
    try:
        yield service, pins, daemon, api
    finally:
        await service.aclose()
        await api.aclose()


def _pulls(daemon: FakeDaemon) -> list[str]:
    return [
        f"{query['fromImage'][0]}@{query['tag'][0]}"
        for method, path, query, _ in daemon.calls
        if method == "POST" and path == "/images/create"
    ]


def _creates(daemon: FakeDaemon) -> int:
    return sum(1 for method, path, _, _ in daemon.calls if path == "/containers/create")


async def test_an_old_generations_engine_the_host_lost_is_pulled_by_its_digest_and_starts(
    boxes: Boxes, caplog: pytest.LogCaptureFixture
) -> None:
    service, pins, daemon, _ = boxes
    daemon.missing_images = {OLD_IMAGE}
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OLD_IMAGE})

    box = await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))

    assert box.run_id == run_id
    # That digest, as repository plus digest: never a tag.
    assert _pulls(daemon) == [OLD_IMAGE]
    repository, digest = OLD_IMAGE.split("@")
    (query,) = [q for m, p, q, _ in daemon.calls if p == "/images/create"]
    assert query == {"fromImage": [repository], "tag": [digest]}
    assert OLD_IMAGE not in daemon.missing_images
    assert _creates(daemon) == 1
    # Logged where the runner's operator sees it: the runner logs at warning.
    pulled = [r for r in caplog.records if r.levelno >= logging.WARNING and OLD_IMAGE in r.message]
    assert [r.message.split(OLD_IMAGE)[0] for r in pulled] == ["box image ", "pulled box image "]


async def test_an_image_the_host_holds_is_not_pulled(boxes: Boxes) -> None:
    service, pins, daemon, _ = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OLD_IMAGE})

    await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))

    assert _pulls(daemon) == []
    assert ("GET", f"/images/{OLD_IMAGE}/json") in [(m, p) for m, p, _, _ in daemon.calls]


async def test_a_pull_the_registry_refuses_fails_the_start_naming_the_image(
    boxes: Boxes, caplog: pytest.LogCaptureFixture
) -> None:
    service, pins, daemon, _ = boxes
    daemon.missing_images = {OLD_IMAGE}
    daemon.pull_error = True
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OLD_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))

    assert any(r.levelno == logging.ERROR and OLD_IMAGE in r.message for r in caplog.records), (
        "a failed pull is logged with the image"
    )
    assert refused.value.code == "box.start_failed"
    assert refused.value.details == {"reason": "image_unavailable", "image": OLD_IMAGE}
    # Refused before anything exists: no network, no container.
    assert _creates(daemon) == 0
    assert not any(p == "/networks/create" for _, p, _, _ in daemon.calls)


async def test_a_pull_past_its_time_fails_the_start_naming_the_image(
    boxes: Boxes, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, pins, daemon, api = boxes
    daemon.missing_images = {OLD_IMAGE}

    async def too_slow(ref: str, timeout_s: float) -> None:
        raise TimeoutError

    monkeypatch.setattr(api, "pull_image", too_slow)
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OLD_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))

    assert refused.value.details == {"reason": "image_unavailable", "image": OLD_IMAGE}
    assert _creates(daemon) == 0


async def test_an_image_that_is_not_admitted_is_never_pulled(boxes: Boxes) -> None:
    # OTHER_IMAGE is in the release list and another generation, but not this run's.
    service, pins, daemon, _ = boxes
    daemon.missing_images = {OTHER_IMAGE}
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OTHER_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OTHER_IMAGE))

    assert refused.value.code == "box.image_not_allowed"
    assert _pulls(daemon) == []
    assert not any(p.startswith("/images/") for _, p, _, _ in daemon.calls)
