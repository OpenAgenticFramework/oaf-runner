"""An engine box is admitted by its run's own release generation (M10 *Amendments (2026-12-09,
OpenAgenticFramework#34)*, ruling U6-11).

The release list (``OAF_ALLOWED_BOX_IMAGES``) still decides an engine box of a run with no
generation, which is every run an orchestrator from before the generation records, and every
workflow and diagnostic box.
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ReleaseGeneration
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, RunPins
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

OLD_IMAGE = "ghcr.io/openagenticframework/oaf-box@sha256:" + "01" * 32
OTHER_IMAGE = "ghcr.io/openagenticframework/oaf-box@sha256:" + "02" * 32
GEN_OLD = "sha256:" + "a" * 64
GEN_NEW = "sha256:" + "b" * 64


def _generation(generation: str, image: str) -> ReleaseGeneration:
    return ReleaseGeneration(
        generation=generation,
        engine_descriptors=(
            EngineDescriptor(engine_id="minimal", version="0.4.0", image_digest=image),
        ),
        platform_packages=(),
        recorded_at=datetime(2026, 12, 9, tzinfo=UTC),
    )


class Pins:
    def __init__(self) -> None:
        self.by_run: dict[str, RunPins] = {}

    def plant(self, run_id: str, generation: str | None, image_versions: dict[str, str]) -> None:
        self.by_run[run_id] = RunPins(
            definition=DefinitionRef(kind="agent", id="agt_" + "1" * 32, version=1),
            packages=[],
            image_versions=image_versions,
            expression_language_version=None,
            release_generation=generation,
        )

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        return self.by_run[run_id]


class Generations:
    def __init__(self, *stored: ReleaseGeneration) -> None:
        self.stored = {g.generation: g for g in stored}
        self.asked: list[str] = []

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration:
        self.asked.append(generation)
        if generation not in self.stored:
            raise ApiError("platform.internal", status=500)
        return self.stored[generation]


@pytest.fixture
async def boxes() -> AsyncIterator[tuple[BoxService, Pins, Generations]]:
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
    generations = Generations(_generation(GEN_OLD, OLD_IMAGE), _generation(GEN_NEW, OTHER_IMAGE))
    # The release list is the new release's: AGENT_IMAGE and OTHER_IMAGE, never OLD_IMAGE.
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={AGENT_IMAGE, OTHER_IMAGE},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=RecordingBrokerControl(),
        run_pins=pins,
        generations=generations,
    )
    try:
        yield service, pins, generations
    finally:
        await service.aclose()
        await api.aclose()


async def test_start_box_admits_an_image_the_runs_generation_names_when_the_release_list_does_not(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    service, pins, generations = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OLD_IMAGE})

    box = await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))

    assert box.run_id == run_id
    assert generations.asked == [GEN_OLD]


async def test_start_box_refuses_an_engine_image_the_runs_generation_does_not_name(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    # OTHER_IMAGE is in another stored generation and in the release list; neither admits it.
    service, pins, _ = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": OTHER_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OTHER_IMAGE))
    assert refused.value.code == "box.image_not_allowed"


async def test_an_image_the_pins_do_not_record_for_the_box_is_refused_even_if_the_generation_has_it(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    service, pins, _ = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))
    assert refused.value.code == "box.image_not_allowed"


async def test_a_run_with_no_generation_keeps_the_release_list(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    # What every run looks like while the api records no generation: today's rule, unchanged.
    service, pins, generations = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, None, {})

    box = await service.start_box(ctx, spec(run_id=run_id, image=AGENT_IMAGE))
    assert box.run_id == run_id
    assert generations.asked == []


async def test_a_run_with_no_generation_is_refused_an_image_only_an_old_generation_names(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    service, pins, _ = boxes
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, None, {"minimal@0.4.0": OLD_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=OLD_IMAGE))
    assert refused.value.code == "box.image_not_allowed"


async def test_a_run_with_a_generation_and_no_reader_is_refused(
    boxes: tuple[BoxService, Pins, Generations],
) -> None:
    service, pins, _ = boxes
    service.generations = None
    ctx = run_context()
    run_id = str(ctx.actor.id)
    pins.plant(run_id, GEN_OLD, {"minimal@0.4.0": AGENT_IMAGE})

    with pytest.raises(ApiError) as refused:
        await service.start_box(ctx, spec(run_id=run_id, image=AGENT_IMAGE))
    assert refused.value.code == "box.image_not_allowed"
