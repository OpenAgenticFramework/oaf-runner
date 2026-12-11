# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``running_images``: what each service of the runner's own compose project runs, by digest, and
whether the release's box and engine images are on the host (oaf-api#83).

The daemon here is a handful of planted answers behind ``httpx.MockTransport``: the runner's own
container, the project's containers, another project's, and the host's images.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from oaf_kernel.contracts.m10_runner import RunningImagesQuery, RunningService
from oaf_kernel.errors import ApiError

from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.running_images import RunningImagesReader, own_container_ids

PROJECT = "install-a"
OWN_ID = "0" * 64


def _digest(c: str) -> str:
    return "sha256:" + c * 64


API_IMAGE_ID = _digest("1")
API_PIN = _digest("a")
RUNNER_IMAGE_ID = _digest("2")
RUNNER_PIN = _digest("b")
LOCAL_BUILD_ID = _digest("3")
BOX_PIN = _digest("c")
BOX_IMAGE_ID = _digest("4")


class Daemon:
    def __init__(self) -> None:
        self.containers: list[dict[str, Any]] = []
        self.images: dict[str, list[str]] = {
            API_IMAGE_ID: [f"ghcr.io/x/oaf-api@{API_PIN}"],
            RUNNER_IMAGE_ID: [f"ghcr.io/x/oaf-runner@{RUNNER_PIN}"],
            LOCAL_BUILD_ID: [],
            BOX_IMAGE_ID: [f"ghcr.io/x/oaf-box@{BOX_PIN}"],
        }
        self.own_labels: dict[str, str] | None = {
            "com.docker.compose.project": PROJECT,
            "com.docker.compose.service": "runner",
        }
        self.fail: int | None = None
        self.unreachable = False
        self.inspected: list[str] = []

    def plant(
        self, service: str, image_id: str, *, project: str = PROJECT, state: str = "running"
    ) -> None:
        self.containers.append(
            {
                "Id": f"{len(self.containers):064x}",
                "Names": [f"/{project}-{service}-1"],
                "Image": "whatever-the-compose-file-said",
                "ImageID": image_id,
                "State": state,
                "Labels": {
                    "com.docker.compose.project": project,
                    "com.docker.compose.service": service,
                },
            }
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.unreachable:
            raise httpx.ConnectError("no daemon")
        if self.fail is not None:
            return httpx.Response(self.fail)
        path = request.url.path.removeprefix("/v1.44")
        if (
            path.startswith("/containers/")
            and path.endswith("/json")
            and path != "/containers/json"
        ):
            ref = path.removeprefix("/containers/").removesuffix("/json")
            self.inspected.append(ref)
            if ref not in (OWN_ID, OWN_ID[:12]) or self.own_labels is None:
                return httpx.Response(404)
            return httpx.Response(200, json={"Id": OWN_ID, "Config": {"Labels": self.own_labels}})
        if path == "/containers/json":
            wanted = json.loads(request.url.params["filters"])["label"]
            found = [
                c
                for c in self.containers
                if all(want in {f"{k}={v}" for k, v in c["Labels"].items()} for want in wanted)
            ]
            return httpx.Response(200, json=found)
        if path.startswith("/images/") and path.endswith("/json") and path != "/images/json":
            ref = path.removeprefix("/images/").removesuffix("/json")
            if ref not in self.images:
                return httpx.Response(404)
            return httpx.Response(200, json={"Id": ref, "RepoDigests": self.images[ref]})
        if path == "/images/json":
            return httpx.Response(
                200, json=[{"Id": i, "RepoDigests": d} for i, d in self.images.items()]
            )
        return httpx.Response(404)


def _reader(daemon: Daemon, own: Callable[[], list[str]] = lambda: [OWN_ID]) -> RunningImagesReader:
    api = DockerApi("unix:///var/run/docker.sock", transport=httpx.MockTransport(daemon.handler))
    return RunningImagesReader(api, own_ids=own)


async def test_each_running_service_of_the_own_project_is_reported_by_digest() -> None:
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)
    daemon.plant("api-internal", API_IMAGE_ID)
    daemon.plant("runner", RUNNER_IMAGE_ID)
    daemon.plant("ui", LOCAL_BUILD_ID)

    answer = await _reader(daemon).read(RunningImagesQuery())

    assert answer.services == [
        RunningService(service="api", digests=sorted([API_PIN, API_IMAGE_ID])),
        RunningService(service="api-internal", digests=sorted([API_PIN, API_IMAGE_ID])),
        RunningService(service="runner", digests=sorted([RUNNER_PIN, RUNNER_IMAGE_ID])),
        # An image built by hand has no registry digest: its image id is what it runs.
        RunningService(service="ui", digests=[LOCAL_BUILD_ID]),
    ]
    assert answer.images == []


async def test_a_container_whose_image_has_no_digest_is_listed_with_none() -> None:
    """Left out, the list would be silently incomplete; listed with no digest, the api reads it as
    not matching."""
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)
    daemon.plant("ui", "not-a-digest")

    answer = await _reader(daemon).read(RunningImagesQuery())

    assert RunningService(service="ui", digests=[]) in answer.services
    assert [s.service for s in answer.services] == ["api", "ui"]


async def test_only_running_containers_of_the_runners_own_project_count() -> None:
    """The project comes from the runner's own container's label, so a container of another
    install whose name looks like ours is left out, and a one-shot service that exited is not
    running anything."""
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)
    daemon.plant("api", LOCAL_BUILD_ID, project="install-b")
    daemon.plant("migrate-api", API_IMAGE_ID, state="exited")

    answer = await _reader(daemon).read(RunningImagesQuery())

    assert [s.service for s in answer.services] == ["api"]
    assert LOCAL_BUILD_ID not in answer.services[0].digests


async def test_a_scaled_service_has_one_entry_per_container() -> None:
    daemon = Daemon()
    daemon.plant("worker", API_IMAGE_ID)
    daemon.plant("worker", LOCAL_BUILD_ID)

    answer = await _reader(daemon).read(RunningImagesQuery())

    assert sorted(s.digests[0] for s in answer.services if s.service == "worker") == sorted(
        [min(API_PIN, API_IMAGE_ID), LOCAL_BUILD_ID]
    )
    assert len(answer.services) == 2


async def test_host_images_are_answered_for_each_asked_digest_in_order() -> None:
    daemon = Daemon()
    missing = _digest("d")

    answer = await _reader(daemon).read(
        RunningImagesQuery(images=[BOX_PIN, missing, BOX_IMAGE_ID, BOX_PIN])
    )

    assert [(i.digest, i.present) for i in answer.images] == [
        (BOX_PIN, True),
        (missing, False),
        (BOX_IMAGE_ID, True),
    ]


async def test_the_answer_carries_service_names_and_digests_only() -> None:
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)

    dumped = (await _reader(daemon).read(RunningImagesQuery(images=[BOX_PIN]))).model_dump_json()

    for leaked in ("ghcr.io", PROJECT, "whatever-the-compose-file-said", f"{0:064x}", "/"):
        assert leaked not in dumped


async def test_the_hostname_finds_the_own_container_when_mountinfo_does_not() -> None:
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)

    answer = await _reader(daemon, lambda: ["f" * 64, OWN_ID[:12]]).read(RunningImagesQuery())

    assert [s.service for s in answer.services] == ["api"]
    assert daemon.inspected[:2] == ["f" * 64, OWN_ID[:12]]


@pytest.mark.parametrize("case", ["no_container", "no_label", "unreachable", "daemon_error"])
async def test_a_runner_that_cannot_tell_answers_unavailable_not_an_empty_list(case: str) -> None:
    daemon = Daemon()
    daemon.plant("api", API_IMAGE_ID)
    own: Callable[[], list[str]] = lambda: [OWN_ID]  # noqa: E731
    if case == "no_container":
        own = list
    elif case == "no_label":
        daemon.own_labels = {}
    elif case == "unreachable":
        daemon.unreachable = True
    else:
        daemon.fail = 500

    with pytest.raises(ApiError) as raised:
        await _reader(daemon, own).read(RunningImagesQuery(images=[BOX_PIN]))

    assert (raised.value.code, raised.value.status) == ("platform.unavailable", 503)


def test_own_container_ids_come_from_mountinfo_then_the_hostname(tmp_path: Path) -> None:
    mountinfo = tmp_path / "mountinfo"
    long_id = "ab" * 32
    mountinfo.write_text(
        "1 2 0:1 / / rw - overlay overlay rw\n"
        f"3 1 8:1 /var/lib/docker/containers/{long_id}/hostname /etc/hostname rw - ext4 /dev rw\n"
        f"4 1 8:1 /var/lib/docker/containers/{long_id}/hosts /etc/hosts rw - ext4 /dev rw\n"
    )
    assert own_container_ids(mountinfo, hostname="abababababab") == [long_id, "abababababab"]
    assert own_container_ids(tmp_path / "absent", hostname="0123456789ab") == ["0123456789ab"]
    # A hostname that cannot be a container id is not asked about.
    assert own_container_ids(tmp_path / "absent", hostname="runner.local") == []
