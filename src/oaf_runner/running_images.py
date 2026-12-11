# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerHealth.running_images``: what each service of this install runs, by image digest, and
whether given images are on the host (platform health, versions; oaf-api#83).

The release pins say what an install was generated from, not what runs: an image swapped by hand
runs something else. The runner holds the container engine socket, so it can read what runs for
every piece at once, and oaf-api compares that with each pin.

**The install is the runner's own compose project**, read from the
``com.docker.compose.project`` label of the runner's own container, never from a name pattern: a
host can run several installs, and a name that looks like ours proves nothing. The runner finds its
own container by the 64-hex id the engine mounts into it (``/proc/self/mountinfo``), then by its
hostname when that is a container id. With no own container, or no project label on it, nothing
about the install is known and the answer is 503 ``platform.unavailable``, never an empty list.

**Only service names and digests leave.** Per running container (a scaled service has one entry
per container): its compose service name, and every digest its image is known by, the registry
digests it was pulled by and its image id. An image built by hand has no registry digest, so its
image id stands for it; a container whose image the engine names by no digest at all is listed
with an empty list, never left out. For each digest asked about: whether the host holds an image
by it. Container names and ids, repositories and the project are never in the answer.
"""

import logging
import re
import socket
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

import httpx
from oaf_kernel.contracts.m10_runner import (
    HostImage,
    RunningImages,
    RunningImagesQuery,
    RunningService,
)
from oaf_kernel.errors import ApiError

from oaf_runner.backends.docker_api import DockerApi, DockerError, NotFound
from oaf_runner.settings import COMPOSE_PROJECT_LABEL

__all__ = ["COMPOSE_SERVICE_LABEL", "RunningImagesReader", "own_container_ids"]

logger = logging.getLogger(__name__)

COMPOSE_SERVICE_LABEL = "com.docker.compose.service"
_MOUNTED_ID = re.compile(r"/containers/([0-9a-f]{64})/")
_CONTAINER_ID = re.compile(r"^[0-9a-f]{12,64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def own_container_ids(
    mountinfo: Path = Path("/proc/self/mountinfo"), hostname: str | None = None
) -> list[str]:
    """The ids this process's own container may have, most certain first: each 64-hex id under a
    ``/containers/`` path the engine mounted in (its ``hostname``, ``hosts`` and ``resolv.conf``),
    then the hostname when it has the shape of a container id (the engine's default)."""
    found: list[str] = []
    try:
        found.extend(_MOUNTED_ID.findall(mountinfo.read_text()))
    except OSError:
        pass
    name = socket.gethostname() if hostname is None else hostname
    if _CONTAINER_ID.match(name):
        found.append(name)
    return list(dict.fromkeys(found))


def _digests_of(image: dict[str, Any]) -> list[str]:
    """Every digest ``image`` is known by: the registry digests it was pulled by, and its id."""
    known = [str(d).rpartition("@")[2] for d in image.get("RepoDigests") or ()]
    known.append(str(image.get("Id", "")))
    return sorted({d for d in known if _DIGEST.match(d)})


class RunningImagesReader:
    """The answer to ``running_images`` from the engine the runner holds."""

    def __init__(
        self, api: DockerApi, *, own_ids: Callable[[], Iterable[str]] = own_container_ids
    ) -> None:
        self._api = api
        self._own_ids = own_ids
        self._project: str | None = None

    async def read(self, query: RunningImagesQuery) -> RunningImages:
        try:
            return await self._read(query)
        except (DockerError, httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            failure = type(exc).__name__
        # Outside the handler, so nothing is chained into the answer; the log names the type only.
        logger.error("running images not read: %s", failure)
        raise ApiError("platform.unavailable", status=503)

    async def _read(self, query: RunningImagesQuery) -> RunningImages:
        project = await self._own_project()
        containers = await self._api.list_containers(f"{COMPOSE_PROJECT_LABEL}={project}")
        images: dict[str, list[str]] = {}
        services: list[RunningService] = []
        for container in containers:
            if container.get("State") != "running":
                continue
            labels = container.get("Labels") or {}
            if labels.get(COMPOSE_PROJECT_LABEL) != project:
                continue  # the daemon filtered on it; this holds even if a daemon did not
            image_id = str(container["ImageID"])
            if image_id not in images:
                images[image_id] = _digests_of(await self._inspect_image(image_id))
            # An image the engine names by no digest is still listed, with none: leaving it out
            # would make the list silently incomplete, and the api reads none as no match.
            services.append(
                RunningService(service=str(labels[COMPOSE_SERVICE_LABEL]), digests=images[image_id])
            )
        services.sort(key=lambda s: (s.service, s.digests))
        return RunningImages(services=services, images=await self._on_host(query.images))

    async def _own_project(self) -> str:
        if self._project is not None:
            return self._project
        for candidate in self._own_ids():
            try:
                found = await self._api.inspect_container(candidate)
            except NotFound:
                continue
            labels = (found.get("Config") or {}).get("Labels") or {}
            project = labels.get(COMPOSE_PROJECT_LABEL)
            if isinstance(project, str) and project:
                self._project = project
                return project
            break  # our own container, with no project: not a compose install
        raise ValueError("the runner's own compose project is not known")

    async def _inspect_image(self, image_id: str) -> dict[str, Any]:
        try:
            return dict(await self._api.inspect_image(image_id))
        except NotFound:
            # Removed since the container started (the container keeps running): its id is all
            # that is known.
            return {"Id": image_id}

    async def _on_host(self, asked: Sequence[str]) -> list[HostImage]:
        if not asked:
            return []
        held: set[str] = set()
        for image in await self._api.list_images():
            held.update(_digests_of(image))
        return [HostImage(digest=d, present=d in held) for d in dict.fromkeys(asked)]
