# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The workflow box on Docker: two containers, one scratch volume (P4-4d; ADR 0004 points 2-3, 5).

A ``kind="workflow"`` box is started from the one workflow image as **two containers** that share
one scratch volume at ``/scratch``:

* the **executor container** (``10001:10001``, the image's default command ``oaf-executor``): the
  step executor and the built-in tools. It is the box M9 knows: its container id is the
  ``BackendBox.ref``, it sits on the run's internal network, and it is the only one given the
  broker token (environment, as every box) and the run token, the fencing and any injected or
  minted credential (its own ``/run/oaf`` tmpfs). Its packages and broker routes are an agent
  box's: the extension packages the workflow's frozen version pins and the routes of the
  connections those tools bind (oaf-box#31, ruling 6), prepared by the service exactly as for an
  agent box.
* the **code container** (``10002:10002``, ``env -i oaf-coderunner``): runs code nodes. It has
  **no network at all** (``NetworkMode: none``), an empty environment (not even the image's
  ``ENV``), no token and no host path;
  ``PidsLimit`` 128 and its own share of the box's memory and CPU. Its ``/run/oaf`` holds one file,
  the channel secret.

Both containers carry the hardening of every box (``container_config``): ``CapDrop: ALL``,
``no-new-privileges``, a read-only root, the daemon's default seccomp, no host mount.

**The scratch volume is a tmpfs**, not a directory on the host: the ``local`` driver with
``type=tmpfs``, sized to the box's share of ``disk_mb``, owned ``10002:10001`` and ``0750`` (the
code runner writes it; the executor's group reads it), ``noexec``. Nothing on it reaches the host's
disk and it is gone when the volume is removed. It is the only mount either container holds, and
``mounts_allowed`` checks the daemon's record of each container against exactly that.

**The channel secret** (oaf-box#33, ruling 7): 32 random bytes per box, hex-encoded, written after
each container starts into **that container's own** ``/run/oaf/channel_secret`` (``0400``, owned by
the container's user), through the exec writer's stdin -- never an environment variable, an
argument, a label, the volume or a log line. The code runner reads it, removes it and turns
non-dumpable before any code runs; the executor proves it on every connection. Without it neither
end talks. In the executor it is written **before** the run token, so the executor holds it by the
time it starts work.

**The split of the box's limits** (``WorkflowShares``): the box's limits are the ceiling and the two
containers' limits add up to exactly them, never more. The code container gets half the CPU and
half the memory, the executor the rest; ``disk_mb`` is split into the scratch volume (half) and the
two ``/tmp`` tmpfs (a quarter each). ``applied_limits`` adds them back up.

**Torn down together.** All three objects carry the box's run, fencing and box id and a pair label
(``LABEL_PAIR``) naming the start. ``DockerBackend.remove_box`` (``stop_box``, the sweeper's
stale-claim pass) removes the executor, then everything of its pair; ``remove_orphan_parts`` (the
sweeper's own pass, and ``destroy_box`` when the executor is already gone) removes a code container
or a scratch volume whose executor no longer exists. Neither the code container nor the volume is
ever listed as a box: ``list_boxes``, ``held_boxes`` and ``recover_box`` skip role-labelled
containers.
"""

import logging
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from oaf_kernel.contracts.m10_runner import BackendBox, ResolvedBoxSpec

from oaf_runner.backends.docker_api import DockerError

if TYPE_CHECKING:
    from oaf_runner.backends.docker import DockerBackend, _Staged

logger = logging.getLogger("oaf_runner.backends.docker_workflow")

__all__ = [
    "CHANNEL_SECRET_FILE",
    "CODE_ENTRYPOINT",
    "CODE_PIDS_LIMIT",
    "CODE_USER",
    "EXECUTOR_USER",
    "LABEL_PAIR",
    "ROLE_WORKFLOW_CODE",
    "ROLE_WORKFLOW_SCRATCH",
    "SCRATCH",
    "WorkflowShares",
    "code_container_config",
    "create_workflow_box",
    "executor_container_config",
    "scratch_volume_config",
]

# The two fixed users (Gaps G9; the workflow image creates both).
EXECUTOR_USER = "10001:10001"
CODE_USER = "10002:10002"
# The code container's process-count bound (ADR 0004 point 5; Phase 4 global constraints).
CODE_PIDS_LIMIT = 128
# The code runner's entry point: the workflow image's ``oaf-coderunner`` (its venv path, so no
# ``PATH`` is needed) under ``env -i``, so it starts with an empty environment. Not through
# ``oaf-box-entry``: that verifies the built-in tools against the platform root and needs the
# image's ``ENV`` to do it, and the code container runs no built-in tool -- the executor's start
# verifies them. The executor keeps the image's default entry point and command.
CODE_RUNNER = "/opt/oaf/venv/bin/oaf-coderunner"
CODE_ENTRYPOINT = ["/usr/bin/env", "-i", CODE_RUNNER]
SCRATCH = "/scratch"
CHANNEL_SECRET_NAME = "channel_secret"
CHANNEL_SECRET_FILE = f"/run/oaf/{CHANNEL_SECRET_NAME}"
# 32 random bytes, hex-encoded (the code runner requires at least 32 bytes).
_CHANNEL_SECRET_BYTES = 32
# The start a workflow box's three objects belong to: the same random value on each.
LABEL_PAIR = "org.openagenticframework.workflow-pair"
ROLE_WORKFLOW_CODE = "workflow-code"
ROLE_WORKFLOW_SCRATCH = "workflow-scratch"
_MEGABYTE = 1024 * 1024


@dataclass(frozen=True)
class WorkflowShares:
    """The box's limits split between its two containers and its scratch volume. Every pair adds
    up to the box's own limit exactly: a node never gets more than the box."""

    executor_nano_cpus: int
    code_nano_cpus: int
    executor_memory_mb: int
    code_memory_mb: int
    executor_tmp_mb: int
    code_tmp_mb: int
    scratch_mb: int

    @classmethod
    def of(cls, spec: ResolvedBoxSpec) -> "WorkflowShares":
        """``ValueError`` for limits too small to give each part at least one unit: a tmpfs of
        size 0 is an **unbounded** tmpfs, and a container with no memory bound is not bounded."""
        limits = spec.limits
        nano = int(limits.cpu * 1_000_000_000)
        if nano < 2 or limits.memory_mb < 2 or limits.disk_mb < 4:
            raise ValueError("limits too small to split for a workflow box")
        scratch = limits.disk_mb // 2
        executor_tmp = (limits.disk_mb - scratch) // 2
        return cls(
            executor_nano_cpus=nano - nano // 2,
            code_nano_cpus=nano // 2,
            executor_memory_mb=limits.memory_mb - limits.memory_mb // 2,
            code_memory_mb=limits.memory_mb // 2,
            executor_tmp_mb=executor_tmp,
            code_tmp_mb=limits.disk_mb - scratch - executor_tmp,
            scratch_mb=scratch,
        )


def _labels(base: Mapping[str, str], *, pair: str, role: str | None) -> dict[str, str]:
    from oaf_runner.backends.docker import LABEL_ROLE

    labels = {**base, LABEL_PAIR: pair}
    if role is not None:
        labels[LABEL_ROLE] = role
    return labels


def _scratch_mount(volume: str) -> list[dict[str, Any]]:
    # ``NoCopy``: the image's own ``/scratch`` (empty) is never copied into the volume.
    return [
        {
            "Type": "volume",
            "Source": volume,
            "Target": SCRATCH,
            "ReadOnly": False,
            "VolumeOptions": {"NoCopy": True},
        }
    ]


def scratch_volume_config(
    name: str,
    spec: ResolvedBoxSpec,
    *,
    pair: str,
    size_mb: int,
    box_id: str | None,
    runner_id: str,
    install_id: str | None,
) -> dict[str, Any]:
    """The ``POST /volumes/create`` body of a workflow box's scratch volume: a bounded tmpfs."""
    from oaf_runner.backends.docker import LABEL_BOX, LABEL_FENCING, LABEL_RUN, _owner_labels

    if size_mb < 1:
        raise ValueError("a scratch volume needs a size: size=0 is an unbounded tmpfs")
    code_uid, _, _ = CODE_USER.partition(":")
    executor_gid = EXECUTOR_USER.partition(":")[2]
    labels = {
        **_owner_labels(runner_id, install_id),
        LABEL_RUN: spec.run_id,
        LABEL_FENCING: str(spec.fencing),
    }
    if box_id is not None:
        labels[LABEL_BOX] = box_id
    return {
        "Name": name,
        "Driver": "local",
        "DriverOpts": {
            "type": "tmpfs",
            "device": "tmpfs",
            "o": (
                f"size={size_mb}m,uid={code_uid},gid={executor_gid},mode=0750,noexec,nosuid,nodev"
            ),
        },
        "Labels": _labels(labels, pair=pair, role=ROLE_WORKFLOW_SCRATCH),
    }


def executor_container_config(
    spec: ResolvedBoxSpec,
    *,
    network_name: str,
    env: Mapping[str, str],
    pids_limit: int,
    shares: WorkflowShares,
    volume: str,
    pair: str,
    command: list[str] | None,
    box_id: str | None,
    runner_id: str,
    install_id: str | None,
    packages_mb: int | None,
    venv_mb: int,
) -> dict[str, Any]:
    """The executor container: an agent box's body (``container_config``) as ``10001:10001``, with
    its share of the limits and the scratch volume as its one mount."""
    from oaf_runner.backends.docker import container_config

    body = container_config(
        spec,
        network_name=network_name,
        user=EXECUTOR_USER,
        pids_limit=pids_limit,
        env=env,
        command=command,
        box_id=box_id,
        runner_id=runner_id,
        install_id=install_id,
        packages_mb=packages_mb,
        venv_mb=venv_mb,
    )
    _apply_shares(
        body, shares.executor_nano_cpus, shares.executor_memory_mb, shares.executor_tmp_mb
    )
    body["HostConfig"]["Mounts"] = _scratch_mount(volume)
    body["Labels"] = _labels(body["Labels"], pair=pair, role=None)
    return body


def code_container_config(
    spec: ResolvedBoxSpec,
    *,
    shares: WorkflowShares,
    volume: str,
    pair: str,
    box_id: str | None,
    runner_id: str,
    install_id: str | None,
) -> dict[str, Any]:
    """The code container: the same hardening, as ``10002:10002``, with **no network**, an empty
    environment, ``PidsLimit`` 128, its share of the limits, no workspace and no package mount, and
    the scratch volume as its one mount."""
    from oaf_runner.backends.docker import container_config

    # A spec without a workspace: the code container never gets ``/w``.
    bare = spec.model_copy(update={"limits": spec.limits.model_copy(update={"workspace_mb": None})})
    body = container_config(
        bare,
        network_name="none",
        user=CODE_USER,
        pids_limit=CODE_PIDS_LIMIT,
        env={},
        command=[],
        box_id=box_id,
        runner_id=runner_id,
        install_id=install_id,
    )
    _apply_shares(body, shares.code_nano_cpus, shares.code_memory_mb, shares.code_tmp_mb)
    # Docker merges the image's ``ENV`` into every container whatever ``Env`` says, so the empty
    # ``Env`` above is not an empty environment. ``env -i`` is the entry point instead: the code
    # runner starts with no variable at all.
    body["Entrypoint"] = list(CODE_ENTRYPOINT)
    body["Cmd"] = []
    body["NetworkDisabled"] = True
    body["HostConfig"]["NetworkMode"] = "none"
    body["NetworkingConfig"] = {"EndpointsConfig": {}}
    body["HostConfig"]["Mounts"] = _scratch_mount(volume)
    body["Labels"] = _labels(body["Labels"], pair=pair, role=ROLE_WORKFLOW_CODE)
    return body


def _apply_shares(body: dict[str, Any], nano_cpus: int, memory_mb: int, tmp_mb: int) -> None:
    host = body["HostConfig"]
    host["NanoCPUs"] = nano_cpus
    host["Memory"] = memory_mb * _MEGABYTE
    host["MemorySwap"] = memory_mb * _MEGABYTE
    tmp = host["Tmpfs"]["/tmp"]
    parts = [p for p in tmp.split(",") if not p.startswith("size=")]
    parts.insert(1, f"size={tmp_mb}m")
    host["Tmpfs"]["/tmp"] = ",".join(parts)


async def create_workflow_box(
    backend: "DockerBackend", spec: ResolvedBoxSpec, network_name: str, staged: "_Staged"
) -> BackendBox:
    """Volume, code container (started, channel secret written), then the executor container
    through the agent box's own steps (``start_and_fill``: ``on_started``, packages, then the
    channel secret ahead of the run's files). Anything that fails removes all three."""
    from oaf_runner.backends.docker import packages_mb

    try:
        shares = WorkflowShares.of(spec)
    except ValueError:
        raise DockerError("create_box_workflow_limits", 500) from None
    api = backend._api
    pair = secrets.token_hex(6)
    stem = f"{spec.run_id}-{spec.fencing}-{pair}"
    volume = f"oaf-scratch-{stem}"
    secret = secrets.token_hex(_CHANNEL_SECRET_BYTES).encode()
    created: list[str] = []
    made_volume = False
    try:
        await api.create_volume(
            scratch_volume_config(
                volume,
                spec,
                pair=pair,
                size_mb=shares.scratch_mb,
                box_id=staged.box_id,
                runner_id=backend.runner_id,
                install_id=backend.install_id,
            )
        )
        made_volume = True
        backend._created.add(volume)
        code_id = await api.create_container(
            f"oaf-code-{stem}",
            code_container_config(
                spec,
                shares=shares,
                volume=volume,
                pair=pair,
                box_id=staged.box_id,
                runner_id=backend.runner_id,
                install_id=backend.install_id,
            ),
        )
        created.append(code_id)
        backend._created.add(code_id)
        if not mounts_of_code_ok(await api.inspect_container(code_id), volume):
            raise DockerError("create_box_mounts", 500)
        await api.start_container(code_id)
        await backend._write_box_files(code_id, {CHANNEL_SECRET_NAME: secret})
        executor_id = await api.create_container(
            f"oaf-box-{stem}",
            executor_container_config(
                spec,
                network_name=network_name,
                env=backend.box_env(spec, staged),
                pids_limit=backend._pids_limit,
                shares=shares,
                volume=volume,
                pair=pair,
                command=backend._command,
                box_id=staged.box_id,
                runner_id=backend.runner_id,
                install_id=backend.install_id,
                packages_mb=packages_mb(staged),
                venv_mb=backend._venv_mb,
            ),
        )
        created.append(executor_id)
        backend._created.add(executor_id)
        address = await backend.start_and_fill(
            executor_id,
            spec,
            staged,
            network_name,
            scratch_volume=volume,
            first_files={CHANNEL_SECRET_NAME: secret},
        )
    except BaseException as failed:
        # Executor first (it holds the broker token), then the code container, then the volume,
        # which the daemon refuses to remove while a container uses it. **Every removal is
        # attempted** whatever an earlier one did; the first failure is raised after all of them,
        # chained to the start's own failure, and anything still left is the orphan pass's.
        undone: list[BaseException] = []
        for ref in reversed(created):
            try:
                await api.remove_container(ref)
                backend._created.discard(ref)
            except Exception as exc:  # noqa: BLE001 - the next removal must still be tried
                undone.append(exc)
        if made_volume:
            try:
                await api.remove_volume(volume)
                backend._created.discard(volume)
            except Exception as exc:  # noqa: BLE001 - reported below, with the others
                undone.append(exc)
        if undone:
            logger.warning("workflow box cleanup left %d objects", len(undone))
            raise undone[0] from failed
        raise
    finally:
        del secret
    return BackendBox(ref=executor_id, run_id=spec.run_id, fencing=spec.fencing, address=address)


def mounts_of_code_ok(inspected: Mapping[str, Any], volume: str) -> bool:
    from oaf_runner.backends.docker import mounts_allowed

    return mounts_allowed(inspected.get("Mounts") or [], volume)


async def remove_pair(backend: "DockerBackend", pair: str) -> None:
    """Remove every container, then every volume, of one workflow box's start."""
    from oaf_runner.backends.docker import MANAGED_LABEL

    for container in backend._mine(
        await backend._api.list_containers([MANAGED_LABEL, f"{LABEL_PAIR}={pair}"])
    ):
        await backend._api.remove_container(str(container["Id"]))
        backend._created.discard(str(container["Id"]))
    for found in await _volumes(backend, f"{LABEL_PAIR}={pair}"):
        await backend._api.remove_volume(str(found["Name"]))
        backend._created.discard(str(found["Name"]))


async def _volumes(backend: "DockerBackend", *labels: str) -> list[dict[str, Any]]:
    """This runner's and installation's scratch volumes carrying every one of ``labels``
    (``DockerBackend.is_mine``: with no installation id, only the volumes this instance made)."""
    from oaf_runner.backends.docker import LABEL_ROLE, MANAGED_LABEL

    found = await backend._api.list_volumes(
        [MANAGED_LABEL, f"{LABEL_ROLE}={ROLE_WORKFLOW_SCRATCH}", *labels]
    )
    return [v for v in found if backend.is_mine(v.get("Labels"), str(v.get("Name") or ""))]


async def remove_orphan_parts(
    backend: "DockerBackend",
    *,
    run_id: str | None = None,
    fencing: int | None = None,
    busy: Callable[[], Iterable[str]] | None = None,
) -> int:
    """Remove each code container and scratch volume whose executor container is gone: what a
    start or a teardown cut short left behind. How many objects went.

    **The sweeper's pass** (``busy`` given) never removes a live box's part. A start makes its
    volume and code container before its executor, so a snapshot can catch a live start looking
    exactly like an orphan. Two rules close that, both needed:

    * ``busy()`` is read **first**, then the daemon is listed. A run starting before the read is
      named by it; a start that begins after it is recorded in ``busy`` before it creates anything,
      so the *next* pass's first read names it while it is still starting.
    * A pair is removed only when it was an orphan in the **previous** pass too
      (``DockerBackend.orphan_suspects``). By then a start that was in progress has either finished
      (its executor exists, so the pair is no orphan) or is still starting (and ``busy`` names it).

    **``destroy_box``'s pass** (no ``busy``) is scoped to the destroyed box's own run and fencing
    generation, after its executor was found gone, and removes at once.
    """
    from oaf_runner.backends.docker import LABEL_FENCING, LABEL_ROLE, LABEL_RUN

    sweeping = busy is not None
    starting = set(busy()) if busy is not None else set()
    scope = [f"{LABEL_RUN}={run_id}"] if run_id is not None else []
    if run_id is not None and fencing is not None:
        scope.append(f"{LABEL_FENCING}={fencing}")
    containers = await backend._containers(*scope)
    volumes = await _volumes(backend, *scope)
    executors = {
        (c.get("Labels") or {}).get(LABEL_PAIR)
        for c in containers
        if not (c.get("Labels") or {}).get(LABEL_ROLE)
    }
    held = {(c.get("Labels") or {}).get(LABEL_PAIR) for c in containers}
    orphans: dict[str, list[tuple[str, str]]] = {}
    for container in containers:
        labels = container.get("Labels") or {}
        pair = labels.get(LABEL_PAIR)
        if labels.get(LABEL_ROLE) != ROLE_WORKFLOW_CODE or not pair or pair in executors:
            continue
        if labels.get(LABEL_RUN) in starting:
            continue
        orphans.setdefault(str(pair), []).append(("container", str(container["Id"])))
    for found in volumes:
        labels = found.get("Labels") or {}
        pair = labels.get(LABEL_PAIR)
        if not pair or labels.get(LABEL_RUN) in starting:
            continue
        if pair in executors or (pair in held and str(pair) not in orphans):
            continue
        orphans.setdefault(str(pair), []).append(("volume", str(found["Name"])))
    if sweeping:
        confirmed = {p: parts for p, parts in orphans.items() if p in backend.orphan_suspects}
        backend.orphan_suspects = set(orphans) - set(confirmed)
    else:
        confirmed = orphans
    removed = 0
    for parts in confirmed.values():
        # Containers before volumes: the daemon refuses a volume a container still uses.
        for kind, ref in sorted(parts, key=lambda part: part[0] != "container"):
            if kind == "container":
                await backend._api.remove_container(ref)
            else:
                await backend._api.remove_volume(ref)
            backend._created.discard(ref)
            removed += 1
    return removed


async def remove_box_volumes(backend: "DockerBackend", box_id: str) -> None:
    """Remove the scratch volumes of one box id (``abandon_run``, after its containers went)."""
    from oaf_runner.backends.docker import LABEL_BOX

    for found in await _volumes(backend, f"{LABEL_BOX}={box_id}"):
        await backend._api.remove_volume(str(found["Name"]))
        backend._created.discard(str(found["Name"]))


async def workflow_part_limits(backend: "DockerBackend", pair: str) -> tuple[int, int, int] | None:
    """The code container's NanoCPUs and memory bytes and the megabytes of its ``/tmp`` plus the
    scratch volume, read from the daemon; ``None`` when either part is missing or unbounded."""
    from oaf_runner.backends.docker import LABEL_ROLE, MANAGED_LABEL, _tmpfs_megabytes, nano_cpus

    code = [
        c
        for c in backend._mine(
            await backend._api.list_containers(
                [MANAGED_LABEL, f"{LABEL_PAIR}={pair}", f"{LABEL_ROLE}={ROLE_WORKFLOW_CODE}"]
            )
        )
    ]
    volumes = await _volumes(backend, f"{LABEL_PAIR}={pair}")
    if len(code) != 1 or len(volumes) != 1:
        return None
    host = (await backend._api.inspect_container(str(code[0]["Id"]))).get("HostConfig") or {}
    nano, memory = nano_cpus(host), int(host.get("Memory") or 0)
    tmp = _tmpfs_megabytes((host.get("Tmpfs") or {}).get("/tmp", ""))
    options = str(((volumes[0].get("Options") or {}).get("o")) or "")
    scratch = _tmpfs_megabytes(options)
    if nano <= 0 or memory <= 0 or tmp <= 0 or scratch <= 0:
        return None
    return nano, memory, tmp + scratch
