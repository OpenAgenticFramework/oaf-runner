# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``DockerBackend``: M10's ``RunnerBackend`` on a Docker daemon (ADR 0019, rule 3).

One run, one network, one box. The network is **``Internal: true``**, which is what makes "no
route except the broker" a property of the network rather than of a rule somebody remembered to
write: an internal bridge has no default gateway, so the box reaches the addresses on its own
subnet and nothing else. The broker container is attached to that subnet, so it is the one peer
there is. The platform database, the internal listeners and every other run's box are on other
networks, which an internal network has no route to.

**The host's own bridge address.** On an ordinary internal bridge the host holds the subnet's first
address, so it is on-link for the box and ``Internal`` alone does not keep a box off the host's
listeners. The network is therefore created in Docker's **isolated gateway mode**
(``com.docker.network.bridge.gateway_mode_ipv4=isolated``, Docker 28 and later, internal networks
only), in which the bridge holds no address on the host at all. That is SPEC.md section 6's
"isolated network mode"; a daemon older than 28 does not have it, and on such a host SPEC.md's
firewall rule dropping box subnets' traffic to the host is still required.
``test_box_cannot_reach_host`` in the real suite is the test that reads it.

The hardening is one ``POST /containers/create`` body (:func:`container_config`), so it can be
read whole: no host mounts, non-root user, ``CapDrop: ALL``, ``no-new-privileges``, a read-only
root, the daemon's default seccomp (which is what **not** passing ``seccomp=unconfined`` means),
and CPU, memory and PID bounds.

**The run token never goes in the environment.** ``docker inspect`` shows ``Env`` to anyone who can
read the daemon, and so does every ``docker ps`` wrapper and crash reporter; the tmpfs does not
appear there. So ``/run/oaf/{run_token, fencing, spec.json}`` are written into the tmpfs at
``0400`` after the container starts (a tmpfs exists only once it is mounted), and ``spec.json``
carries no secret of any kind: it is ``BoxSpec.engine_spec`` exactly as M9 built it, written through
``BoxSpec.engine_spec_document()`` and nothing else (S0-1, G8). ``OAF_BROKER_TOKEN`` **is** in the
environment: it is not a platform credential (rule 2), it is useless until bound to this box's
address, and it dies with the run.

**Injected secrets** (way 3, oaf-runner#4) go into the same tmpfs, one file per connection,
``/run/oaf/injected.<connection_id>.json`` (``0400``, owned by the box user): the connection's
``SecretValue`` as ``{"kind": ..., "fields": {...}}``. They are written after the run token and
fencing and before ``spec.json``, so the box's completion signal still covers them, and they reach
the box through the same stdin writer and nowhere else: never ``Env``, an exec's environment or
arguments, a label, the create body or a log line. They are staged with the broker token and
dropped with it.

**The files go in last** (G9). The engine in the box waits for them before it reads its spec or
calls anything, so they are the box's readiness gate: ``create_box`` starts the container, hands
its address to the service's ``on_started`` -- which binds the broker token to that address and
records the box -- and only then writes the files. A box can therefore never make its first broker
call before its token is bound.

**Finding the broker** (G11). Under compose the broker's container is named by the project
(``<project>-broker-1``), so a literal name is right on one installation and wrong on the next.
Given ``broker_container_labels`` the backend finds it by label each time, and requires exactly one
running match. It attaches the broker to each run's network under the box-facing host names as
aliases, so ``http://broker:8080`` resolves inside the box to the broker's address on that network
and nowhere else, and reads that address back for the broker's per-run listeners.

**The workspace snapshot** (contract M10 *Workspace*, oaf-kernel#175, oaf-runner#67).
``quiesce_box`` is ``docker pause``: the cgroup freezer stops every process of the box, so the
workspace takes no more writes, and an ``exec`` into it (the only other way in) is refused by the
daemon. Capturing ``/w`` then takes a second container, because neither obvious route works on a
frozen tmpfs: the daemon's archive endpoint reads the root filesystem and answers the empty
directory under the mount (measured on Docker 29), and an exec is refused while the box is paused.
The **capture container** (``capture_workspace``) joins the box's PID namespace and reads the frozen
box's own mount through ``/proc/1/root/w`` -- the kernel admits that for a process of the same user,
so it runs as the box user, with ``CapDrop: ALL``, ``no-new-privileges``, no network and a PID
bound, on the installation's own capture image (never the box's) with ``tar`` as its explicit
entry point. It writes a tar into its own root filesystem, which the archive endpoint can read; the
runner makes the archive canonical (``oaf_runner.workspace``) and removes the capture container
whatever happened. It carries this runner's ownership labels and a
role label, and no run or fencing label, so nothing that lists boxes ever takes it for one.

**The restore** writes the archive into a fresh box's ``/tmp`` through the exec writer and unpacks
it into ``/w`` as the box user, after ``on_started`` and before the run's files: the engine starts
only once ``spec.json`` exists, so it starts on the restored workspace.

**Minted credentials** (way 2, P3-2e) go into ``/run/oaf`` like injected ones, one file per
connection, ``minted.<connection_id>.json`` (``{"value", "expires_at"}``, ``0400``), after the
injected files and before ``spec.json``. The environment carries ``OAF_MINTED_<CONNECTION_ID>``
naming the file -- never the value, which ``docker inspect`` would show.

**Package mounts and the trust root** (P3-2e; ADR 0002 rule 5). A box that mounts packages gets two
more tmpfs, ``/oaf/packages`` (sized to its packages) and ``/oaf/trust``, owned by **root**, and
a third, ``/tmp/oaf/venvs``, writable by the box user with ``exec`` (the minimal engine builds each
package's venv there at every start; sized by ``venv_mb``, gone with the box, never shared). After
``on_started`` and before the run's files, the runner writes each package's archive, signatures
and certificates and the trust root through ``exec`` **as root**, makes every file ``0444`` and
every directory ``0555``: the box user owns none of it, holds no capability and cannot gain one
(``no-new-privileges``), so it can read the mounts and change nothing. No host path is mounted.
"""

import asyncio
import base64
import io
import ipaddress
import json
import logging
import re
import secrets
import tarfile
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m10_runner import (
    BackendBox,
    BoxBackend,
    Limits,
    NetworkHandle,
    ResolvedBoxSpec,
    RunnerProblem,
)
from oaf_kernel.time import utcnow
from pydantic import SecretStr

from oaf_runner.backends.docker_api import (
    SUBNET_TAKEN,
    DockerApi,
    DockerError,
    ImageUnavailable,
    NotFound,
)
from oaf_runner.broker.minted import Minted, minted_document, minted_env, minted_file
from oaf_runner.packages.mounts import PACKAGES_DIR, TRUST_DIR, TRUST_FILE, VENV_DIR, BoxPackages
from oaf_runner.settings import DEFAULT_RUNNER_ID, check_box_user
from oaf_runner.workspace import EMPTY_ARCHIVE, canonical_archive

logger = logging.getLogger("oaf_runner.backends.docker")

__all__ = [
    "BOX_TMPFS",
    "FENCING_FILE",
    "ISOLATED_GATEWAY",
    "LABEL_BOX",
    "LABEL_FENCING",
    "LABEL_INSTALL",
    "LABEL_MANAGED",
    "LABEL_RUN",
    "LABEL_RUNNER",
    "LABEL_RUN_TIME_S",
    "MANAGED_BY",
    "MANAGED_LABEL",
    "RUN_TOKEN_FILE",
    "RecoveredBox",
    "SPEC_FILE",
    "WORKSPACE",
    "WORKSPACE_HOME",
    "DEFAULT_RUNNER_ID",
    "DockerBackend",
    "HeldBox",
    "container_config",
    "network_config",
]

# The tmpfs the run's own files live on, and the three files on it (M10 section 2; this slice).
BOX_TMPFS = "/run/oaf"
RUN_TOKEN_FILE = f"{BOX_TMPFS}/run_token"
FENCING_FILE = f"{BOX_TMPFS}/fencing"
SPEC_FILE = f"{BOX_TMPFS}/spec.json"
# The box's workspace (M10 section 2 *Workspace (slice 2)*, S10-3): one tmpfs of
# ``Limits.workspace_mb`` at ``/w``, owned by the box user, and ``HOME`` inside it. Only a box whose
# limits name a workspace gets one.
WORKSPACE = "/w"
WORKSPACE_HOME = f"{WORKSPACE}/home"
# The capture container's role label (oaf-runner#67), and where it writes the tar in its own root.
LABEL_ROLE = "org.openagenticframework.role"
ROLE_WORKSPACE_CAPTURE = "workspace-capture"
CAPTURE_FILE = "/tmp/oaf-workspace.tar"
# The capture itself, run by ``sh`` as the explicit entry point: refuse (exit 3) a workspace
# holding anything the archive does not keep -- a FIFO, a socket, a device -- rather than let it be
# dropped (``tar`` itself skips sockets with only a warning), then ``tar -c`` and nothing else.
_CAPTURE_SCRIPT = (
    'cd "$1" || exit 2; odd=$(find . ! -type f ! -type d ! -type l | head -n 1); '
    '[ -z "$odd" ] || exit 3; exec tar -cf "$2" .'
)
# A capture container older than this is a leftover (a runner that died mid-capture) and the
# sweeper removes it; a live capture is bounded well inside it by ``CAPTURE_TIMEOUT_S``.
CAPTURE_LEFTOVER_S = 900.0
# How long one capture may take, and the capture container's own bounds.
CAPTURE_TIMEOUT_S = 300.0
_CAPTURE_MEMORY = 256 * 1024 * 1024
_CAPTURE_PIDS = 16
# The restore's staging file in the fresh box's ``/tmp`` (the box user's own tmpfs).
RESTORE_FILE = "/tmp/.oaf-workspace.tar"
# The box's package venvs (P3-2e) when the runner is given no size: half a gigabyte, charged to the
# box's memory like every tmpfs, and only used as the engine fills it.
DEFAULT_VENV_MB = 512
# The root user, which writes and seals the package and trust mounts.
_ROOT = "0"

# The labels this backend puts on every object it owns. ``MANAGED_LABEL`` is how ``list_boxes``
# and the event stream find them, so a container somebody else started is never swept or reported.
#
# **No tenant id among them** (rule 6): the sweeper's rows, the event stream and the operator's
# view of a box all read these, and a tenant id on a Docker label is a tenant id in every
# `docker ps` on the host.
LABEL_MANAGED = "org.openagenticframework.managed"
LABEL_RUN = "org.openagenticframework.run"
LABEL_FENCING = "org.openagenticframework.fencing"
# The box's own id, so a runner that restarted can find a live box again by the id M9 holds. An
# opaque id, not tenant data.
LABEL_BOX = "org.openagenticframework.box"
# Docker has no run-time bound, so the clamped value is recorded here and read back from here.
LABEL_RUN_TIME_S = "org.openagenticframework.run-time-s"
MANAGED_BY = "oaf-runner"
MANAGED_LABEL = f"{LABEL_MANAGED}={MANAGED_BY}"
# Which runner made the object (``OAF_RUNNER_ID``). Every runner's objects carry ``MANAGED_LABEL``,
# so on a daemon shared by two runners -- or by a runner and a test suite -- the managed label alone
# would let one sweep the other's boxes.
LABEL_RUNNER = "org.openagenticframework.runner"
# Which installation made the object (``Settings.install_id``: ``OAF_INSTALLATION_ID``, else the
# compose project). Every runner defaults to the same runner id, and several installations can share
# one daemon (a kept stack beside CI stacks on one host), so the runner id alone does not say whose
# an object is. Everything this backend lists, sweeps or removes is selected by the managed label,
# this runner's id **and** this installation's id (``DockerBackend.is_mine``). An object with no
# installation label -- made before it existed, by this installation or any other -- is never
# adopted: nothing this runner can read proves it is this installation's, and removing another
# installation's live box is not a mistake that can be undone.
LABEL_INSTALL = "org.openagenticframework.install"

# The bridge driver option that leaves the host with no address on the network (see module doc).
ISOLATED_GATEWAY = {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}

_MEGABYTE = 1024 * 1024
# How many candidate subnets to try before giving up. The pool is scanned from the first free
# piece, so a retry only happens when another start_box took that piece in between; a bound, not
# a budget (bound every wait).
_SUBNET_ATTEMPTS = 8


def _owner_labels(runner_id: str, install_id: str | None) -> dict[str, str]:
    labels = {LABEL_MANAGED: MANAGED_BY, LABEL_RUNNER: runner_id}
    if install_id is not None:
        labels[LABEL_INSTALL] = install_id
    return labels


def network_config(
    name: str,
    run_id: str,
    subnet: str,
    runner_id: str = DEFAULT_RUNNER_ID,
    install_id: str | None = None,
    box_id: str | None = None,
) -> dict[str, Any]:
    """The ``POST /networks/create`` body of one run's network; ``box_id`` labels it with the start
    attempt that made it, so teardown removes that attempt's network and no other (oaf-runner#110).
    """
    return {
        "Name": name,
        "Driver": "bridge",
        # The whole isolation story in one field: no gateway off the subnet, so no route to the
        # host's other networks, the platform, the outside or another run.
        "Internal": True,
        # Nothing outside this runner may join it, so a second service cannot bridge two runs.
        "Attachable": False,
        "EnableIPv6": False,
        "CheckDuplicate": True,
        "IPAM": {"Driver": "default", "Config": [{"Subnet": subnet}]},
        # No host address on the bridge, so the host is not on-link for the box.
        "Options": dict(ISOLATED_GATEWAY),
        "Labels": {
            **_owner_labels(runner_id, install_id),
            LABEL_RUN: run_id,
            **({LABEL_BOX: box_id} if box_id else {}),
        },
    }


def container_config(
    spec: ResolvedBoxSpec,
    *,
    network_name: str,
    user: str,
    pids_limit: int,
    env: Mapping[str, str],
    command: list[str] | None = None,
    box_id: str | None = None,
    runner_id: str = DEFAULT_RUNNER_ID,
    install_id: str | None = None,
    packages_mb: int | None = None,
    venv_mb: int = DEFAULT_VENV_MB,
) -> dict[str, Any]:
    """The ``POST /containers/create`` body of one box: rule 3, in one place.

    ``env`` is the whole environment and is passed as given, so a caller can be asserted against
    it. The run token is **not** among its keys -- :meth:`DockerBackend.create_box` writes it to
    the tmpfs -- and nothing here reads ``spec.run_token``.
    """
    body: dict[str, Any] = {
        "Image": spec.image,
        # Not root, whatever the image's own USER says (rule 3).
        "User": user,
        "Env": [f"{name}={value}" for name, value in sorted(env.items())],
        "Labels": {
            **_owner_labels(runner_id, install_id),
            LABEL_RUN: spec.run_id,
            LABEL_FENCING: str(spec.fencing),
            LABEL_RUN_TIME_S: str(spec.limits.run_time_s),
        },
        "NetworkDisabled": False,
        "AttachStdin": False,
        "AttachStdout": False,
        "AttachStderr": False,
        "OpenStdin": False,
        "Tty": False,
        "HostConfig": {
            # One network, named here so the box never sits on the default bridge even for an
            # instant: a container created with the default NetworkMode is attached to `bridge`
            # at create time, which is a routable network, and detaching it afterwards is a
            # window in which the box had egress.
            "NetworkMode": network_name,
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges:true"],
            "ReadonlyRootfs": True,
            # Both empty, and both stated: `Binds` is the old field and `Mounts` the new one, and
            # a daemon reads whichever is present. Saying "no host mounts" in one of them only
            # says it once.
            "Binds": [],
            "Mounts": [],
            "VolumesFrom": [],
            "Tmpfs": {
                # The run's own files. Tiny, no exec, and 0700 so only the box user can look.
                BOX_TMPFS: f"rw,noexec,nosuid,nodev,size=1m,mode=0700,uid={_uid(user)}",
                # The box's scratch space. This is where `disk_mb` lands: a read-only root plus a
                # bounded tmpfs is the whole of a box's writable space, so the limit is real --
                # Docker's own `--storage-opt size` needs a quota-capable storage driver that most
                # installations do not have, and silently does nothing on the rest.
                "/tmp": (
                    f"rw,noexec,nosuid,nodev,size={spec.limits.disk_mb}m,mode=0700,uid={_uid(user)}"
                ),
                **_workspace(spec, user),
                **_package_mounts(packages_mb, venv_mb, user),
            },
            "NanoCPUs": int(spec.limits.cpu * 1_000_000_000),
            "Memory": spec.limits.memory_mb * _MEGABYTE,
            # Equal to Memory: no swap at all, so a box cannot answer a memory bound by paging.
            "MemorySwap": spec.limits.memory_mb * _MEGABYTE,
            "MemorySwappiness": 0,
            "OomKillDisable": False,
            "PidsLimit": pids_limit,
            # Nothing restarts a box: a run's box is started once by `start_box` and its death is
            # a fact reported to M9, not something to paper over.
            "RestartPolicy": {"Name": "no"},
            "AutoRemove": False,
            "PublishAllPorts": False,
            "PortBindings": {},
            "IpcMode": "private",
            "PidMode": "",
            "UTSMode": "",
            "UsernsMode": "",
            "CgroupnsMode": "private",
            "Sysctls": {},
            "Devices": [],
            "DeviceRequests": [],
            "GroupAdd": [],
        },
        "NetworkingConfig": {"EndpointsConfig": {network_name: {}}},
    }
    if command is not None:
        body["Cmd"] = command
    if box_id is not None:
        body["Labels"][LABEL_BOX] = box_id
    return body


def _uid(user: str) -> str:
    return user.partition(":")[0]


def packages_mb(staged: "_Staged") -> int | None:
    """The package tmpfs size of a box that mounts packages: whole megabytes, rounded up, plus one
    for the directories and the tmpfs's own use; ``None`` for a box that mounts none."""
    if staged.packages is None:
        return None
    return -(-staged.packages.size // _MEGABYTE) + 1


def mounts_allowed(mounts: Sequence[Mapping[str, Any]], scratch_volume: str | None) -> bool:
    """Whether the daemon's ``Mounts`` record is what a box may hold: nothing at all, or -- for a
    workflow box's container -- exactly its own scratch volume at ``/scratch`` (P4-4d). A bind
    mount, an anonymous volume an image declared, or a second mount of any kind is refused."""
    if scratch_volume is None:
        return not mounts
    if len(mounts) != 1:
        return False
    (mount,) = mounts
    return (
        mount.get("Type") == "volume"
        and mount.get("Name") == scratch_volume
        and mount.get("Destination") == "/scratch"
    )


def _workspace(spec: ResolvedBoxSpec, user: str) -> dict[str, str]:
    """The ``/w`` tmpfs, when the box's limits name one (S10-3). ``exec`` is allowed -- a checkout
    runs what it builds, and git hooks are turned off by the engine (``core.hooksPath=/dev/null``)
    instead -- but never ``suid`` or device files. The root stays read-only. On Docker a tmpfs is
    charged to the box's memory, so a clone larger than the workspace fails its checkout, not the
    host; and it lives in the container, so it is gone when the box is removed."""
    if spec.limits.workspace_mb is None:
        return {}
    size = spec.limits.workspace_mb
    return {WORKSPACE: f"rw,exec,nosuid,nodev,size={size}m,mode=0700,uid={_uid(user)}"}


def _package_mounts(packages_mb: int | None, venv_mb: int, user: str) -> dict[str, str]:
    """The three tmpfs of a box that mounts packages (P3-2e), or none. The package and trust
    mounts are root's (``uid=0``, ``0755`` until sealed), never executable; the venvs are the box
    user's, executable (a package's compiled modules load from there), never ``suid``."""
    if packages_mb is None:
        return {}
    root = "noexec,nosuid,nodev,mode=0755,uid=0,gid=0"
    return {
        PACKAGES_DIR: f"rw,{root},size={packages_mb}m",
        TRUST_DIR: f"rw,{root},size=2m",
        VENV_DIR: f"rw,exec,nosuid,nodev,size={venv_mb}m,mode=0700,uid={_uid(user)}",
    }


def capture_config(
    *, image: str, user: str, box_ref: str, runner_id: str, install_id: str | None
) -> dict[str, Any]:
    """The capture container of one snapshot (oaf-runner#67).

    **The installation's own capture image, never the box's**: a box image is the tenant's choice
    of entry point and binaries, and the capture runs with read access to the frozen workspace. The
    entry point is set explicitly (``sh`` running ``_CAPTURE_SCRIPT``), so the capture image's own
    ``ENTRYPOINT`` never runs: the script refuses a workspace holding an entry the archive does not
    keep, then ``tar -c`` reads ``/w`` and writes only the container's own root. (The
    source cannot be mounted read-only: it is a tmpfs in the box's mount namespace, reachable only
    through ``/proc/1/root``.) It runs as the box user -- the kernel admits ``/proc/1/root`` to a
    process of the same user -- in the box's PID namespace, and otherwise with less than the box
    has: no network at all, no capability, no new privileges, a small memory and PID bound. Its
    root is writable only so the archive endpoint can read the tar back."""
    return {
        "Image": image,
        "User": user,
        "Entrypoint": ["sh"],
        "Cmd": ["-c", _CAPTURE_SCRIPT, "sh", f"/proc/1/root{WORKSPACE}", CAPTURE_FILE],
        "Env": [],
        "Labels": {**_owner_labels(runner_id, install_id), LABEL_ROLE: ROLE_WORKSPACE_CAPTURE},
        "NetworkDisabled": True,
        "AttachStdin": False,
        "AttachStdout": False,
        "AttachStderr": False,
        "OpenStdin": False,
        "Tty": False,
        "HostConfig": {
            "NetworkMode": "none",
            "PidMode": f"container:{box_ref}",
            "Privileged": False,
            "CapDrop": ["ALL"],
            "CapAdd": [],
            "SecurityOpt": ["no-new-privileges:true"],
            "ReadonlyRootfs": False,
            "Binds": [],
            "Mounts": [],
            "VolumesFrom": [],
            "Memory": _CAPTURE_MEMORY,
            "MemorySwap": _CAPTURE_MEMORY,
            "PidsLimit": _CAPTURE_PIDS,
            "RestartPolicy": {"Name": "no"},
            "AutoRemove": False,
            "PublishAllPorts": False,
            "PortBindings": {},
            "IpcMode": "private",
            "Devices": [],
        },
    }


def _only_member(wrapped: bytes) -> bytes:
    """The one file in the archive endpoint's answer: it wraps what it reads in a tar of its own."""
    with tarfile.open(fileobj=io.BytesIO(wrapped), mode="r:") as outer:
        for member in outer:
            if member.isreg():
                handle = outer.extractfile(member)
                if handle is not None:
                    return handle.read()
    raise ValueError("the capture container wrote no archive")


def injected_file(connection_id: str) -> str:
    """The base name of an injected connection's file in ``/run/oaf`` (way 3)."""
    return f"injected.{connection_id}.json"


def box_files(
    spec: ResolvedBoxSpec,
    injected: Mapping[str, SecretValue] | None = None,
    minted: Sequence[Minted] = (),
) -> dict[str, bytes]:
    """The run's files for ``/run/oaf``, by base name: the run token, the fencing, each injected
    connection's secret, then ``spec.json``.

    ``spec.json`` is ``engine_spec_document()`` and only that: the kernel's one way to write
    ``engine_spec``, which checks it again against this spec's run and fencing and refuses a secret
    field. A box that runs no engine (``engine_spec`` is ``None``: the runner check's test box) gets
    no spec file rather than one somebody made up.
    """
    # The order is the write order: run token, fencing, then ``spec.json`` **last**, because the
    # box treats ``spec.json`` as the completion signal for all three. Each file is renamed into
    # place whole (``_write_box_files``), so the box never sees one half-written.
    files = {
        "run_token": spec.run_token.get_secret_value().encode(),
        "fencing": str(spec.fencing).encode(),
    }
    for connection_id, value in (injected or {}).items():
        document = {
            "kind": value.kind,
            "fields": {name: field.get_secret_value() for name, field in value.fields.items()},
        }
        files[injected_file(connection_id)] = json.dumps(document).encode()
    for token in minted:
        files[minted_file(token.connection_id)] = minted_document(token)
    if spec.engine_spec is not None:
        files["spec.json"] = spec.engine_spec_document()
    return files


# One exec's share of the restore archive, in base64 characters: well under the kernel's 128 KiB
# limit on a single environment string. (Only the workspace restore still travels this way; a
# secret never does -- see ``_WRITE_BATCH``.)
_EXEC_CHUNK = 64 * 1024
# The writer: **one exec** makes every directory and writes every file of one owner, in order
# (``_Batch``). Its arguments are steps -- ``d <dir> <mode>`` (mkdir), ``m <path> <mode>`` (chmod),
# ``f <path> <length> <mode>`` (a file) -- and nothing else. A file's content is **on the exec's
# stdin**, never in its environment or arguments (review round 1: another process of the box user
# can read ``/proc/<pid>/environ`` and ``cmdline`` while an exec runs); the files' contents follow
# each other on the one stream, in step order. Each file is written to ``<target>.part`` at 0600,
# its length read back from the part file, given its mode, then renamed into place, so it appears
# whole. **Each file reads exactly its length** and never waits for end of file (review round 2):
# over an HTTPS daemon the TLS stream cannot half-close, so a reader waiting for EOF would never
# finish. And it must read **no further** than its length, or it takes the next file's bytes off
# the stream: ``head -c`` does on BusyBox (measured on ``busybox:1.36``: one ``head -c 3`` swallowed
# a five-byte stream), so the reader is ``dd`` with ``iflag=fullblock``, which asks ``read`` for at
# most one block at a time -- whole 64 KiB blocks, then one block of the remainder -- on BusyBox and
# GNU alike. A short read (the stream ended early) is refused by reading the part file's length
# back before that file is renamed into place, and the writer stops at the first step that fails.
_WRITE_BATCH = (
    "umask 077; while [ $# -gt 0 ]; do case $1 in "
    'd) mkdir -m "$3" "$2" || exit 3; shift 3;; '
    'm) chmod "$3" "$2" || exit 3; shift 3;; '
    "f) q=$(($3 / 65536)) r=$(($3 % 65536)); "
    "{ if [ $q -gt 0 ]; then dd bs=65536 count=$q iflag=fullblock; fi "
    "&& if [ $r -gt 0 ]; then dd bs=$r count=1 iflag=fullblock; fi; } "
    '2>/dev/null > "$2.part" && n=$(wc -c < "$2.part") && [ $n -eq "$3" ] '
    '&& chmod "$4" "$2.part" && mv -f "$2.part" "$2" || exit 3; shift 4;; '
    "*) exit 2;; esac; done"
)
# The modes the writer gives: a run file (the box user's, read-only to it), a package or trust file
# (root's, read-only to everyone), a package directory while it is filled and once it is sealed,
# and ``HOME`` in the workspace.
_PRIVATE_FILE = "0400"
_SEALED_FILE = "0444"
_OPEN_DIR = "0755"
_SEALED_DIR = "0555"
_HOME_DIR = "0700"
# The restore's exec writer: this many chunks per exec (16 x 64 KiB of base64, about 1 MiB, well
# inside the kernel's total argument and environment bound), and the unpack: ``$1`` the staged
# archive, ``$2`` the workspace; the staging file goes whether the unpack worked or not.
_RESTORE_VARS = 16
_UNPACK_WORKSPACE = 'tar -x -f "$1" -C "$2"; code=$?; rm -f "$1"; exit $code'


class _Batch:
    """The steps of one ``_WRITE_BATCH`` exec, in order, and the bytes its files take from stdin.

    Only paths, lengths and modes go in ``args``; every file's content goes in ``stdin``."""

    def __init__(self) -> None:
        self.args: list[str] = []
        self._contents: list[bytes] = []

    def mkdir(self, path: str, mode: str) -> None:
        self.args += ["d", path, mode]

    def chmod(self, path: str, mode: str) -> None:
        self.args += ["m", path, mode]

    def file(self, path: str, content: bytes, mode: str) -> None:
        self.args += ["f", path, str(len(content)), mode]
        self._contents.append(content)

    @property
    def stdin(self) -> bytes:
        return b"".join(self._contents)


@dataclass
class _Staged:
    """What ``create_box`` needs for one run that the ``RunnerBackend`` signature cannot carry.

    ``RunnerBackend.create_box(spec, network)`` is the contract, and the broker token is not in
    ``ResolvedBoxSpec`` -- M1 issues it between ``create_network`` and ``create_box``, so it cannot
    be. Rather than add a parameter to a contract inside a feature (rule 6, "contracts are
    design"), the service stages it here and drops it in the same call that stops being able to
    use it. One object per run, dropped at its end (rule 6).
    """

    broker_token: SecretStr = field(repr=False)
    provider_base_url: str | None = None
    box_id: str | None = None
    # Called with the container id and its address once it runs, before its files are written.
    on_started: Callable[[str, str | None], Awaitable[None]] | None = None
    # Way 3: each injected connection's secret, for its tmpfs file only.
    injected: dict[str, SecretValue] = field(default_factory=dict, repr=False)
    # A paused run's workspace (oaf-runner#67): a canonical archive, unpacked into ``/w``.
    workspace: bytes | None = field(default=None, repr=False)
    # Way 2 (P3-2e): each minted token, for its tmpfs file only.
    minted: list[Minted] = field(default_factory=list, repr=False)
    # P3-2e: the package mounts and the trust root, for the root-owned tmpfs.
    packages: BoxPackages | None = field(default=None, repr=False)


@dataclass(frozen=True)
class RecoveredBox:
    """A box found on the daemon by its id, after the process that started it is gone."""

    backend: BackendBox
    network_id: str | None
    running: bool
    created_at: datetime


@dataclass(frozen=True)
class HeldBox:
    """A box container on the daemon, as the sweeper and ``capacity`` see it."""

    backend: BackendBox
    running: bool
    # The box id this runner wrote on the container (``LABEL_BOX``), or None for one without it.
    box_id: str | None = None


#: How long a box start may spend pulling its image when the daemon does not hold it (a pruned
#: cache, or an installation restored onto a new host). Under the orchestrator's start deadline
#: (``START_BOX_TIMEOUT_S``, 600 s), so a pull that cannot finish fails the start with its own
#: reason rather than the deadline.
DEFAULT_IMAGE_PULL_TIMEOUT_S = 300.0

#: An image a box may be started from is pinned by digest; only that form is ever pulled.
_DIGEST_REF = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$")


class DockerBackend:
    """M10's ``RunnerBackend`` on Docker: one network and one container per run."""

    backend_name: BoxBackend = "docker"

    def __init__(
        self,
        api: DockerApi,
        *,
        subnet_pool: str,
        subnet_prefix: int,
        broker_container: str,
        box_broker_url: str,
        box_api_url: str,
        box_user: str,
        pids_limit: int,
        box_command: list[str] | None = None,
        broker_container_labels: Sequence[str] = (),
        broker_aliases: Sequence[str] = (),
        runner_id: str = DEFAULT_RUNNER_ID,
        install_id: str | None = None,
        capture_image: str | None = None,
        venv_mb: int = DEFAULT_VENV_MB,
        image_pull_timeout_s: float = DEFAULT_IMAGE_PULL_TIMEOUT_S,
    ) -> None:
        self._api = api
        self._image_pull_timeout_s = image_pull_timeout_s
        # The size of a box's package venvs tmpfs (``OAF_BOX_VENV_MB``), when it mounts packages.
        self._venv_mb = venv_mb
        # The workspace snapshot's capture image (``OAF_SNAPSHOT_CAPTURE_IMAGE``): fixed by the
        # installation, never a box's. None: no capture is possible, so a snapshot of a box with a
        # workspace fails rather than run anything else.
        self._capture_image = capture_image
        self.runner_id = runner_id
        # This installation's id (``LABEL_INSTALL``). ``None`` only where no installation id is
        # known: such a backend selects nothing on the daemon by labels at all -- only the objects
        # this instance created itself (``_created``) -- and ``local_boxes`` starts no sweeper
        # over it (see ``oaf_runner.sweeper``).
        self.install_id = install_id
        # The containers and networks this instance created and has not removed: with no
        # installation id, the only objects it may list, stop or remove.
        self._created: set[str] = set()
        # The start attempt of each box this process made, by container ref (``_remember_box_id``).
        self._box_ids: dict[str, str] = {}
        # Objects on the daemon that are not this runner's, already logged once (at debug).
        self._foreign_seen: set[str] = set()
        self._pool = ipaddress.ip_network(subnet_pool, strict=True)
        self._prefix = subnet_prefix
        self._broker_container = broker_container
        self._broker_labels = tuple(broker_container_labels)
        self._broker_aliases = tuple(broker_aliases)
        self._box_broker_url = box_broker_url.rstrip("/")
        self._box_api_url = box_api_url.rstrip("/")
        # Checked here as well as in ``Settings``: the backend is constructed directly by the real
        # suite and by anything else that does not go through settings.
        self._user = check_box_user(box_user)
        self._pids_limit = pids_limit
        # ``None`` means the image's own entry point, which is what a platform box image has. A
        # command is given only for a box with no agent in it -- the runner check's test box, and
        # the isolation suite's -- and there is deliberately **no setting** for it, so an
        # installation cannot replace what a run's box executes.
        self._command = box_command
        self._staged: dict[str, _Staged] = {}
        # Workflow box pairs the sweeper's last orphan pass found without their executor: removed
        # only when the next pass finds them so again (P4-4d, ``remove_orphan_parts``).
        self.orphan_suspects: set[str] = set()

    # --- selection: this runner's objects only ----------------------------------------------

    def is_mine(self, labels: Mapping[str, Any] | None, ref: str | None = None) -> bool:
        """Managed, labelled with this runner's id, and with this installation's id.

        No adoption: an object missing either label is not this runner's, whatever else it says.
        With no installation id there is no label that proves anything, so only an object this
        instance created itself (``ref`` in ``_created``) is this runner's.
        """
        found = labels or {}
        if found.get(LABEL_MANAGED) != MANAGED_BY or found.get(LABEL_RUNNER) != self.runner_id:
            return False
        if self.install_id is None:
            return ref is not None and ref in self._created
        return found.get(LABEL_INSTALL) == self.install_id

    def _mine(self, found: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mine = []
        for obj in found:
            ref = str(obj.get("Id", ""))
            if self.is_mine(obj.get("Labels"), ref):
                mine.append(obj)
                continue
            if ref not in self._foreign_seen:
                if len(self._foreign_seen) >= 4096:  # a bound, not a budget
                    self._foreign_seen.clear()
                self._foreign_seen.add(ref)
                # The reference only: no run id, nothing tenant-shaped (rule 6).
                logger.debug("left a managed object of another runner or installation: %s", ref)
        return mine

    async def _containers(self, *labels: str) -> list[dict[str, Any]]:
        """This runner's containers carrying every one of ``labels``.

        The daemon is asked for the managed label and the rest; the runner and installation
        labels are judged here, so an object that lacks one is seen (and logged once) and left.
        """
        return self._mine(await self._api.list_containers([MANAGED_LABEL, *labels]))

    async def _networks(self, *labels: str) -> list[dict[str, Any]]:
        """This runner's networks carrying every one of ``labels`` (see :meth:`_containers`)."""
        return self._mine(await self._api.list_networks([MANAGED_LABEL, *labels]))

    # --- what the service stages between issuing a token and starting the box -----------------

    def stage_run(
        self,
        run_id: str,
        broker_token: SecretStr,
        *,
        provider_base_url: str | None = None,
        box_id: str | None = None,
        on_started: Callable[[str, str | None], Awaitable[None]] | None = None,
        injected: Mapping[str, SecretValue] | None = None,
        workspace: bytes | None = None,
        minted: Sequence[Minted] = (),
        packages: BoxPackages | None = None,
    ) -> None:
        self._staged[run_id] = _Staged(
            broker_token=broker_token,
            provider_base_url=provider_base_url,
            box_id=box_id,
            on_started=on_started,
            injected=dict(injected or {}),
            workspace=workspace,
            minted=list(minted),
            packages=packages,
        )

    def drop_run(self, run_id: str) -> None:
        """Forget the run's staged token and injected secrets.

        The run's **network** is not remembered here at all: the daemon's own ``LABEL_RUN`` label
        is the one record of it, so there is nothing to go stale. A dict held both and
        ``start_box`` cleared it as soon as the box started, which left ``stop_box`` looking up a
        network id that was already gone -- a second copy that disagreed with the first.
        """
        staged = self._staged.pop(run_id, None)
        if staged is not None:
            staged.injected.clear()
            staged.minted.clear()
            staged.packages = None

    # --- the broker ------------------------------------------------------------------------------

    @property
    def has_broker(self) -> bool:
        return bool(self._broker_labels or self._broker_container)

    async def _broker(self) -> str:
        """The broker container's reference: found by its labels when they are set, else the
        configured name. ``DockerError`` when the labels match no running container, or more than
        one -- attaching a guess would give a run's box a peer that is not the broker."""
        if not self._broker_labels:
            return self._broker_container
        running = [
            c
            for c in await self._api.list_containers(self._broker_labels)
            if str(c.get("State") or "") == "running"
        ]
        if len(running) != 1:
            # The count only: labels and names are the operator's, not tenant data, but the
            # log line has no need of them.
            logger.warning("broker container lookup matched %s running containers", len(running))
            raise DockerError("broker_container", 404 if not running else 409)
        return str(running[0]["Id"])

    async def broker_address(self, network: NetworkHandle) -> str | None:
        """The broker's address on ``network``, read from the daemon; ``None`` if not attached.

        The broker's run listeners bind exactly this address (G11), so it is read back rather than
        assumed: the daemon chose it at attach time.
        """
        if not self.has_broker:
            return None
        broker = await self._broker()
        inspected = await self._api.inspect_network(network.network_id)
        for key, endpoint in (inspected.get("Containers") or {}).items():
            name = str((endpoint or {}).get("Name") or "")
            if key == broker or key.startswith(broker) or name == broker:
                address = str((endpoint or {}).get("IPv4Address") or "").partition("/")[0]
                return address or None
        return None

    # --- RunnerBackend ---------------------------------------------------------------------------

    async def create_network(self, run_id: str, *, box_id: str | None = None) -> NetworkHandle:
        """One ``Internal`` network for ``run_id``, with the broker attached; labelled with the
        start attempt ``box_id`` when given (``start_box`` always gives it).

        The subnet is the first piece of the pool no network on this daemon already uses. Another
        ``start_box`` can take that piece between the read and the create, which the daemon
        answers with 409 -- so a conflict picks the next candidate rather than failing the run.
        """
        taken = await self._subnets_in_use()
        name = f"oaf-run-{run_id}-{secrets.token_hex(3)}"
        attempts = 0
        for candidate in self._pool.subnets(new_prefix=self._prefix):
            if any(candidate.overlaps(used) for used in taken):
                continue
            attempts += 1
            try:
                network_id = await self._api.create_network(
                    network_config(
                        name, run_id, str(candidate), self.runner_id, self.install_id, box_id
                    )
                )
                self._created.add(network_id)
            except DockerError as exc:
                # The daemon answers **403** for an overlapping pool and 409 for a duplicate name,
                # so a retry that waited for 409 alone would give up on the one case that actually
                # happens when two runs start at once. Measured from the daemon's own wording,
                # "Pool overlaps with other one on this address space", which is a 403.
                if exc.status not in SUBNET_TAKEN or attempts >= _SUBNET_ATTEMPTS:
                    raise
                continue
            # The box's one peer. Done before the box starts, so there is never a moment in
            # which a started box has nothing to talk to and reports the broker unreachable. An
            # empty ``broker_container`` attaches nothing: that is for a box with no broker to
            # reach -- the isolation probe's, and the runner check's test box -- never a run's.
            if self.has_broker:
                try:
                    await self._api.connect_network(
                        network_id, await self._broker(), aliases=self._broker_aliases
                    )
                except Exception:
                    # A network whose box could never reach the broker is a network nobody wants
                    # and nothing else will remove: the start has not got far enough for
                    # ``destroy_box`` to be callable.
                    await self._api.remove_network(network_id)
                    self._created.discard(network_id)
                    raise
            return NetworkHandle(network_id=network_id)
        raise DockerError("create_network", 507)  # the pool is full: no subnet left to cut

    async def _subnets_in_use(self) -> list[ipaddress.IPv4Network]:
        """Every IPv4 subnet the daemon's networks hold.

        Every network, not only this runner's: a piece of the pool used by something else on the
        host is a piece that cannot be cut, and asking only about our own labels would hand it out
        and fail the create.
        """
        used: list[ipaddress.IPv4Network] = []
        for network in await self._api.list_networks():
            for config in (network.get("IPAM") or {}).get("Config") or []:
                subnet = config.get("Subnet")
                if not subnet:
                    continue
                try:
                    parsed = ipaddress.ip_network(subnet, strict=False)
                except ValueError:
                    continue
                if isinstance(parsed, ipaddress.IPv4Network):
                    used.append(parsed)
        return used

    async def ensure_image(self, image: str) -> None:
        """Have ``image`` on the host before anything is created for the box.

        The daemon does not pull on create, and the ``pull-*`` one-shots pull only the current
        release's images. An agent version frozen against an older release generation still names
        that generation's engine image, so a pruned cache or a restore onto a new host would leave
        it unable to start until migrated. Called only after the image was admitted (the run's
        generation names it), and only an image pinned by digest is pulled: that digest, never a
        tag. A pull that fails or runs past ``image_pull_timeout_s`` raises ``ImageUnavailable``.
        """
        if await self._api.image_present(image):
            return
        if not _DIGEST_REF.match(image):
            logger.error("box image %s is not on this host and is not pinned by digest", image)
            raise ImageUnavailable(image)
        # A warning, not info: the runner logs at warning, and a host that lost an image a run
        # needs is something its operator should see.
        logger.warning("box image %s is not on this host; pulling it", image)
        started = asyncio.get_running_loop().time()
        try:
            await self._api.pull_image(image, self._image_pull_timeout_s)
        except (DockerError, httpx.HTTPError, TimeoutError) as exc:
            logger.error(
                "pulling box image %s failed after %.0f s: %s",
                image,
                asyncio.get_running_loop().time() - started,
                type(exc).__name__,
            )
            raise ImageUnavailable(image) from None
        if not await self._api.image_present(image):
            logger.error("pulling box image %s answered but the image is not there", image)
            raise ImageUnavailable(image)
        logger.warning(
            "pulled box image %s in %.0f s", image, asyncio.get_running_loop().time() - started
        )

    async def create_box(self, spec: ResolvedBoxSpec, network: NetworkHandle) -> BackendBox:
        """Create and start the box, call ``on_started``, then write the run's files.

        Order: create, start, ``on_started``, write. A tmpfs exists only once the container is
        running, so an archive put before the start would land under the mount point and be
        shadowed by it. The box's entry point waits for its files (G9), so writing them last makes
        them the gate: everything ``on_started`` does -- the token's binding -- is in place before
        the engine starts work.
        """
        staged = self._staged.get(spec.run_id)
        if staged is None:
            raise DockerError("create_box", 500)  # no token staged: the service skipped a step
        network_name = await self._network_name(network)
        if spec.kind == "workflow":
            # Two containers and a scratch volume (P4-4d, ADR 0004): ``docker_workflow``.
            from oaf_runner.backends.docker_workflow import create_workflow_box

            workflow_box = await create_workflow_box(self, spec, network_name, staged)
            self._remember_box_id(workflow_box.ref, staged.box_id)
            return workflow_box
        name = f"oaf-box-{spec.run_id}-{spec.fencing}-{secrets.token_hex(3)}"
        container_id = await self._api.create_container(
            name,
            container_config(
                spec,
                network_name=network_name,
                user=self._user,
                pids_limit=self._pids_limit,
                env=self.box_env(spec, staged),
                command=self._command,
                box_id=staged.box_id,
                runner_id=self.runner_id,
                install_id=self.install_id,
                packages_mb=packages_mb(staged),
                venv_mb=self._venv_mb,
            ),
        )
        self._created.add(container_id)
        try:
            address = await self.start_and_fill(container_id, spec, staged, network_name)
        except Exception:
            # A box that started without its run token, or whose address could not be read, is a
            # box that cannot work and can still reach the broker with the token in its
            # environment. Remove it (and any anonymous volume, ``v=true``) rather than leave it.
            await self._api.remove_container(container_id)
            self._created.discard(container_id)
            raise
        self._remember_box_id(container_id, staged.box_id)
        return BackendBox(
            ref=container_id, run_id=spec.run_id, fencing=spec.fencing, address=address
        )

    def _remember_box_id(self, ref: str, box_id: str | None) -> None:
        """The start attempt of a box this process made, for its teardown when the container's
        own label can no longer be read (oaf-runner#110)."""
        if box_id:
            self._box_ids[ref] = box_id

    def box_env(self, spec: ResolvedBoxSpec, staged: "_Staged") -> dict[str, str]:
        """The box's whole environment: where the API and the broker are, the broker token (not a
        platform credential, rule 2), the paths of the run's files and, when the spec sets one, the
        run's web access mode -- never the run token."""
        env = {
            "OAF_API_URL": self._box_api_url,
            "OAF_BROKER_URL": self._box_broker_url,
            "OAF_BROKER_TOKEN": staged.broker_token.get_secret_value(),
            "OAF_RUN_ID": spec.run_id,
            "OAF_BOX_KIND": spec.kind,
            "OAF_RUN_TOKEN_FILE": RUN_TOKEN_FILE,
            "OAF_FENCING_FILE": FENCING_FILE,
            "OAF_SPEC_FILE": SPEC_FILE,
        }
        if staged.provider_base_url is not None:
            env["OAF_PROVIDER_BASE_URL"] = staged.provider_base_url
        if spec.web_access is not None:
            # OpenAgenticFramework#55: the run's web access mode. Under ``ask`` and ``any_public``
            # the box sends a site the run has not listed through the route ``free.*``, and the
            # broker decides; under any other mode the box refuses it itself, as before.
            env["OAF_WEB_ACCESS"] = spec.web_access
        if spec.limits.workspace_mb is not None:
            env["HOME"] = WORKSPACE_HOME
        for token in staged.minted:
            # The file's path, never the value (see the module docstring).
            env[minted_env(token.connection_id)] = f"{BOX_TMPFS}/{minted_file(token.connection_id)}"
        return env

    async def start_and_fill(
        self,
        container_id: str,
        spec: ResolvedBoxSpec,
        staged: "_Staged",
        network_name: str,
        *,
        scratch_volume: str | None = None,
        first_files: Mapping[str, bytes] | None = None,
    ) -> str | None:
        """Start a created box container, call ``on_started``, then write the run's files; its
        address. The caller removes the container when this raises.

        ``scratch_volume`` is the one mount a workflow box's executor may hold (P4-4d); any other
        box holds none. ``first_files`` go into ``/run/oaf`` before the run token (the workflow
        box's channel secret, which the executor needs before it starts work).
        """
        # Before the start: an image that declares a ``VOLUME`` gets an anonymous, host-backed,
        # writable volume at create time whatever ``Mounts`` says, so ``Mounts: []`` is not by
        # itself "no host mounts". The daemon's record of the container is what says.
        mounts = (await self._api.inspect_container(container_id)).get("Mounts") or []
        if not mounts_allowed(mounts, scratch_volume):
            raise DockerError("create_box_mounts", 500)
        await self._api.start_container(container_id)
        # Inside the caller's guarded section: a failed inspect here is a running container
        # holding a broker token, and nothing above this call could ever remove it.
        address = await self._address(container_id, network_name)
        if staged.on_started is not None:
            await staged.on_started(container_id, address)
        # ``HOME`` exists before the box's files gate the engine's start. With a workspace to
        # restore it is made first, on its own, so the archive unpacks into it as it always has;
        # otherwise it is the first step of the box user's one writer exec below.
        home = spec.limits.workspace_mb is not None
        if staged.workspace is not None:
            if home:
                await self._exec_checked(
                    container_id, ["mkdir", "-m", _HOME_DIR, WORKSPACE_HOME], {}
                )
                home = False
            # Before the run's files: the engine waits for ``spec.json``, so it starts on the
            # restored workspace (oaf-runner#67).
            await self._restore_workspace(container_id, spec, staged.workspace)
        if staged.packages is not None:
            # Before the run's files: the engine verifies and installs its packages once
            # ``spec.json`` exists, so the mounts are whole and sealed by then.
            await self._write_packages(container_id, staged.packages)
        files = dict(first_files or {})
        files.update(box_files(spec, staged.injected, staged.minted))
        await self._write_box_files(container_id, files, home=home)
        return address

    async def _write_box_files(
        self, container_id: str, files: Mapping[str, bytes], *, home: bool = False
    ) -> None:
        """Write the run's files into ``/run/oaf`` in **one** exec, in order (``_WRITE_BATCH``);
        with ``home``, make ``HOME`` (``0700``) first in the same exec.

        Not the archive endpoint: Docker refuses ``PUT .../archive`` on a container whose root
        filesystem is read-only ("container rootfs is marked read-only"), even when the target is
        a tmpfs, and every box is read-only. An exec runs as the box user, so each file is owned by
        that user without a chown, and the writer makes it ``0400``.

        Each file is written to ``<name>.part`` and renamed into place, so the box sees it whole
        or not at all, and ``spec.json`` -- the box's signal that the others are there -- comes
        last. The content travels **on the exec's stdin** (``DockerApi.exec_stdin``), never in its
        environment or arguments: while an exec runs, another process of the box user can read its
        ``/proc/<pid>/environ`` and ``cmdline`` (review round 1), but not bytes already consumed
        from a pipe into a ``0600`` part file.
        """
        batch = _Batch()
        if home:
            batch.mkdir(WORKSPACE_HOME, _HOME_DIR)
        for name, content in files.items():
            batch.file(f"{BOX_TMPFS}/{name}", content, _PRIVATE_FILE)
        await self._write_batch(container_id, batch)

    async def _write_packages(self, container_id: str, packages: BoxPackages) -> None:
        """The package mounts and the trust root, written and sealed **as root** (P3-2e), in one
        exec (``_WRITE_BATCH``).

        Each package directory is made ``0755``, its files written ``0444`` (each through its
        ``.part``, renamed into place), then the directory is sealed ``0555``; then the trust
        file, and the mount roots sealed last. Root owns all of it, so the box user, with no
        capability, can read it and can neither write, rename nor remove anything there."""
        batch = _Batch()
        for mount in packages.packages:
            batch.mkdir(mount.directory, _OPEN_DIR)
            for name, content in mount.files.items():
                batch.file(f"{mount.directory}/{name}", content, _SEALED_FILE)
            batch.chmod(mount.directory, _SEALED_DIR)
        batch.file(f"{TRUST_DIR}/{TRUST_FILE}", packages.trust, _SEALED_FILE)
        batch.chmod(PACKAGES_DIR, _SEALED_DIR)
        batch.chmod(TRUST_DIR, _SEALED_DIR)
        await self._write_batch(container_id, batch, user=_ROOT)

    async def _write_batch(
        self, container_id: str, batch: _Batch, *, user: str | None = None
    ) -> None:
        """One writer exec: the arguments name only the steps, paths, lengths and modes, never a
        file's content, which is on stdin."""
        code = await self._api.exec_stdin(
            container_id, ["sh", "-c", _WRITE_BATCH, "sh", *batch.args], batch.stdin, user=user
        )
        if code != 0:
            raise DockerError("write_box_file", 500)

    async def _restore_workspace(
        self, container_id: str, spec: ResolvedBoxSpec, archive: bytes
    ) -> None:
        """Unpack a paused run's workspace into ``/w`` (oaf-runner#67), as the box user.

        The archive goes to ``/tmp`` through the exec environment, ``_RESTORE_VARS`` chunks per
        exec, then one ``tar -x`` into ``/w`` and the staging file removed. The service has checked
        the digest and that every entry is a canonical path inside the workspace
        (``oaf_runner.workspace.check_archive``). A box with no workspace cannot take one: the
        service refuses that spec before anything exists, and this refuses it again.
        """
        if spec.limits.workspace_mb is None:
            raise DockerError("restore_workspace", 500)
        encoded = base64.b64encode(archive).decode()
        chunks = [encoded[i : i + _EXEC_CHUNK] for i in range(0, len(encoded), _EXEC_CHUNK)]
        for start in range(0, len(chunks), _RESTORE_VARS):
            group = chunks[start : start + _RESTORE_VARS]
            env = {f"OAF_TAR_{i}": chunk for i, chunk in enumerate(group)}
            names = " ".join(f'"$OAF_TAR_{i}"' for i in range(len(group)))
            script = f'umask 077 && printf %s {names} | base64 -d >> "$1"'
            await self._exec_checked(container_id, ["sh", "-c", script, "sh", RESTORE_FILE], env)
        await self._exec_checked(
            container_id,
            ["sh", "-c", _UNPACK_WORKSPACE, "sh", RESTORE_FILE, WORKSPACE],
            {},
        )

    async def _exec_checked(
        self, container_id: str, cmd: list[str], env: Mapping[str, str], *, user: str | None = None
    ) -> None:
        if user is None:
            code, _ = await self._api.exec_run(container_id, cmd, env)
        else:
            code, _ = await self._api.exec_run(container_id, cmd, env, user=user)
        if code != 0:
            raise DockerError("write_box_file", 500)

    async def _network_name(self, network: NetworkHandle) -> str:
        found = await self._networks()
        for candidate in found:
            if candidate.get("Id") == network.network_id:
                return str(candidate["Name"])
        raise NotFound("network_name", 404)

    async def _address(self, container_id: str, network_name: str) -> str | None:
        inspected = await self._api.inspect_container(container_id)
        networks = (inspected.get("NetworkSettings") or {}).get("Networks") or {}
        address = (networks.get(network_name) or {}).get("IPAddress")
        return str(address) if address else None

    async def destroy_box(self, box: BackendBox) -> None:
        """Remove the box (a workflow box's two containers and its scratch volume with it) and the
        run's networks no other box still uses (``_remove_run_networks``); idempotent on all."""
        box_id = await self._box_id_of(box.ref) or self._box_ids.get(box.ref)
        if not await self._remove_box(box.ref):
            # The container was already gone (or could not be read), so it left no pair label to
            # follow: a workflow box's code container and volume are found as this generation's
            # orphans instead (P4-4d).
            await self.remove_orphan_workflow_parts(run_id=box.run_id, fencing=box.fencing)
        # By label, not by a remembered id: that also reaches a network this process did not
        # create, which is what a box left by an earlier runner is.
        await self._remove_run_networks(box.run_id, box_id)
        self._box_ids.pop(box.ref, None)
        self.drop_run(box.run_id)

    async def _box_id_of(self, ref: str) -> str | None:
        """The start attempt a box container was labelled with, or ``None`` if it cannot be read."""
        try:
            labels = ((await self._api.inspect_container(ref)).get("Config") or {}).get("Labels")
        except DockerError:
            return None
        found = (labels or {}).get(LABEL_BOX)
        return str(found) if found else None

    async def _remove_run_networks(self, run_id: str, box_id: str | None = None) -> None:
        """Remove the run's networks that belong to no other live box, detaching the broker from
        each first.

        The daemon refuses to remove a network with an endpoint still on it, and the broker is on
        every run's network: removing without detaching fails on a real daemon every time.

        **Only the networks this teardown may take** (oaf-runner#110). A run can have two attempts
        at once -- a live box and a replacement starting beside it -- each on its own network. One
        attempt's teardown must not reach the other's: detaching the broker from a live box's
        network cuts that box off even when the removal itself is then refused. So a network is
        left alone when it is labelled for any other start attempt than ``box_id`` (an unknown
        ``box_id`` included), or when any container but the broker is still on it. A network
        found by the run label alone and with nothing on it -- one an earlier runner left --
        still goes.
        """
        broker = await self._broker() if self.has_broker else None
        for network in await self._networks(f"{LABEL_RUN}={run_id}"):
            network_id = str(network["Id"])
            owner = (network.get("Labels") or {}).get(LABEL_BOX)
            # Never another attempt's, even when this teardown cannot say which attempt it is (a
            # box whose container and memory are both gone): a replacement's network has nothing
            # but the broker on it until its box starts, so only the label protects it. A network
            # left this way is the sweeper's once its run has no box and no start (``no_box``).
            if owner and owner != box_id:
                logger.info("run network left: it belongs to another start attempt")
                continue
            if await self._used_by_others(network_id, broker):
                logger.info("run network left: a box is still on it")
                continue
            await self.remove_network(network_id)

    async def _used_by_others(self, network_id: str, broker: str | None) -> bool:
        """Whether any container but the broker is attached to the network (``True`` when the
        daemon cannot say: a network that cannot be read is not one to take from under a box)."""
        try:
            found = await self._api.inspect_network(network_id)
        except NotFound:
            return False
        except DockerError as exc:
            logger.warning("run network inspect failed: %s", exc.status)
            return True
        for container_id, endpoint in (found.get("Containers") or {}).items():
            name = str((endpoint or {}).get("Name") or "").lstrip("/")
            if broker is not None and broker in (container_id, name):
                continue
            if broker is not None and container_id.startswith(broker):
                continue
            return True
        return False

    async def remove_network(self, network_id: str) -> None:
        """Remove one network this backend made, detaching the broker first; idempotent."""
        if self.has_broker:
            try:
                await self._api.disconnect_network(network_id, await self._broker())
            except DockerError as exc:
                # Not attached is not a reason to keep the network. If the broker really is
                # still on it, the removal below says so.
                logger.warning("broker detach failed: %s", exc.status)
        await self._api.remove_network(network_id)
        self._created.discard(network_id)

    async def abandon_run(self, run_id: str, box_id: str | None = None) -> None:
        """Remove what a start left when it never got a ``BackendBox`` back: the container it
        labelled ``box_id``, if any, then the run's network.

        ``destroy_box`` is the contract's teardown and it takes a ``BackendBox``, so a start that
        failed before ``create_box`` returned has nothing to hand it. Finding the network by its
        ``LABEL_RUN`` label rather than by the handle means this also reaches a network left by a
        start that failed before it recorded one. The container is found by ``LABEL_BOX``, which is
        this one start's id, so a box of another start of the same run is never touched: a create
        whose answer was lost, or a start cancelled before ``create_box``'s own cleanup ran, leaves
        a container nothing else knows the id of.
        """
        if box_id is not None:
            for container in await self._containers(f"{LABEL_BOX}={box_id}"):
                await self._api.remove_container(str(container["Id"]))
                self._created.discard(str(container["Id"]))
            # A workflow box's scratch volume, once no container uses it (P4-4d).
            from oaf_runner.backends.docker_workflow import remove_box_volumes

            await remove_box_volumes(self, box_id)
        await self._remove_run_networks(run_id, box_id)
        self.drop_run(run_id)

    async def list_boxes(self) -> list[BackendBox]:
        """Every box container this runner owns, by label. No tenant data (rule 6)."""
        found: list[BackendBox] = []
        for container in await self._containers():
            labels = container.get("Labels") or {}
            if labels.get(LABEL_ROLE):
                continue  # a workflow box's code container, or a capture: never a box of its own
            run_id = labels.get(LABEL_RUN)
            fencing = labels.get(LABEL_FENCING)
            if not run_id or not fencing or not str(fencing).isdigit():
                continue  # not one of ours in a shape we wrote
            found.append(
                BackendBox(
                    ref=str(container["Id"]),
                    run_id=str(run_id),
                    fencing=int(fencing),
                    address=_first_address(container),
                )
            )
        return found

    async def held_boxes(self) -> list[HeldBox]:
        """Every box container this runner owns, with whether it is running: for the sweeper and
        ``capacity``. No tenant data (rule 6)."""
        found: list[HeldBox] = []
        for container in await self._containers():
            labels = container.get("Labels") or {}
            if labels.get(LABEL_ROLE):
                continue  # removed with its executor (``remove_box``), never on its own
            run_id = labels.get(LABEL_RUN)
            fencing = labels.get(LABEL_FENCING)
            if not run_id or not fencing or not str(fencing).isdigit() or int(fencing) < 1:
                continue  # not one of ours in a shape we wrote
            found.append(
                HeldBox(
                    backend=BackendBox(
                        ref=str(container["Id"]),
                        run_id=str(run_id),
                        fencing=int(fencing),
                        address=_first_address(container),
                    ),
                    running=str(container.get("State") or "") == "running",
                    box_id=str(labels[LABEL_BOX]) if labels.get(LABEL_BOX) else None,
                )
            )
        return found

    async def box_running(self, ref: str) -> bool:
        """Whether the container ``ref`` is this runner's and running, asked of the daemon now.

        ``attach_box``'s backend half (G17): a row saying ``running`` is a record, and only the
        daemon says whether the box is still there. Not this runner's, gone, or not running all
        answer False.
        """
        try:
            inspected = await self._api.inspect_container(ref)
        except NotFound:
            return False
        config = inspected.get("Config") or {}
        if not self.is_mine(config.get("Labels"), ref):
            return False
        return bool((inspected.get("State") or {}).get("Running"))

    async def box_absent(self, ref: str) -> bool:
        """Whether the daemon holds no container ``ref`` at all (404). A container that exists,
        running or not, this runner's or not, is not absent."""
        try:
            await self._api.inspect_container(ref)
        except NotFound:
            return True
        return False

    async def remove_box_if_mine(self, ref: str) -> bool:
        """Remove the container ``ref`` if it is this runner's; True when it is gone afterwards.

        The sweeper's row pass names a container by the reference a row holds, not by a daemon
        listing, so ownership is checked here before anything is removed: a container that is not
        this runner's and installation's is left, and False says so. A container the daemon no
        longer holds is gone, which is True.
        """
        try:
            inspected = await self._api.inspect_container(ref)
        except NotFound:
            return True
        config = inspected.get("Config") or {}
        if not self.is_mine(config.get("Labels"), ref):
            return False
        await self.remove_box(ref)
        return True

    async def remove_box(self, ref: str) -> None:
        """Remove one box container -- and, for a workflow box, its code container and scratch
        volume (P4-4d), which are one box with it -- and nothing else; idempotent.

        Not ``destroy_box``: that also removes **every** network of the box's run, and a run can
        hold a newer box at a higher fencing generation whose network that would take with it. The
        sweeper removes a superseded box's container here and its network only once no box of the
        run is left (:meth:`run_networks`).
        """
        await self._remove_box(ref)

    async def _remove_box(self, ref: str) -> bool:
        """``remove_box``; whether the container's labels were read before it went (False: it was
        already gone, or the daemon could not say)."""
        pair = None
        read = False
        try:
            labels = ((await self._api.inspect_container(ref)).get("Config") or {}).get("Labels")
            read = True
            if self.is_mine(labels, ref):
                from oaf_runner.backends.docker_workflow import LABEL_PAIR

                pair = (labels or {}).get(LABEL_PAIR)
        except DockerError as exc:
            # Gone, or the daemon could not say: the container is removed either way, and a code
            # container or volume left behind is the orphan pass's (``remove_orphan_parts``).
            if not isinstance(exc, NotFound):
                logger.warning("box inspect before removal failed: %s", exc.status)
        await self._api.remove_container(ref)
        self._created.discard(ref)
        if pair:
            # A workflow box: its code container and scratch volume go with it (P4-4d).
            from oaf_runner.backends.docker_workflow import remove_pair

            await remove_pair(self, str(pair))
        return read

    async def remove_orphan_workflow_parts(
        self,
        *,
        run_id: str | None = None,
        fencing: int | None = None,
        busy: Callable[[], Iterable[str]] | None = None,
    ) -> int:
        """Remove workflow code containers and scratch volumes whose executor is gone (P4-4d);
        for the sweeper and ``destroy_box``. No tenant data. How many objects went."""
        from oaf_runner.backends.docker_workflow import remove_orphan_parts

        return await remove_orphan_parts(self, run_id=run_id, fencing=fencing, busy=busy)

    async def run_has_box(self, run_id: str) -> bool:
        """Whether this runner holds any box container of ``run_id``, asked of the daemon now."""
        return bool(await self._containers(f"{LABEL_RUN}={run_id}"))

    async def run_networks(self) -> list[tuple[str, str]]:
        """``(network id, run id)`` of every per-run network this runner made."""
        found: list[tuple[str, str]] = []
        for network in await self._networks():
            run_id = (network.get("Labels") or {}).get(LABEL_RUN)
            if run_id:
                found.append((str(network["Id"]), str(run_id)))
        return found

    async def network_is_isolated(self, network: NetworkHandle) -> bool:
        """Whether the daemon holds ``network`` as asked: ``Internal`` and in isolated gateway mode.

        Read back from the daemon, not from the create body: a daemon older than 28 accepts the
        isolated-gateway option and ignores it, which leaves the host on-link for the box.
        """
        inspected = await self._api.inspect_network(network.network_id)
        options = inspected.get("Options") or {}
        return bool(inspected.get("Internal")) and all(
            options.get(key) == value for key, value in ISOLATED_GATEWAY.items()
        )

    async def recover_box(self, box_id: str) -> RecoveredBox | None:
        """The box whose ``LABEL_BOX`` is ``box_id``, read from the daemon, or None.

        The daemon is the durable record of a live box: a container outlives the runner process
        that created it, and its labels are what that process wrote. **No tenant is recovered**
        (rule 6 keeps tenant ids off labels), so the caller must prove ownership another way --
        :class:`BoxService` accepts a recovered box only for the run credential of its own run.
        """
        for container in await self._containers(f"{LABEL_BOX}={box_id}"):
            labels = container.get("Labels") or {}
            run_id = labels.get(LABEL_RUN)
            fencing = labels.get(LABEL_FENCING)
            if labels.get(LABEL_ROLE):
                continue  # a workflow box's code container carries the box id too
            if labels.get(LABEL_MANAGED) != MANAGED_BY or labels.get(LABEL_BOX) != box_id:
                continue
            if not run_id or not fencing or not str(fencing).isdigit():
                continue
            networks = await self._networks(f"{LABEL_RUN}={run_id}")
            created = container.get("Created")
            return RecoveredBox(
                backend=BackendBox(
                    ref=str(container["Id"]),
                    run_id=str(run_id),
                    fencing=int(fencing),
                    address=_first_address(container),
                ),
                network_id=str(networks[0]["Id"]) if networks else None,
                running=str(container.get("State") or "") == "running",
                created_at=datetime.fromtimestamp(int(created), UTC)
                if isinstance(created, int)
                else utcnow(),
            )
        return None

    # --- the workspace snapshot (oaf-runner#67) ----------------------------------------------

    async def _inspect_mine(self, ref: str) -> dict[str, Any]:
        inspected = await self._api.inspect_container(ref)
        if not self.is_mine((inspected.get("Config") or {}).get("Labels"), ref):
            raise NotFound("inspect_container", 404)
        return inspected

    async def box_quiesced(self, ref: str) -> bool:
        """Whether the daemon holds the box paused now: a snapshot quiesced it (oaf-runner#67).
        The daemon is the record, so this holds across a runner restart. Gone or not this
        runner's: False."""
        try:
            inspected = await self._inspect_mine(ref)
        except NotFound:
            return False
        return bool((inspected.get("State") or {}).get("Paused"))

    async def quiesce_box(self, ref: str) -> None:
        """Freeze every process of the box (``docker pause``); a box already paused stays so."""
        state = (await self._inspect_mine(ref)).get("State") or {}
        if state.get("Paused"):
            return
        if not state.get("Running"):
            raise DockerError("quiesce_box", 409)
        await self._api.pause_container(ref)

    async def resume_box(self, ref: str) -> None:
        """Undo ``quiesce_box`` (``docker unpause``); a box that is not paused is left as it is."""
        state = (await self._inspect_mine(ref)).get("State") or {}
        if state.get("Paused"):
            await self._api.unpause_container(ref)

    async def capture_workspace(self, box: BackendBox, limit: int) -> bytes:
        """The canonical archive of the quiesced box's ``/w`` (see the module docstring).

        A box with no workspace answers :data:`~oaf_runner.workspace.EMPTY_ARCHIVE` without a
        capture container. More than ``limit`` bytes from the daemon, a capture that exits
        non-zero or outlives ``CAPTURE_TIMEOUT_S``, and an archive that does not parse are all
        :class:`DockerError` or ``ValueError``; the capture container is removed in every case.
        """
        inspected = await self._inspect_mine(box.ref)
        host = inspected.get("HostConfig") or {}
        if WORKSPACE not in (host.get("Tmpfs") or {}):
            return EMPTY_ARCHIVE
        if not (inspected.get("State") or {}).get("Paused"):
            # Never a capture of a box that still takes writes: that is the copy the contract
            # forbids, with writes landing after it and then lost with the box.
            raise DockerError("capture_workspace", 409)
        config = inspected.get("Config") or {}
        user = str(config.get("User") or "")
        if not self._capture_image:
            raise DockerError("capture_workspace_no_image", 500)
        body = capture_config(
            image=self._capture_image,
            user=check_box_user(user),
            box_ref=box.ref,
            runner_id=self.runner_id,
            install_id=self.install_id,
        )
        # Named before the create, with a fresh nonce, so a create whose answer is lost -- a
        # timeout, a cancel -- can still be removed by its name.
        name = f"oaf-capture-{box.run_id}-{box.fencing}-{secrets.token_hex(6)}"
        try:
            container_id = await self._api.create_container(name, body)
        except BaseException:
            try:
                await asyncio.shield(self._api.remove_container(name))
            except Exception as exc:  # noqa: BLE001 - the sweeper removes a leftover by its label
                logger.warning("capture removal by name failed: %s", type(exc).__name__)
            raise
        self._created.add(container_id)
        try:
            await self._api.start_container(container_id)
            code = await self._api.wait_container(container_id, CAPTURE_TIMEOUT_S)
            if code != 0:
                raise DockerError("capture_workspace", 500)
            wrapped = await self._api.get_archive(container_id, CAPTURE_FILE, limit)
        finally:
            await self._api.remove_container(container_id)
            self._created.discard(container_id)
        return canonical_archive(_only_member(wrapped))

    async def remove_stale_captures(self) -> int:
        """Remove this runner's capture containers older than ``CAPTURE_LEFTOVER_S``: what a runner
        that died mid-capture left. For the sweeper; no tenant data. How many went."""
        cutoff = utcnow().timestamp() - CAPTURE_LEFTOVER_S
        removed = 0
        for container in await self._containers(f"{LABEL_ROLE}={ROLE_WORKSPACE_CAPTURE}"):
            created = container.get("Created")
            if not isinstance(created, int) or created > cutoff:
                continue  # a capture still within its bound, or one whose age cannot be read
            await self._api.remove_container(str(container["Id"]))
            self._created.discard(str(container["Id"]))
            removed += 1
        return removed

    async def applied_limits(self, box: BackendBox) -> Limits:
        """The limits the daemon actually holds for ``box``, read back from it.

        Read from the container, not from what was asked for: a limit the daemon silently dropped
        would otherwise be reported as applied.

        A bound the daemon does not hold at all cannot be expressed -- every field of ``Limits``
        is ``> 0`` -- so it raises :class:`DockerError` rather than being reported as the number
        that was asked for. "The daemon applied no CPU bound" and "the daemon applied the bound
        we wanted" must not be the same answer.
        """
        inspected = await self._api.inspect_container(box.ref)
        host = inspected.get("HostConfig") or {}
        labels = (inspected.get("Config") or {}).get("Labels") or {}
        tmpfs = host.get("Tmpfs") or {}
        found = {
            "cpu": nano_cpus(host) / 1_000_000_000,
            "memory_mb": int(host.get("Memory") or 0) // _MEGABYTE,
            "disk_mb": _tmpfs_megabytes(tmpfs.get("/tmp", "")),
            "run_time_s": int(labels.get(LABEL_RUN_TIME_S) or 0),
        }
        from oaf_runner.backends.docker_workflow import LABEL_PAIR, workflow_part_limits

        if labels.get(LABEL_PAIR):
            # A workflow box: its limits are its two containers' and its scratch volume's
            # together (P4-4d). Any part the daemon holds unbounded is refused below.
            parts = await workflow_part_limits(self, str(labels[LABEL_PAIR]))
            if parts is None:
                raise DockerError("applied_limits", 500)
            found["cpu"] = (nano_cpus(host) + parts[0]) / 1_000_000_000
            found["memory_mb"] = (int(host.get("Memory") or 0) + parts[1]) // _MEGABYTE
            found["disk_mb"] += parts[2]
        if any(value <= 0 for value in found.values()):
            raise DockerError("applied_limits", 500)
        if WORKSPACE in tmpfs:
            # A workspace the daemon holds with no size bound cannot be reported as one.
            workspace = _tmpfs_megabytes(tmpfs[WORKSPACE])
            if workspace <= 0:
                raise DockerError("applied_limits", 500)
            found["workspace_mb"] = workspace
        return Limits.model_validate(found)

    async def probe_isolation(self, box: BackendBox) -> list[RunnerProblem]:
        """What the daemon's own record of the box shows about its privileges.

        **The reachability codes are not among what this can answer**, and it does not pretend
        otherwise: ``box_reached_database`` and the rest need a connection attempted from inside
        the box's namespace, which ``RunnerHealth.runner_check`` makes from its test box
        (``oaf_runner.health``). An empty list here means "the daemon's record shows no excess
        privilege", not "isolation was verified".
        """
        try:
            inspected = await self._api.inspect_container(box.ref)
        except NotFound:
            return [RunnerProblem.of("box_start_failed")]
        host = inspected.get("HostConfig") or {}
        config = inspected.get("Config") or {}
        privileged = bool(host.get("Privileged"))
        added = {str(c).removeprefix("CAP_").upper() for c in (host.get("CapAdd") or [])}
        dropped = {str(c).removeprefix("CAP_").upper() for c in (host.get("CapDrop") or [])}
        user = str(config.get("User") or "")
        root = user in ("", "0", "root") or user.startswith("0:")
        mounts = [m for m in (inspected.get("Mounts") or []) if m.get("Type") == "bind"]
        net_raw = "NET_RAW" in added or "ALL" not in dropped
        if privileged or root or mounts or net_raw:
            return [RunnerProblem.of("box_privileged")]
        return []


def nano_cpus(host: Mapping[str, Any]) -> int:
    """The CPU bound in a container's ``HostConfig``. The daemon takes ``NanoCPUs`` on create (its
    JSON decoding ignores case) but answers ``NanoCpus`` on inspect, measured on Docker 29; the
    fake daemon echoes the create body, so both spellings are read."""
    return int(host.get("NanoCpus") or host.get("NanoCPUs") or 0)


def _tmpfs_megabytes(option: str) -> int:
    for part in option.split(","):
        if part.startswith("size="):
            value = part.removeprefix("size=").rstrip("mM")
            return int(value) if value.isdigit() else 0
    return 0


def _first_address(container: Mapping[str, Any]) -> str | None:
    networks = (container.get("NetworkSettings") or {}).get("Networks") or {}
    for settings in networks.values():
        address = (settings or {}).get("IPAddress")
        if address:
            return str(address)
    return None
