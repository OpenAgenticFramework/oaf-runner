# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Extension package mounts and the trust root (contract M10 section 2; ADR 0002 rule 5; ADR 0018).

``start_box`` with ``BoxSpec.packages`` gives the box, **before anything exists**:

1. **the run's own pins, checked.** Every package the spec names must carry an identity digest and
   equal, digest included, a package of the run's ``M09.get_run_pins`` (the kernel fake's rule).
   Anything else is ``box.package_unavailable``: a spec cannot mount a package the run did not pin
   at publish, however it names it.
2. **each package, fetched by identity digest.** M5's ``package_mounts`` answers the M18
   installation-object handles of the archive, its signatures and its publisher certificates
   (oaf-api#466 ruling 8; glue#337 item 6; the kernel's ``CertifiedPackageMount``, oaf-kernel#185);
   each object is read from M18 under the run's own credential, naming the pinned package it
   belongs to, in chunks checked against the digest M18 recorded (``oaf_runner.clients``). Each
   signature and certificate must also be exactly the bytes its handle names (``sha256:`` and the
   hex of its bytes). A mount that is not exactly the pinned package (name, version, digest), one
   with no certificate, or any object that cannot be read or does not match is
   ``box.package_unavailable``.
3. **the trust root, from the runner**: M5's ``get_trust_policy`` (no credential), written as
   ``trust.json``. Never read from a package (ADR 0002 rule 5): the box verifies every package
   against this file at every start.

The backend writes them into the box as ``/oaf/packages/<64 hex>/{package.oafx, *.sig, *.cert}``
and ``/oaf/trust/trust.json`` -- the layout ``oaf-box``'s ``prepare_packages`` reads -- on tmpfs
owned by root and sealed read-only before the box's files go in, so the box user (unprivileged, no
capabilities, ``no-new-privileges``) can read them and change nothing. There is no host mount.

**No reader, no mount.** The ports here are the kernel's operations (``M09.get_run_pins``,
``M05.package_mounts``, ``M05.get_trust_policy``, ``M18.get_installation_object_for_run``); a
service built without one refuses every spec that names packages, as the kernel fake does. Nothing
is guessed and nothing is half-mounted: a box that started without a package its agent pinned
would fail at the first tool call and look like a broken package.

**Logs** carry a code or an exception type, never a package name, a handle or a byte.
"""

import asyncio
import hashlib
import logging
import re
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import CertifiedPackageMount, PackageMount, TrustRoot
from oaf_kernel.contracts.m09_orchestrator import PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import ERROR_CODES
from oaf_kernel.contracts.m18_files import InstallationObjectKind
from oaf_kernel.errors import ApiError
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.identity import identity_digest

__all__ = [
    "ARCHIVE_FILE",
    "CERTIFICATE_SUFFIX",
    "MAX_PACKAGE_BYTES",
    "PACKAGES_DIR",
    "SIGNATURE_SUFFIX",
    "TRUST_DIR",
    "TRUST_FILE",
    "VENV_DIR",
    "ArchiveIdentity",
    "BoxPackages",
    "CertifiedPackageMount",
    "MountedPackage",
    "PackageSource",
    "RunPinsReader",
    "TrustSource",
    "archive_identity",
    "mount_directory",
    "resolve_packages",
]

logger = logging.getLogger("oaf_runner.packages")

#: Where the box finds them (``oaf_box.library.prepare``): read-only, root-owned tmpfs.
PACKAGES_DIR = "/oaf/packages"
TRUST_DIR = "/oaf/trust"
TRUST_FILE = "trust.json"
ARCHIVE_FILE = "package.oafx"
SIGNATURE_SUFFIX = ".sig"
CERTIFICATE_SUFFIX = ".cert"
#: Where the minimal engine installs each package's fresh venv at every box start (oaf-engines#23;
#: ``oaf_box.library.runner.VENV_ROOT``): a writable, sized tmpfs of its own whenever the box
#: mounts packages, never shared between runs.
VENV_DIR = "/tmp/oaf/venvs"
#: The most a box's packages may weigh together, archives, signatures and certificates: they are
#: held in memory on the way in and land on a tmpfs charged to the box's memory.
MAX_PACKAGE_BYTES = 256 * 1024 * 1024
#: The most one signature or certificate envelope may weigh (the box reads at most 1 MiB).
MAX_ENVELOPE_BYTES = 1024 * 1024
#: The most envelopes of each kind one package may carry (the box reads at most 32).
MAX_ENVELOPES = 32

_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")


def _unavailable() -> ApiError:
    return ApiError("box.package_unavailable", status=ERROR_CODES["box.package_unavailable"])


class RunPinsReader(Protocol):
    """M09's ``get_run_pins`` under the run's credential (``OrchestratorInternalV1``)."""

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins: ...


class PackageSource(Protocol):
    """M5's ``package_mounts`` and M18's ``get_installation_object_for_run``, under the run's own
    credential. ``package_mounts`` answers one mount per package version asked for.
    ``fetch_object`` reads one whole object of the pinned package ``package_digest`` (M18 checks
    the object is that package's), refusing one larger than ``limit`` bytes."""

    async def package_mounts(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> Sequence[PackageMount]: ...

    async def fetch_object(
        self,
        ctx: TenantContext,
        package_digest: str,
        kind: InstallationObjectKind,
        handle: str,
        limit: int,
    ) -> bytes: ...


class TrustSource(Protocol):
    """M5's ``get_trust_policy`` (ruling R15): installation data, no credential."""

    async def get_trust_policy(self) -> TrustRoot: ...


@dataclass(frozen=True)
class MountedPackage:
    """One package's mount: its directory under ``/oaf/packages`` and the files in it."""

    identity: str
    files: dict[str, bytes] = field(repr=False)

    @property
    def directory(self) -> str:
        return mount_directory(self.identity)


@dataclass(frozen=True)
class BoxPackages:
    """Everything a box mounts for its packages: the package mounts and the trust root's file."""

    packages: tuple[MountedPackage, ...]
    trust: bytes = field(repr=False)

    @property
    def size(self) -> int:
        return len(self.trust) + sum(len(b) for p in self.packages for b in p.files.values())


ArchiveIdentity = Callable[[bytes], Awaitable[str]]


def _identity_of(data: bytes) -> str:
    with tempfile.TemporaryDirectory(prefix="oaf-runner-package-") as scratch:
        archive = Path(scratch) / ARCHIVE_FILE
        archive.write_bytes(data)
        return identity_digest(safe_extract(archive, Path(scratch) / "tree"))


async def archive_identity(data: bytes) -> str:
    """The package identity of an archive's bytes (ADR 0002 rule 1): the kernel's digest over the
    tree the kernel's safe extractor yields, in a private scratch directory removed at once.

    The identity is over the extracted tree, not the archive's bytes, so it cannot be compared with
    M18's ``content_sha256``: that digest says only that the bytes are what M18 stored. A different
    archive stored under the pinned handle has its own correct ``content_sha256``; only this digest
    tells it apart from the package the run pinned."""
    return await asyncio.to_thread(_identity_of, data)


def mount_directory(identity: str) -> str:
    """``/oaf/packages/<64 hex>`` for ``sha256:<64 hex>`` (``oaf_box``'s ``mount_dir``)."""
    match = _DIGEST.fullmatch(identity)
    if match is None:
        raise ValueError("an identity is sha256: and 64 lowercase hex characters")
    return f"{PACKAGES_DIR}/{match.group(1)}"


async def check_pins(
    ctx: TenantContext, run_id: str, packages: Sequence[PackagePin], run_pins: RunPinsReader | None
) -> None:
    """Step 1: every package is one of the run's pins, digest included."""
    if not packages:
        return
    if run_pins is None:
        raise _unavailable()
    try:
        pinned = (await run_pins.get_run_pins(ctx, run_id)).packages
    except ApiError as refused:
        logger.info("start_box package pins refused: code=%s", refused.code)
        raise _unavailable() from None
    except Exception as exc:
        logger.info("start_box package pins failed: cause=%s", type(exc).__name__)
        raise _unavailable() from None
    for package in packages:
        if package.identity_digest is None or _DIGEST.fullmatch(package.identity_digest) is None:
            raise _unavailable()
        if package not in pinned:
            raise _unavailable()


async def resolve_packages(
    ctx: TenantContext,
    run_id: str,
    packages: Sequence[PackagePin],
    *,
    run_pins: RunPinsReader | None,
    source: PackageSource | None,
    trust: TrustSource | None,
    max_bytes: int = MAX_PACKAGE_BYTES,
    identity: ArchiveIdentity = archive_identity,
) -> BoxPackages | None:
    """Steps 1-3: the box's package mounts and trust root, or ``None`` for a spec with no packages.

    Each fetched archive's package identity (``identity``) must be the pinned digest before it is
    mounted; the box checks it again with the signatures at every start. Every refusal and failure
    is ``box.package_unavailable``, before anything exists."""
    if not packages:
        return None
    await check_pins(ctx, run_id, packages, run_pins)
    if source is None or trust is None:
        raise _unavailable()
    wanted = {p.identity_digest: p for p in packages}
    try:
        mounts = list(await source.package_mounts(ctx, list(wanted.values())))
        root = await trust.get_trust_policy()
        found: dict[str, CertifiedPackageMount] = {}
        for mount in mounts:
            certified = CertifiedPackageMount.model_validate(mount.model_dump())
            pin = wanted.get(certified.identity_digest)
            if (
                pin is None
                or certified.identity_digest in found
                or (certified.package, certified.package_version) != (pin.package, pin.version)
                or len(certified.signature_objects) > MAX_ENVELOPES
                or len(certified.certificate_objects) > MAX_ENVELOPES
            ):
                # Not the package the run pinned, a second answer for it, or more envelopes than
                # the box would read: never mounted in its place.
                raise _unavailable()
            found[certified.identity_digest] = certified
        if set(found) != set(wanted):
            raise _unavailable()
        budget = max_bytes
        mounted: list[MountedPackage] = []
        for pinned in sorted(found):
            files, budget = await _fetch_mount(ctx, source, found[pinned], budget)
            if await identity(files[ARCHIVE_FILE]) != pinned:
                # Another archive stored under the pinned handle: refused, whatever M18 vouches.
                logger.info("start_box packages refused: archive identity mismatch")
                raise _unavailable()
            mounted.append(MountedPackage(identity=pinned, files=files))
        trust_file = root.model_dump_json().encode()
        if len(trust_file) > min(MAX_ENVELOPE_BYTES, budget):
            raise _unavailable()
    except ApiError as refused:
        logger.info("start_box packages refused: code=%s", refused.code)
        raise _unavailable() from None
    except Exception as exc:
        logger.info("start_box packages failed: cause=%s", type(exc).__name__)
        raise _unavailable() from None
    return BoxPackages(packages=tuple(mounted), trust=trust_file)


async def _fetch_mount(
    ctx: TenantContext, source: PackageSource, mount: CertifiedPackageMount, budget: int
) -> tuple[dict[str, bytes], int]:
    files: dict[str, bytes] = {}

    package = mount.identity_digest

    async def read(kind: InstallationObjectKind, handle: str, limit: int) -> bytes:
        nonlocal budget
        data = await source.fetch_object(ctx, package, kind, handle, min(limit, budget))
        if not data or len(data) > min(limit, budget):
            raise _unavailable()
        budget -= len(data)
        return data

    async def envelope(handle: str) -> bytes:
        # Stored as ``extension_signature`` objects keyed by the sha256 of their bytes (oaf-api#466
        # ruling 6: the kernel has no certificate kind). Bytes that are not what the handle names
        # are never mounted, whatever digest M18 answered for them.
        data = await read("extension_signature", handle, MAX_ENVELOPE_BYTES)
        if "sha256:" + hashlib.sha256(data).hexdigest() != handle:
            raise _unavailable()
        return data

    files[ARCHIVE_FILE] = await read("extension_archive", mount.archive_object, budget)
    for i, handle in enumerate(mount.signature_objects):
        files[f"signature-{i}{SIGNATURE_SUFFIX}"] = await envelope(handle)
    for i, handle in enumerate(mount.certificate_objects):
        files[f"certificate-{i}{CERTIFICATE_SUFFIX}"] = await envelope(handle)
    return files, budget
