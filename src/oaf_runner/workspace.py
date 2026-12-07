# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A paused long-lived run's workspace as M10 stores it (contract M10 *Workspace*, oaf-kernel#175).

**The archive is M10's own format** (``WorkspaceSnapshot``: "nobody else reads the bytes"): an
uncompressed POSIX tar of ``/w``, **canonical**, so the same workspace always gives the same bytes
and so the same ``digest``. The contract needs that: a repeated ``snapshot_workspace`` of a quiesced
box "captures the same bytes (same digest)". What the daemon hands back is not canonical -- entry
order follows the filesystem, and owners and extended headers are whatever the reading process saw
-- so :func:`canonical_archive` rewrites it: entries sorted by path, relative to ``/w``, owner
``0:0`` with no names, permission bits only (no set-id bits: ``/w`` is ``nosuid``), the file's own
modification time. Kept: directories, regular files (a hard link becomes a copy of its target) and
symbolic links whose target is relative with no ``..`` component. **Anything else fails the
snapshot** (``box.snapshot_failed``, the box resumed), never dropped: a FIFO, a socket, a device
node, a link that is absolute or climbs. So a workspace holding a tree of absolute symbolic links
-- a Python virtualenv's ``bin/python`` is one -- cannot be paused; its run keeps running.

**A restore trusts nothing it reads.** The digest is checked first, then :func:`check_archive`
refuses an archive that is not one this module could have written: a member path that is absolute,
climbs out with ``..``, is not in canonical form, or lies under a symbolic link the archive itself
creates (extracting ``d -> /run/oaf`` and then ``d/x`` would write through the link), a symbolic
link whose target is absolute or has a ``..`` component, or a member of any other type. The
capture refuses the same links, so no snapshot is stored that a restore would refuse. The
extraction itself happens inside the new box, as the box user, into its own ``/w`` -- never on the
runner's filesystem.
"""

import hashlib
import io
import tarfile
from collections.abc import AsyncIterator
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef

__all__ = [
    "ARCHIVE_CONTENT_TYPE",
    "ARCHIVE_NAME",
    "EMPTY_ARCHIVE",
    "SnapshotFiles",
    "canonical_archive",
    "check_archive",
    "digest_of",
]

# The M18 file's name and type. Metadata only (M18 rule 2); nobody but M10 reads the bytes.
ARCHIVE_NAME = "workspace-snapshot.tar"
ARCHIVE_CONTENT_TYPE = "application/x-tar"


class SnapshotFiles(Protocol):
    """What a workspace snapshot needs of M18 (contract M10 section 1: ``M18.store_file``,
    ``M18.get_file``, ``M18.issue_download_link``), each under the run credential it is given, and
    ``fetch``, the runner's own GET of the download link. The shape of the kernel fake's
    ``SnapshotFiles`` (``oaf_kernel.fakes.m10_runner``)."""

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta: ...

    async def get_file(self, ctx: TenantContext, file_id: str) -> FileMeta: ...

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link: ...

    async def fetch(self, link: Link, limit: int) -> bytes: ...


def digest_of(data: bytes) -> str:
    """``WorkspaceSnapshot.digest``: ``sha256:<64 hex>`` of the bytes stored."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _write(entries: list[tarfile.TarInfo], payloads: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for info in sorted(entries, key=lambda i: i.name):
            data = payloads.get(info.name)
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return out.getvalue()


#: The archive of a box with no workspace: every pause has a file (contract M10 *Workspace*).
EMPTY_ARCHIVE = _write([], {})


def _relative(name: str) -> str | None:
    """``name`` as a path relative to the workspace root, ``""`` for the root itself, or None for
    a path that is absolute or leaves the root."""
    if "\x00" in name or name.startswith("/"):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _link_stays_inside(name: str, target: str) -> bool:
    """Whether a symbolic link's target is one M10 keeps: relative and with **no** ``..`` component
    at all (review round 2). Checking one link's target normalised against its own directory is
    not enough: ``d/a -> ..`` and ``d/l -> a/../..`` each look inside alone and together reach
    above the root. A target that only ever descends cannot climb, however links chain, so this
    needs no resolution of the archive's link graph."""
    if not target or target.startswith("/") or "\x00" in target:
        return False
    return ".." not in target.split("/")


def _canonical_info(name: str, source: tarfile.TarInfo) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.mode = source.mode & 0o777
    info.mtime = int(source.mtime)
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def canonical_archive(raw: bytes) -> bytes:
    """The canonical form of a tar of the workspace (see the module docstring). ``ValueError``
    for an archive that does not parse or names a path outside the workspace."""
    entries: list[tarfile.TarInfo] = []
    payloads: dict[str, bytes] = {}
    names: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as source:
            for member in source:
                name = _relative(member.name)
                if name is None:
                    raise ValueError("a workspace entry is outside the workspace")
                if not name or name in names:
                    continue  # the root itself, or a repeated entry (the first one stands)
                info = _canonical_info(name, member)
                if member.isdir():
                    info.type = tarfile.DIRTYPE
                elif member.isreg() or member.islnk():
                    if member.islnk() and not _relative(member.linkname):
                        raise ValueError("a hard link points outside the workspace")
                    handle = source.extractfile(member)
                    data = handle.read() if handle is not None else b""
                    info.type = tarfile.REGTYPE
                    info.size = len(data)
                    payloads[name] = data
                elif member.issym():
                    if not _link_stays_inside(name, member.linkname):
                        raise ValueError("a symbolic link points outside the workspace")
                    info.type = tarfile.SYMTYPE
                    info.linkname = member.linkname
                else:
                    # A FIFO, a socket or a device: never dropped silently (review round 2).
                    raise ValueError("the workspace holds an entry M10 does not keep")
                names.add(name)
                entries.append(info)
    except (tarfile.TarError, KeyError) as exc:
        # KeyError: a hard link to a member the archive does not hold.
        raise ValueError("the workspace archive does not parse") from exc
    return _write(entries, payloads)


def check_archive(data: bytes) -> bool:
    """Whether ``data`` holds any entry; ``ValueError`` unless it is an archive this module could
    have written (see the module docstring)."""
    links: set[str] = set()
    seen = False
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for member in archive:
                name = _relative(member.name)
                if not name or name != member.name:
                    raise ValueError("a workspace entry is not a canonical relative path")
                if member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.SYMTYPE):
                    raise ValueError("a workspace entry is of a type M10 never writes")
                parents = name.split("/")
                if any("/".join(parents[:i]) in links for i in range(1, len(parents))):
                    raise ValueError("a workspace entry lies under a link the archive creates")
                if member.issym():
                    if not _link_stays_inside(name, member.linkname):
                        raise ValueError("a symbolic link points outside the workspace")
                    links.add(name)
                seen = True
    except tarfile.TarError as exc:
        raise ValueError("the workspace archive does not parse") from exc
    return seen
