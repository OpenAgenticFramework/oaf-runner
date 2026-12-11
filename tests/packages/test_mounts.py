# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Package mounts and the trust root in ``start_box`` (P3-2e; ``oaf_runner.packages.mounts``).

Over the real ``BoxService`` and ``DockerBackend`` on ``FakeDaemon``: what the runner asks the
daemon for and writes. That the box user really cannot change a mount is the kernel's to enforce
and is measured on a real daemon in ``tests/contract/test_m10_phase3_real.py``. The kernel's own
name, ``test_package_mount_refused_when_digest_not_in_run_pins``, runs ``M10RunnerSuite``'s method.
"""

import json
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m05_tools import TrustRoot
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import M10RunnerSuite

from oaf_runner.backends.docker import _WRITE_BATCH
from oaf_runner.packages.mounts import mount_directory
from tests.boxes.doubles import run_context, spec
from tests.boxes.fake_daemon import FakeDaemon, TarFile
from tests.phase3_doubles import (
    ROOT,
    TRUST,
    Minting,
    Packages,
    Phase3Harness,
    archive_for,
    envelope_handle,
    service_for,
)

DIGEST = "sha256:" + "ab" * 32
PIN = PackagePin(package="acme.tools", version="1.2.0", identity_digest=DIGEST)


@pytest.fixture
async def harness() -> AsyncIterator[Phase3Harness]:
    minting = Minting()
    await minting.start()
    found = Phase3Harness(FakeDaemon(), minting, Packages())
    try:
        yield found
    finally:
        await found.boxes.aclose()
        await found.api.aclose()


def written(daemon: FakeDaemon) -> dict[str, TarFile]:
    """Every file the runner published into the box, by its full path."""
    return {f"{where}/{f.name}": f for _cid, where, files in daemon.archives for f in files}


def exec_order(daemon: FakeDaemon) -> list[tuple[list[str], str | None]]:
    return [(cmd, daemon.exec_users.get(eid)) for eid, (_c, cmd, _e) in daemon.execs.items()]


async def test_package_mount_refused_when_digest_not_in_run_pins(harness: Phase3Harness) -> None:
    """M10's name: a package whose digest, name or presence differs from the run's pins is
    ``box.package_unavailable``, and nothing is created."""
    await M10RunnerSuite.test_package_mount_refused_when_digest_not_in_run_pins(
        M10RunnerSuite(), harness
    )


async def test_a_package_is_mounted_whole_and_sealed_by_root(harness: Phase3Harness) -> None:
    box = await harness.start_box_with_packages([PIN], [PIN])
    assert box.status == "running"
    files = written(harness.daemon)
    directory = mount_directory(DIGEST)
    assert directory == "/oaf/packages/" + "ab" * 32
    mine = {path: f for path, f in files.items() if path.startswith(directory + "/")}
    assert sorted(p.removeprefix(directory + "/") for p in mine) == [
        "certificate-0.cert",
        "package.oafx",
        "signature-0.sig",
    ]
    assert mine[f"{directory}/package.oafx"].content == archive_for(DIGEST)
    for f in mine.values():
        # Root's, read-only for everyone: the box user can read and not change it.
        assert (f.uid, f.mode) == (0, 0o444)
    # Each directory made 0755 and sealed 0555 once its files are in, the mount roots last; all
    # of it as root.
    steps = [(op, path, mode, owner) for _c, op, path, mode, owner in harness.daemon.steps]
    root = (0, 0)
    package_steps = [s for s in steps if not s[1].startswith("/run/oaf/")]
    assert package_steps == [
        ("mkdir", directory, 0o755, root),
        ("file", f"{directory}/package.oafx", 0o444, root),
        ("file", f"{directory}/signature-0.sig", 0o444, root),
        ("file", f"{directory}/certificate-0.cert", 0o444, root),
        ("chmod", directory, 0o555, root),
        ("file", "/oaf/trust/trust.json", 0o444, root),
        ("chmod", "/oaf/packages", 0o555, root),
        ("chmod", "/oaf/trust", 0o555, root),
    ]
    (cid,) = harness.daemon.containers
    assert {path: d for (c, path), d in harness.daemon.dirs.items() if c == cid} == {
        directory: (0o555, 0, 0),
        "/oaf/packages": (0o555, 0, 0),
        "/oaf/trust": (0o555, 0, 0),
    }
    # Two round trips in all: root's writer for the mounts, then the box user's for its files.
    order = exec_order(harness.daemon)
    assert [(cmd[:3], user) for cmd, user in order] == [
        (["sh", "-c", _WRITE_BATCH], "0"),
        (["sh", "-c", _WRITE_BATCH], None),
    ]
    # Before spec.json: the engine verifies and installs only once that exists.
    paths = list(files)
    assert paths.index(f"{directory}/package.oafx") < paths.index("/run/oaf/spec.json")


async def test_trust_root_mount_is_read_only_and_from_runner(harness: Phase3Harness) -> None:
    """``/oaf/trust/trust.json`` is M5's ``get_trust_policy`` as the runner read it, root's and
    ``0444`` -- never a file a package brought, even one named ``trust.json``."""
    planted = TrustRoot(pinned_roots=frozenset({"sha256:" + "ee" * 32}))
    harness.packages.trust = TRUST
    harness.packages.plant(PIN)
    mount = harness.packages.mounts[DIGEST]
    # The package tries to carry its own trust root as one of its "signatures".
    raw = planted.model_dump_json().encode()
    handle = envelope_handle(raw)
    harness.packages.objects[handle] = raw
    harness.packages.owned[DIGEST].add(handle)
    harness.packages.mounts[DIGEST] = mount.model_copy(update={"signature_objects": (handle,)})
    await harness.start_box_with_packages([PIN], [PIN])
    files = written(harness.daemon)
    trust = files["/oaf/trust/trust.json"]
    assert TrustRoot.model_validate_json(trust.content) == TRUST
    assert ROOT in json.loads(trust.content)["pinned_roots"]
    assert (trust.uid, trust.mode) == (0, 0o444)
    assert [p for p in files if p.startswith("/oaf/trust/")] == ["/oaf/trust/trust.json"]


async def test_a_box_with_packages_gets_the_three_tmpfs_and_one_without_gets_none(
    harness: Phase3Harness,
) -> None:
    await harness.start_box_with_packages([PIN], [PIN])
    tmpfs = harness.daemon.only_container()["HostConfig"]["Tmpfs"]
    assert tmpfs["/oaf/packages"].startswith("rw,noexec,nosuid,nodev,mode=0755,uid=0,gid=0,size=")
    assert tmpfs["/oaf/trust"] == "rw,noexec,nosuid,nodev,mode=0755,uid=0,gid=0,size=2m"
    # oaf-runner#5 comment: the engine's per-package venvs, writable, sized, the box's own.
    assert tmpfs["/tmp/oaf/venvs"] == "rw,exec,nosuid,nodev,size=64m,mode=0700,uid=10001"
    assert harness.daemon.only_container()["HostConfig"]["Binds"] == []
    assert harness.daemon.only_container()["HostConfig"]["Mounts"] == []

    daemon = FakeDaemon()
    api, service = service_for(daemon, packages=Packages())
    try:
        ctx = run_context()
        await service.start_box(ctx, spec(run_id=str(ctx.actor.id)))
        plain = daemon.only_container()["HostConfig"]["Tmpfs"]
        assert not {"/oaf/packages", "/oaf/trust", "/tmp/oaf/venvs"} & set(plain)
    finally:
        await service.aclose()
        await api.aclose()


@pytest.mark.parametrize(
    "breaks",
    [
        "no certificate",
        "another version",
        "an unreadable signature",
        "a signature not its handle's bytes",
        "a certificate not its handle's bytes",
        "no trust",
        "no pins",
    ],
)
async def test_a_package_that_cannot_be_mounted_whole_is_unavailable(breaks: str) -> None:
    packages = Packages()
    packages.plant(PIN, certificates=0 if breaks == "no certificate" else 1)
    if breaks == "another version":
        packages.mounts[DIGEST] = packages.mounts[DIGEST].model_copy(
            update={"package_version": "9.9.9"}
        )
    if breaks == "an unreadable signature":
        packages.fail_fetch.add(packages.mounts[DIGEST].signature_objects[0])
    if breaks == "a signature not its handle's bytes":
        packages.objects[packages.mounts[DIGEST].signature_objects[0]] = b"other bytes"
    if breaks == "a certificate not its handle's bytes":
        packages.objects[packages.mounts[DIGEST].certificate_objects[0]] = b"other bytes"
    daemon = FakeDaemon()
    api, service = service_for(daemon, packages=packages)
    if breaks == "no trust":
        service.trust = None
    if breaks == "no pins":
        service.run_pins = None
    try:
        ctx = run_context(new_id("ten"))
        run_id = str(ctx.actor.id)
        packages.pin_run(run_id, [PIN])
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, spec(run_id=run_id).model_copy(update={"packages": [PIN]}))
        assert (refused.value.code, refused.value.status) == ("box.package_unavailable", 409)
        assert daemon.containers == {} and daemon.networks == {}
    finally:
        await service.aclose()
        await api.aclose()


async def test_the_pins_are_the_runs_own_and_read_before_any_mount() -> None:
    """A spec naming a package another run pinned is refused before M5 or M18 is asked."""
    packages = Packages()
    packages.plant(PIN)
    other_run = new_id("run")
    packages.pin_run(other_run, [PIN])
    daemon = FakeDaemon()
    api, service = service_for(daemon, packages=packages)
    try:
        ctx = run_context(new_id("ten"))
        run_id = str(ctx.actor.id)
        packages.pin_run(run_id, [])
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, spec(run_id=run_id).model_copy(update={"packages": [PIN]}))
        assert refused.value.code == "box.package_unavailable"
        assert packages.pins_asked == [run_id]
        assert packages.mounts_asked == [] and packages.fetched == []
    finally:
        await service.aclose()
        await api.aclose()
