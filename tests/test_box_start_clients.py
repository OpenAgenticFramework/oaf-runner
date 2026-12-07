# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``start_box`` over the kernel operations it calls in production (oaf-kernel#185).

``oaf_runner.clients``' ``RemoteMinter``, ``RemotePackages`` and ``RemoteTrust`` are what
``runner_boxes`` wires. Here they call the kernel's fakes of the callee side --
``FakeVaultInternal``, ``FakeToolsInternal`` and ``FakeFilesInternal`` -- which read the credential
the client binds, exactly as a handler behind ``mount_internal`` does. So the runner's own code is
under test and only the callee is the fake. oaf-api's listeners are the real callees; the
declarations' crossing of the wire is the kernel's listener test.

* ``RunnerBoxStartSuite`` runs on the same install the runner's tests use.
* A box for an agent with a pinned, signed package and a minted connection starts, and what it
  was given verifies with the kernel's verifier against the trust root it was given.
* M10's two phase 3 names run again with the minter over ``VaultInternalV1``.
* The chunked fetch refuses every way M18's chunks can disagree with each other or the digest.
"""

import asyncio
import hashlib
import itertools
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import MintedRevoked, MintForRun, RevokeMinted
from oaf_kernel.contracts.m05_tools import (
    ApprovedPublisher,
    ToolsInternalV1,
    TrustPolicyQuery,
    TrustRoot,
)
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import ConnectionRef
from oaf_kernel.contracts.m18_files import (
    FilesInternalV1,
    GetInstallationObjectForRun,
    InstallationObjectChunk,
)
from oaf_kernel.db import bind_credential, current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVaultInternal
from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
from oaf_kernel.fakes.m18_files import FakeFiles, FakeFilesInternal
from oaf_kernel.ids import new_id
from oaf_kernel.internal.idempotency import bound_idempotency_key
from oaf_kernel.packages.extract import safe_extract
from oaf_kernel.packages.verify import verify_package
from oaf_kernel.testing.m05_packages import PUBLISHER, TEST_ROOT, sample_manifest, signed_package
from oaf_kernel.testing.m10_box_start import RunnerBoxStartSuite
from oaf_kernel.testing.m10_runner import M10RunnerSuite

from oaf_runner.boxes.service import BoxService
from oaf_runner.broker.minted import minted_file
from oaf_runner.clients import PackageObjectRejected, RemoteMinter, RemotePackages, RemoteTrust
from oaf_runner.packages.mounts import archive_identity, mount_directory
from tests.boxes.doubles import run_context, spec
from tests.boxes.fake_daemon import FakeDaemon, TarFile
from tests.phase3_doubles import Minting, Packages, Phase3Harness, service_for

CONNECTION = "con_" + "2b" * 16
OAUTH_CONNECTION = "con_" + "3c" * 16
#: Small, so even the kit's small archive crosses in several chunks, as a large one would.
CHUNK = 4096
_SEQ = itertools.count(1)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class Pins:
    """``M09.get_run_pins``: a run of the caller's own tenant, else ``run.not_found``. Read by
    ``FakeToolsInternal`` (M5's check) and by ``start_box`` itself (``check_pins``)."""

    def __init__(self) -> None:
        self.runs: dict[str, tuple[str, list[PackagePin]]] = {}

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        found = self.runs.get(run_id)
        if found is None or found[0] != ctx.tenant_id:
            raise ApiError("run.not_found", status=404)
        return RunPins(
            definition=DefinitionRef(kind="agent", id=new_id("agt"), version=1),
            packages=found[1],
            image_versions={},
            expression_language_version=None,
        )


class KernelInstall:
    """M5's operator install and M18's installation objects, in the kernel's fakes, shared the way
    oaf-api's M5 stores a package's objects in its own M18; and M9's run pins. ``TEST_ROOT`` is
    pinned and the kit's ``PUBLISHER`` approved for it."""

    def __init__(self) -> None:
        self.catalogue = FakeTools()
        self.store = FakeFiles()
        self.pins = Pins()
        self.served_tools = FakeToolsInternal(self.catalogue, self.pins)
        self.served_files = FakeFilesInternal(self.store)
        self._operator: TenantContext | None = None
        self.catalogue._approved.add(
            ApprovedPublisher(publisher=PUBLISHER, root_fingerprint=TEST_ROOT.fingerprint)
        )

    async def operator_context(self) -> TenantContext:
        if self._operator is None:
            self._operator = self.store.context("installation", "session")
            self.catalogue.add_operator(self._operator.actor.id)
        return self._operator

    async def install_package(
        self, ctx: TenantContext, archive: Path, signatures: list[bytes], certs: list[bytes]
    ) -> str:
        package_id = await self.catalogue.install_package(ctx, archive, signatures, certs)
        [mount] = [m for pid, _, m in self.catalogue._packages.values() if pid == package_id]
        await self.store.put_installation_object(
            "extension_archive", mount.archive_object, _one(archive.read_bytes())
        )
        handles = (*mount.signature_objects, *mount.certificate_objects)
        for handle, raw in zip(handles, (*signatures, *certs), strict=True):
            await self.store.put_installation_object("extension_signature", handle, _one(raw))
        self.served_files.add_package_objects(mount.identity_digest, handles)
        return package_id

    async def run_context(self, tenant: str, packages: list[PackagePin]) -> TenantContext:
        run_id = self.store.add_run(tenant)
        self.store.pin_packages(run_id, [p.identity_digest for p in packages if p.identity_digest])
        self.pins.runs[run_id] = (tenant, list(packages))
        return run_context(tenant, run_id)

    def tools(self) -> ToolsInternalV1:
        return self.served_tools  # type: ignore[return-value]  # the runner's two reads

    def files(self) -> FilesInternalV1:
        return self.served_files

    async def install_signed(self, where: Path, version: str = "1.0.0") -> PackagePin:
        signed = signed_package(where, sample_manifest(version=version))
        await self.install_package(
            await self.operator_context(), signed.archive, [signed.signature], [signed.certificate]
        )
        return PackagePin(
            package=sample_manifest()["name"], version=version, identity_digest=signed.identity
        )

    def wire(self, service: BoxService) -> None:
        """What ``runner_boxes`` wires, over this install."""
        service.run_pins = self.pins
        service.package_source = RemotePackages(
            self.served_tools,  # type: ignore[arg-type]
            self.served_files,
            chunk_bytes=CHUNK,
        )
        service.trust = RemoteTrust(self.served_tools)  # type: ignore[arg-type]
        service.package_identity = archive_identity  # the real check: these are real packages


# --- RunnerBoxStartSuite --------------------------------------------------------------------------


class BoxStartHarness(KernelInstall):
    kind = "fake"

    async def context(self, tenant: str, kind: Any, role: str | None = None) -> TenantContext:
        return self.store.context(tenant, kind)


@pytest.fixture
def harness() -> BoxStartHarness:
    return BoxStartHarness()


class TestRunnerBoxStart(RunnerBoxStartSuite):
    """M10 section 7 *Box start across M05 and M18*, on the install the tests below start boxes
    from: if the two modules disagree on a handle, this fails before any box is involved."""


# --- the box, end to end --------------------------------------------------------------------------


def _written(daemon: FakeDaemon) -> dict[str, TarFile]:
    return {f"{where}/{f.name}": f for _cid, where, files in daemon.archives for f in files}


@pytest.fixture
async def minting() -> Minting:
    built = Minting()
    await built.start()
    return built


async def _service(minting: Minting, install: KernelInstall) -> tuple[FakeDaemon, Any, BoxService]:
    daemon = FakeDaemon()
    api, service = service_for(daemon, minter=RemoteMinter(FakeVaultInternal(minting.vault)))
    install.wire(service)
    return daemon, api, service


async def test_a_box_with_a_pinned_package_and_a_minted_connection_starts_and_verifies(
    tmp_path: Path, minting: Minting
) -> None:
    """oaf-kernel#185's done-when, over the fakes: neither the minted connection nor the package
    is refused, and the box receives exactly what the kernel's verifier accepts."""
    install = KernelInstall()
    pin = await install.install_signed(tmp_path / "pkg")
    tenant = new_id("ten")
    ctx = await install.run_context(tenant, [pin])
    await minting.plant(tenant, ctx.actor.id, CONNECTION)
    daemon, api, service = await _service(minting, install)
    try:
        wanted = spec(run_id=ctx.actor.id).model_copy(
            update={
                "packages": [pin],
                "minted": [ConnectionRef(connection_id=CONNECTION, route=None)],
            }
        )
        box = await service.start_box(ctx, wanted)
        assert box.status == "running"
        files = _written(daemon)
        directory = mount_directory(pin.identity_digest or "")
        archive = files[f"{directory}/package.oafx"].content
        signature = files[f"{directory}/signature-0.sig"].content
        certificate = files[f"{directory}/certificate-0.cert"].content
        trust = TrustRoot.model_validate_json(files["/oaf/trust/trust.json"].content)
        assert trust == await install.catalogue.get_trust_policy()
        # What the box does at every start: the one verifier, against the runner's trust root.
        with tempfile.TemporaryDirectory(dir=tmp_path) as scratch:
            path = Path(scratch) / "package.oafx"
            path.write_bytes(archive)
            tree = safe_extract(path, Path(scratch) / "tree")
            verified = verify_package(tree, [signature], [certificate], trust)
        assert verified.identity == pin.identity_digest
        # The minted token: one live record of this run, delivered as its tmpfs file.
        (token,) = [m for m in minting.vault.minted if m.run_id == ctx.actor.id]
        assert token.revoked_at is None and token.id.startswith("mnt_")
        assert f"/run/oaf/{minted_file(CONNECTION)}" in files
    finally:
        await service.aclose()
        await api.aclose()


async def test_an_oauth_connection_is_still_refused_and_nothing_is_minted_or_created(
    tmp_path: Path, minting: Minting
) -> None:
    """Phase 3 mints for no OAuth connection (oaf-api#40): M3's ``vault.mint_not_supported``
    reaches the caller unchanged. A failed start revokes exactly the tokens it minted first."""
    install = KernelInstall()
    tenant = new_id("ten")
    ctx = await install.run_context(tenant, [])
    await minting.plant(tenant, ctx.actor.id, CONNECTION)
    await minting.plant(tenant, ctx.actor.id, OAUTH_CONNECTION, mintable=False)
    daemon, api, service = await _service(minting, install)
    try:
        wanted = spec(run_id=ctx.actor.id).model_copy(
            update={
                "minted": [
                    ConnectionRef(connection_id=CONNECTION, route=None),
                    ConnectionRef(connection_id=OAUTH_CONNECTION, route=None),
                ]
            }
        )
        with pytest.raises(ApiError) as refused:
            await service.start_box(ctx, wanted)
        assert refused.value.code == "vault.mint_not_supported"
        assert daemon.containers == {} and daemon.networks == {}
        # The first connection was minted, then revoked by this start; none stays live.
        assert minting.revoked(ctx.actor.id) == [True]
        # Control: the same start without the OAuth connection is admitted.
        alone = wanted.model_copy(update={"minted": wanted.minted[:1]})
        assert (await service.start_box(ctx, alone)).status == "running"
    finally:
        await service.aclose()
        await api.aclose()


async def test_a_corrupted_or_unpinned_object_leaves_no_box(tmp_path: Path) -> None:
    """M18's ``file.integrity_failed`` and ``installation_object.not_pinned`` are
    ``box.package_unavailable``, before anything exists."""
    install = KernelInstall()
    pin = await install.install_signed(tmp_path / "a", "1.0.0")
    other = await install.install_signed(tmp_path / "b", "2.0.0")
    tenant = new_id("ten")
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    install.wire(service)
    try:
        # Unpinned at M18: M9 pins it for start_box and M5, but M18's own record of the run's
        # pins does not, so the archive is refused there.
        ctx = await install.run_context(tenant, [other])
        install.store.pin_packages(ctx.actor.id, [])
        with pytest.raises(ApiError) as refused:
            await service.start_box(
                ctx, spec(run_id=ctx.actor.id).model_copy(update={"packages": [other]})
            )
        assert refused.value.code == "box.package_unavailable"
        # Corrupted behind the recorded digest.
        ctx = await install.run_context(tenant, [pin])
        install.store.corrupt_installation_object("extension_archive", pin.identity_digest or "")
        with pytest.raises(ApiError) as refused:
            await service.start_box(
                ctx, spec(run_id=ctx.actor.id).model_copy(update={"packages": [pin]})
            )
        assert refused.value.code == "box.package_unavailable"
        assert daemon.containers == {} and daemon.networks == {}
        # Control: the intact package starts.
        ctx = await install.run_context(tenant, [other])
        box = await service.start_box(
            ctx, spec(run_id=ctx.actor.id).model_copy(update={"packages": [other]})
        )
        assert box.status == "running"
    finally:
        await service.aclose()
        await api.aclose()


async def test_another_archive_under_the_pinned_handle_is_refused_before_mounting(
    tmp_path: Path,
) -> None:
    """Round 1 P1: M18 answers a different, validly signed archive under the pinned handle, with
    its own correct content digest (recorded at write, so every chunk check passes). The runner
    computes the package identity over the extracted tree and refuses it: nothing is created."""
    install = KernelInstall()
    pin = await install.install_signed(tmp_path / "a", "1.0.0")
    other = await install.install_signed(tmp_path / "b", "2.0.0")
    swapped = install.store._installation[("extension_archive", other.identity_digest or "")]
    await install.store.put_installation_object(
        "extension_archive", pin.identity_digest or "", _one(swapped)
    )
    daemon = FakeDaemon()
    api, service = service_for(daemon)
    install.wire(service)
    try:
        ctx = await install.run_context(new_id("ten"), [pin])
        with pytest.raises(ApiError) as refused:
            await service.start_box(
                ctx, spec(run_id=ctx.actor.id).model_copy(update={"packages": [pin]})
            )
        assert refused.value.code == "box.package_unavailable"
        assert daemon.containers == {} and daemon.networks == {} and daemon.archives == []
        # Control: the package whose archive is its own starts.
        ctx = await install.run_context(ctx.tenant_id, [other])
        box = await service.start_box(
            ctx, spec(run_id=ctx.actor.id).model_copy(update={"packages": [other]})
        )
        assert box.status == "running"
    finally:
        await service.aclose()
        await api.aclose()


# --- M10's phase 3 names with the minter over VaultInternalV1 -------------------------------------


@pytest.fixture
async def remote_harness(minting: Minting) -> AsyncIterator[Phase3Harness]:
    found = Phase3Harness(FakeDaemon(), minting, Packages())
    found.boxes.minter = RemoteMinter(FakeVaultInternal(minting.vault))
    try:
        yield found
    finally:
        await found.boxes.aclose()
        await found.api.aclose()


async def test_minted_credential_expires_within_one_hour_over_the_vault_operations(
    remote_harness: Phase3Harness,
) -> None:
    """M10's name, with ``RemoteMinter``: M3's refusal unchanged, a failure after the mints
    revokes them, and another start's live box keeps its own."""
    await M10RunnerSuite.test_minted_credential_expires_within_one_hour(
        M10RunnerSuite(), remote_harness
    )


# --- the clients, alone ---------------------------------------------------------------------------


class RecordingVault:
    def __init__(self) -> None:
        self.revoked: list[tuple[list[str], str | None, TenantContext | None]] = []
        self.minted: list[tuple[str, TenantContext | None]] = []

    async def mint_for_run(self, request: MintForRun) -> Any:
        self.minted.append((request.connection_id, current_tenant_context.get()))
        raise ApiError("vault.not_bound_to_run", status=403)

    async def revoke_minted(self, request: RevokeMinted) -> MintedRevoked:
        self.revoked.append(
            (list(request.minted_ids), bound_idempotency_key(), current_tenant_context.get())
        )
        return MintedRevoked()


def _mnt(i: int) -> str:
    return "mnt_" + hashlib.sha256(str(i).encode()).hexdigest()[:32]


async def test_revoke_is_keyed_by_the_run_and_exactly_its_ids_and_batched() -> None:
    vault = RecordingVault()
    minter = RemoteMinter(vault)  # type: ignore[arg-type]
    ctx = run_context()
    ids = [_mnt(i) for i in range(70)]

    await minter.revoke_minted(ctx, ids)
    await minter.revoke_minted(ctx, ids)  # a retry of the same revocation
    await minter.revoke_minted(ctx, ids[:3])
    await minter.revoke_minted(run_context(ctx.tenant_id), ids[:3])  # another run

    calls = vault.revoked
    assert [len(i) for i, _, _ in calls] == [64, 6, 64, 6, 3, 3]
    assert calls[0][0] + calls[1][0] == ids
    assert all(c is ctx for _, _, c in calls[:5]) and calls[5][2] is not ctx
    keys = [k for _, k, _ in calls]
    assert None not in keys
    # The retry carries the same keys, so the callee answers it as the same call.
    assert keys[2:4] == keys[0:2]
    # Another batch, another set of ids, or the same ids of another run: another key.
    assert len({keys[0], keys[1], keys[4], keys[5]}) == 4


async def test_mint_forwards_the_runs_credential_and_passes_the_refusal_through() -> None:
    vault = RecordingVault()
    ctx = run_context()
    with pytest.raises(ApiError) as refused:
        await RemoteMinter(vault).mint_for_run(ctx, CONNECTION)  # type: ignore[arg-type]
    assert refused.value.code == "vault.not_bound_to_run"
    assert vault.minted == [(CONNECTION, ctx)]


async def test_the_trust_policy_is_read_with_no_credential_even_inside_a_box_call() -> None:
    """``FakeToolsInternal.get_trust_policy`` refuses a bound credential, as the adapter refuses a
    forwarded one. ``start_box`` runs with the claim's credential bound, so the client clears it."""
    install = KernelInstall()
    with bind_credential(run_context()):
        root = await RemoteTrust(install.served_tools).get_trust_policy()  # type: ignore[arg-type]
        assert current_tenant_context.get() is not None  # restored after the call
    assert root == await install.catalogue.get_trust_policy()
    # The callee refuses a credential: the clearing is what admits the call above.
    with bind_credential(run_context()), pytest.raises(ApiError) as refused:
        await install.served_tools.get_trust_policy(TrustPolicyQuery())
    assert refused.value.code == "auth.credential_kind_not_accepted"


class ScriptedM18:
    """``get_installation_object_for_run`` answering what a test scripts per call; records each
    request so a test can tell how far the client read."""

    def __init__(
        self, data: bytes, *, lie: Any = None, at_most: int | None = None, delay: float = 0.0
    ) -> None:
        self.data = data
        self.lie = lie
        self.at_most = at_most  # answers no more than this per call, however much is asked
        self.delay = delay
        self.asked: list[GetInstallationObjectForRun] = []

    async def get_installation_object_for_run(
        self, request: GetInstallationObjectForRun
    ) -> InstallationObjectChunk:
        self.asked.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        length = min(request.length, self.at_most or request.length)
        chunk: dict[str, Any] = {
            "size": len(self.data),
            "offset": request.offset,
            "content_sha256": hashlib.sha256(self.data).hexdigest(),
            "data": self.data[request.offset : request.offset + length],
        }
        if self.lie is not None:
            self.lie(len(self.asked), chunk)
        return InstallationObjectChunk.model_construct(**chunk)


PACKAGE = "sha256:" + "ab" * 32
DATA = bytes(range(256)) * 40  # 10240 bytes: three chunks of 4096


async def _fetch(m18: ScriptedM18, limit: int = 1 << 20, deadline_s: float = 30.0) -> bytes:
    client = RemotePackages(object(), m18, chunk_bytes=CHUNK, deadline_s=deadline_s)  # type: ignore[arg-type]
    return await client.fetch_object(run_context(), PACKAGE, "extension_archive", PACKAGE, limit)


async def test_an_object_is_read_in_chunks_by_offset_and_checked_whole() -> None:
    m18 = ScriptedM18(DATA)
    assert await _fetch(m18) == DATA
    assert [(r.offset, r.length) for r in m18.asked] == [(0, 4096), (4096, 4096), (8192, 2048)]
    assert {(r.package_digest, r.identity_digest, r.kind) for r in m18.asked} == {
        (PACKAGE, PACKAGE, "extension_archive")
    }


def _set(field: str, value: Any, on: int | None = 2) -> Any:
    """Change ``field`` in the ``on``-th answer, or in every answer for ``on=None``."""

    def lie(call: int, chunk: dict[str, Any]) -> None:
        if on is None or call == on:
            chunk[field] = value

    return lie


def _past_the_size(call: int, chunk: dict[str, Any]) -> None:
    """A size of 10 and a digest that matches the first 4,096 bytes: only the past-the-size check
    stands between the client and returning bytes the object's own size disowns."""
    chunk["size"] = 10
    chunk["content_sha256"] = hashlib.sha256(DATA[:4096]).hexdigest()


@pytest.mark.parametrize(
    ("why", "lie"),
    [
        ("the whole is not the recorded digest", _set("content_sha256", "0" * 64, on=None)),
        ("the digest changes between chunks", _set("content_sha256", "1" * 64)),
        ("the size changes between chunks", _set("size", len(DATA) + 1)),
        ("a chunk answers another offset", _set("offset", 0)),
        ("a chunk brings more than asked", _set("data", DATA[4096 : 4096 + 4097])),
        ("a chunk brings nothing before the end", _set("data", b"", on=1)),
        ("a chunk runs past the size", _past_the_size),
    ],
)
async def test_chunks_that_disagree_are_refused(why: str, lie: Any) -> None:
    m18 = ScriptedM18(DATA, lie=lie)
    with pytest.raises(PackageObjectRejected):
        await _fetch(m18)
    # Refused at the chunk that disagreed, never by reading on to the bound.
    assert len(m18.asked) <= 3, why
    # Control: the same object read honestly.
    assert await _fetch(ScriptedM18(DATA)) == DATA


async def test_short_chunks_are_read_on_until_the_size_bounded_by_bytes_not_calls() -> None:
    """Round 1 P2: a callee answering 1,024 bytes per call for a 10,240-byte object is read to the
    end in ten calls, with the limit exactly the object's size (a call-count bound derived from the
    limit and the asked chunk would stop after four)."""
    m18 = ScriptedM18(DATA, at_most=1024)
    assert await _fetch(m18, limit=len(DATA)) == DATA
    assert [r.offset for r in m18.asked] == list(range(0, len(DATA), 1024))


async def test_a_fetch_past_its_deadline_is_refused() -> None:
    m18 = ScriptedM18(DATA, at_most=1024, delay=0.05)
    with pytest.raises(PackageObjectRejected):
        await _fetch(m18, deadline_s=0.12)
    assert 1 <= len(m18.asked) < 10
    # Control: the same callee, within a deadline that covers it.
    assert await _fetch(ScriptedM18(DATA, at_most=1024, delay=0.01), deadline_s=10) == DATA


async def test_an_object_larger_than_the_limit_is_refused_on_the_first_chunk() -> None:
    m18 = ScriptedM18(DATA)
    with pytest.raises(PackageObjectRejected):
        await _fetch(m18, limit=len(DATA) - 1)
    assert len(m18.asked) == 1
    assert await _fetch(ScriptedM18(DATA), limit=len(DATA)) == DATA


async def test_a_package_mount_names_the_pinned_package_on_every_fetch(tmp_path: Path) -> None:
    """Each object is asked for under its own package's digest, which M18 checks the object
    against: a signature's handle alone is not a pin."""
    install = KernelInstall()
    pin = await install.install_signed(tmp_path / "pkg")
    ctx = await install.run_context(new_id("ten"), [pin])
    asked: list[GetInstallationObjectForRun] = []
    real = install.served_files.get_installation_object_for_run

    async def spy(request: GetInstallationObjectForRun) -> InstallationObjectChunk:
        asked.append(request)
        return await real(request)

    install.served_files.get_installation_object_for_run = spy  # type: ignore[method-assign]
    client = RemotePackages(install.served_tools, install.served_files, chunk_bytes=CHUNK)  # type: ignore[arg-type]
    (mount,) = await client.package_mounts(ctx, [pin])
    for handle in (*mount.signature_objects, *mount.certificate_objects):
        await client.fetch_object(
            ctx, pin.identity_digest or "", "extension_signature", handle, 1 << 20
        )
    assert asked and {r.package_digest for r in asked} == {pin.identity_digest}
    # Another package's digest for the same object is refused by M18.
    with pytest.raises(ApiError) as refused:
        await client.fetch_object(
            ctx, "sha256:" + "cd" * 32, "extension_signature", mount.signature_objects[0], 1 << 20
        )
    assert refused.value.code == "installation_object.not_pinned"
