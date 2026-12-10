# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""P3-2e's doubles: what ``start_box`` reads for minted credentials and package mounts.

* **Minting** is the kernel's ``FakeVault`` (``mint_for_run``, ``revoke_minted``): a token per call,
  an hour, an ``mnt_`` record per token, M3's refusals (``vault.not_bound_to_run`` for a connection
  not bound to the run, ``vault.mint_not_supported`` for one that cannot mint -- every OAuth
  connection in phase 3). Nothing about it is planted here but the bindings.
* **Package mounts** are ``Packages``: M9's run pins by run, M5's mounts by identity digest and
  M18's objects by handle, all in memory, and the trust root M5 answers. Each records what it was
  asked, so a test can tell "refused before anything was read" from "read, then refused".

``Phase3Harness`` is the ``M10Harness`` subset the kernel's two phase 3 names drive
(``test_minted_credential_expires_within_one_hour``,
``test_package_mount_refused_when_digest_not_in_run_pins``), on the real ``BoxService`` and
``DockerBackend`` over ``FakeDaemon``.
"""

import hashlib
import secrets
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any, Literal

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m03_vault import MintedCredential, SecretValue
from oaf_kernel.contracts.m05_tools import CertifiedPackageMount, PackageMount, TrustRoot
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, PackagePin, RunPins
from oaf_kernel.contracts.m10_runner import BackendBox, Box, BoxSpec, ConnectionRef, Limits
from oaf_kernel.contracts.m18_files import InstallationObjectKind
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.service import BoxService, NullBrokerControl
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

MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
ROOT = "sha256:" + "5a" * 32
TRUST = TrustRoot(pinned_roots=frozenset({ROOT}))


def session_context(tenant_id: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant_id,
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=secrets.token_hex(32),
        source="system",
        request_id=new_id("req"),
    )


class Minting:
    """``FakeVault`` with tenants keyed and connections planted, and the bookkeeping the suite's
    ``minted_revoked`` and ``minted_for`` read."""

    def __init__(self) -> None:
        self.vault = FakeVault()
        self._keyed: set[str] = set()
        self._connection_of: dict[str, str] = {}  # secret id -> connection id

    async def start(self) -> None:
        await self.vault.create_initial_master_key()

    async def plant(
        self, tenant_id: str, run_id: str, connection_id: str, *, mintable: bool = True
    ) -> None:
        if tenant_id not in self._keyed:
            row = self.vault.plant_lifecycle_row(op="create", tenant=tenant_id, by="setup")
            await self.vault.create_tenant_key_for(None, row)
            self._keyed.add(tenant_id)
        secret = await self.vault.create_secret(
            session_context(tenant_id),
            f"{connection_id}-{run_id}",
            SecretValue(kind="api_key", fields={"api_key": "planted-" + secrets.token_hex(8)}),
        )
        self._connection_of[secret.id] = connection_id
        self.vault.bind(run_id, connection_id, secret.id, mintable=mintable)

    def revoked(self, run_id: str) -> list[bool]:
        return [m.revoked_at is not None for m in self.vault.minted if m.run_id == run_id]

    def live_for(self, run_id: str) -> dict[str, datetime]:
        return {
            self._connection_of[m.secret_id]: m.expires_at
            for m in self.vault.minted
            if m.run_id == run_id and m.revoked_at is None
        }


class StubMinter:
    """A minter answering what a test sets: for the refusals M3 itself never makes (a token past
    the hour, a token with no record), and counting revokes."""

    def __init__(self, expires_at: datetime, minted_id: str | None = "mnt_planted") -> None:
        self.expires_at = expires_at
        self.minted_id = minted_id
        self.minted: list[str] = []
        self.revoked: list[list[str]] = []

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
        self.minted.append(connection_id)
        ident = None if self.minted_id is None else f"{self.minted_id}_{len(self.minted)}"
        return MintedCredential(
            value=SecretStr("minted-planted-" + secrets.token_hex(8)),
            expires_at=self.expires_at,
            id=ident,
        )

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        self.revoked.append(list(minted_ids))


def envelope_handle(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def archive_for(identity: str) -> bytes:
    return b"planted archive of " + identity.encode()


class Packages:
    """M9's run pins, M5's mounts and trust root, and M18's installation objects, in memory."""

    def __init__(self) -> None:
        self.pins: dict[str, list[PackagePin]] = {}
        self.mounts: dict[str, PackageMount] = {}
        self.objects: dict[str, bytes] = {}
        self.trust: TrustRoot = TRUST
        self.pins_asked: list[str] = []
        self.mounts_asked: list[list[str | None]] = []
        self.fetched: list[tuple[str, str]] = []
        self.fail_fetch: set[str] = set()
        # Package identity digest -> the handles of its own objects (M18's ownership check).
        self.owned: dict[str, set[str]] = {}

    def plant(self, pin: PackagePin, *, certificates: int = 1, signatures: int = 1) -> None:
        """M5's stored package for ``pin``: its archive, signatures and certificates in M18, under
        the handles oaf-api records (the archive by the identity digest, each envelope as
        ``sha256:`` and the hex of its bytes)."""
        assert pin.identity_digest is not None
        tag = hashlib.sha256(pin.identity_digest.encode()).hexdigest()[:12]
        sig_bytes = [f"planted signature {tag} {i}".encode() for i in range(signatures)]
        cert_bytes = [f"planted certificate {tag} {i}".encode() for i in range(certificates)]
        sigs = tuple(envelope_handle(b) for b in sig_bytes)
        certs = tuple(envelope_handle(b) for b in cert_bytes)
        archive = pin.identity_digest
        self.objects[archive] = archive_for(pin.identity_digest)
        for handle, raw in zip((*sigs, *certs), (*sig_bytes, *cert_bytes), strict=True):
            self.objects[handle] = raw
        self.owned[pin.identity_digest] = {archive, *sigs, *certs}
        fields: dict[str, Any] = {
            "package": pin.package,
            "package_version": pin.version,
            "identity_digest": pin.identity_digest,
            "archive_object": archive,
            "signature_objects": sigs,
        }
        self.mounts[pin.identity_digest] = (
            CertifiedPackageMount(**fields, certificate_objects=certs)
            if certs
            else PackageMount(**fields)
        )

    def pin_run(self, run_id: str, pins: Sequence[PackagePin]) -> None:
        self.pins[run_id] = list(pins)

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        self.pins_asked.append(run_id)
        if ctx.actor.id != run_id:
            raise ApiError("run.not_found", status=404)
        # A run of its own always has pins, as M9 answers; one never pinned here pins nothing.
        return RunPins(
            definition=DefinitionRef(kind="agent", id=new_id("agt"), version=1),
            packages=self.pins.get(run_id, []),
            image_versions={},
            expression_language_version=None,
        )

    async def package_mounts(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> list[PackageMount]:
        self.mounts_asked.append([p.identity_digest for p in packages])
        found = []
        for package in packages:
            mount = self.mounts.get(package.identity_digest or "")
            if mount is None:
                raise ApiError("package.not_found", status=404)
            found.append(mount)
        return found

    async def fetch_object(
        self,
        ctx: TenantContext,
        package_digest: str,
        kind: InstallationObjectKind,
        handle: str,
        limit: int,
    ) -> bytes:
        self.fetched.append((kind, handle))
        if handle not in self.owned.get(package_digest, set()):
            raise ApiError("installation_object.not_pinned", status=403)
        if handle in self.fail_fetch or handle not in self.objects:
            raise ApiError("installation_object.not_found", status=404)
        data = self.objects[handle]
        return data[: limit + 1]

    async def get_trust_policy(self) -> TrustRoot:
        return self.trust

    async def archive_identity(self, data: bytes) -> str:
        """The planted archives are not real packages, so their identity is looked up: the
        digest whose planted archive these bytes are, or none."""
        for identity, archive in self.objects.items():
            if archive == data and identity.startswith("sha256:") and identity in self.mounts:
                return identity
        return "sha256:" + "0" * 64


def service_for(
    daemon: FakeDaemon | None,
    *,
    minter: Any = None,
    packages: Packages | None = None,
    broker: Any = None,
    api: DockerApi | None = None,
    backend: DockerBackend | None = None,
    image: str = AGENT_IMAGE,
) -> tuple[DockerApi, BoxService]:
    """The real ``BoxService`` on a ``DockerBackend``: over ``daemon`` (the fake), or over the
    ``api`` and ``backend`` a real-daemon test built."""
    if api is None:
        assert daemon is not None
        api = DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
    if backend is None:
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
            venv_mb=64,
        )
    service = BoxService(
        backend,
        tokens=StubBrokerTokens(),
        allowed_images={image},
        maximum_limits=MAXIMUM,
        box_broker_url="http://broker:8080",
        store=BoxStore(),
        broker=broker if broker is not None else RecordingBrokerControl(),
        minter=minter,
        run_pins=packages,
        package_source=packages,
        trust=packages,
    )
    if packages is not None:
        service.package_identity = packages.archive_identity
    return api, service


class Phase3Harness:
    """The kernel suite's phase 3 steps (``M10Harness``): over ``FakeDaemon`` by default, or over
    a real daemon's ``api`` and ``backend`` with that test's own spec (``make_spec``)."""

    kind = "fake-daemon"

    def __init__(
        self,
        daemon: FakeDaemon | None,
        minting: Minting,
        packages: Packages,
        *,
        api: DockerApi | None = None,
        backend: DockerBackend | None = None,
        image: str = AGENT_IMAGE,
        make_spec: Callable[..., BoxSpec] = spec,
    ) -> None:
        self.daemon = daemon  # type: ignore[assignment]
        self.minting = minting
        self.packages = packages
        self.api, self.boxes = service_for(
            daemon,
            minter=minting.vault,
            packages=packages,
            api=api,
            backend=backend,
            image=image,
            broker=NullBrokerControl() if api is not None else None,
        )
        self.backend: DockerBackend = self.boxes.backend  # type: ignore[assignment]
        self._spec = make_spec
        self._tenants: dict[str, str] = {}
        self._contexts: dict[str, TenantContext] = {}

    def tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    def _context(self, tenant: str, run_id: str) -> TenantContext:
        if run_id not in self._contexts:
            self._contexts[run_id] = run_context(self.tenant(tenant), run_id)
        return self._contexts[run_id]

    async def start_box_minting(
        self,
        connection_ids: Sequence[str],
        tenant: str = "A",
        *,
        unbound: Sequence[str] = (),
        run_id: str | None = None,
        fencing: int = 1,
    ) -> Box:
        run = run_id or new_id("run")
        ctx = self._context(tenant, run)
        for connection_id in connection_ids:
            if connection_id not in unbound:
                await self.minting.plant(ctx.tenant_id, run, connection_id)
        wanted = self._spec(run_id=run, fencing=fencing).model_copy(
            update={"minted": [ConnectionRef(connection_id=c, route=None) for c in connection_ids]}
        )
        return await self.boxes.start_box(ctx, wanted)

    async def fail_next_backend(self, operation: Literal["create_network", "create_box"]) -> None:
        """The backend's next ``create_box`` refuses with ``box.start_failed``, as the kernel
        fake's ``fail_backend`` does. (A daemon's own refusal reaches ``start_box``'s caller as
        the backend's ``DockerError``, unchanged from phase 2; the revocation that follows is the
        same either way, and ``test_minted.py`` measures it with the daemon refusing too.)"""
        assert operation == "create_box"
        real = self.backend.create_box

        async def refuse_once(spec: Any, network: Any) -> BackendBox:
            self.backend.create_box = real  # type: ignore[method-assign]
            raise ApiError("box.start_failed", status=503)

        self.backend.create_box = refuse_once  # type: ignore[method-assign]

    async def minted_revoked(self, run_id: str) -> list[bool]:
        return self.minting.revoked(run_id)

    async def minted_for(self, box: Box) -> dict[str, datetime]:
        return self.minting.live_for(box.run_id)

    async def start_box_with_packages(
        self, packages: Sequence[PackagePin], pins: Sequence[PackagePin], tenant: str = "A"
    ) -> Box:
        run = new_id("run")
        ctx = self._context(tenant, run)
        self.packages.pin_run(run, pins)
        for pin in (*packages, *pins):
            if pin.identity_digest is not None and pin.identity_digest not in self.packages.mounts:
                self.packages.plant(pin)
        wanted = self._spec(run_id=run).model_copy(update={"packages": list(packages)})
        return await self.boxes.start_box(ctx, wanted)

    async def held(self) -> list[BackendBox]:
        return await self.backend.list_boxes()
