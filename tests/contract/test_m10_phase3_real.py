# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""P3-2e on a **real** Docker daemon: minted credentials, package mounts and the trust root.

**Docker-marked and deselected by default**, like ``test_m10_real.py``; the ``box-tests`` job
selects them on purpose and fails on a skip or a short collection:

```
uv run pytest tests/contract/test_m10_phase3_real.py -m docker -v
```

The kernel's two phase 3 names (``M10RunnerSuite``) run against the real ``BoxService`` and
``DockerBackend`` on BusyBox boxes, with the kernel's ``FakeVault`` minting and M5/M9/M18 held in
memory (``tests.phase3_doubles``). The rest measure, from **inside** a real box as its own
unprivileged user, what ``tests/packages/test_mounts.py`` can only read from the create body: that
the package and trust mounts can be read and not changed, that the venvs tmpfs takes an executable
file where ``/tmp`` refuses one, and that a minted token is in its tmpfs file and not in ``Env``.
Each "cannot" has a control in the same box that "can", so a probe that could never succeed would
fail its control rather than pass. One box is started through the production clients
(``oaf_runner.clients``, oaf-kernel#185) over the kernel's callee fakes, with a signed package.
"""

import asyncio
import json
import os
import secrets
from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import Box, Limits
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import M10RunnerSuite

from oaf_runner.backends.docker import LABEL_INSTALL, LABEL_RUNNER, MANAGED_LABEL, DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.broker.minted import minted_env, minted_file
from oaf_runner.packages.mounts import mount_directory
from tests.boxes.doubles import run_context, spec
from tests.phase3_doubles import TRUST, Minting, Packages, Phase3Harness, archive_for

pytestmark = pytest.mark.docker

PROBE_IMAGE = os.environ.get("OAF_TEST_BOX_IMAGE", "busybox:1.36")
# A pool of its own, apart from the other real files', so none competes for subnets.
TEST_POOL = os.environ.get("OAF_TEST_PHASE3_SUBNET_POOL", "172.31.208.0/20")
LIMITS = Limits(cpu=1, memory_mb=256, disk_mb=64, run_time_s=3600)
BOX_USER = "10001:10001"
RUNNER_ID = f"oaf-probe-p3-{secrets.token_hex(4)}"
INSTALL_ID = f"oaf-probe-p3-install-{secrets.token_hex(4)}"
OWNED = [MANAGED_LABEL, f"{LABEL_RUNNER}={RUNNER_ID}", f"{LABEL_INSTALL}={INSTALL_ID}"]
DIGEST = "sha256:" + "c4" * 32
PIN = PackagePin(package="acme.tools", version="1.0.0", identity_digest=DIGEST)
CONNECTION = "con_" + "3d" * 16

NAMES = (
    "test_minted_credential_expires_within_one_hour",
    "test_package_mount_refused_when_digest_not_in_run_pins",
)


def docker_host() -> str:
    return os.environ.get("OAF_TEST_DOCKER_HOST", "unix:///var/run/docker.sock")


@pytest.fixture(scope="module", autouse=True)
def daemon_is_there() -> None:
    """Fail, do not skip: a file selected with ``-m docker`` was selected on purpose."""

    async def ping() -> bool:
        api = DockerApi(docker_host())
        try:
            return await api.ping()
        finally:
            await api.aclose()

    assert asyncio.run(ping()), f"no Docker daemon at {docker_host()}"


def probe_spec(*, run_id: str, fencing: int = 1, **_: Any):  # type: ignore[no-untyped-def]
    return spec(run_id=run_id, fencing=fencing, image=PROBE_IMAGE, limits=LIMITS, with_engine=False)


@pytest.fixture
async def harness() -> AsyncIterator[Phase3Harness]:
    api = DockerApi(docker_host())
    backend = DockerBackend(
        api,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
        subnet_pool=TEST_POOL,
        subnet_prefix=28,
        broker_container="",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=BOX_USER,
        pids_limit=64,
        box_command=["sleep", "900"],
        venv_mb=32,
    )
    minting = Minting()
    await minting.start()
    built = Phase3Harness(
        None,
        minting,
        Packages(),
        api=api,
        backend=backend,
        image=PROBE_IMAGE,
        make_spec=probe_spec,
    )
    try:
        yield built
    finally:
        await built.boxes.aclose()
        for box in await backend.list_boxes():
            await backend.destroy_box(box)
        for container in await api.list_containers(OWNED):
            await api.remove_container(str(container["Id"]))
        for network in await api.list_networks(OWNED):
            await api.remove_network(str(network["Id"]))
        await api.aclose()


def _ref(harness: Phase3Harness, box: Box) -> str:
    record = next(r for r in harness.boxes.store.all() if r.box.id == box.id)
    return record.backend.ref


async def sh(harness: Phase3Harness, box: Box, script: str) -> tuple[int, str]:
    """``script`` in the box, as the box's own user (an exec with no ``User``)."""
    code, output = await harness.api.exec_run(_ref(harness, box), ["sh", "-c", script])
    return code, output.decode(errors="replace")


class TestM10Phase3Real:
    """The suite's phase 3 names, each run by the suite's own code on a real daemon."""


def _delegate(name: str) -> Any:
    async def run(self: object, harness: Phase3Harness) -> None:
        await getattr(M10RunnerSuite, name)(M10RunnerSuite(), harness)

    run.__name__ = name
    return run


for _name in NAMES:
    setattr(TestM10Phase3Real, _name, _delegate(_name))


async def test_trust_root_mount_is_read_only_and_from_runner(harness: Phase3Harness) -> None:
    box = await harness.start_box_with_packages([PIN], [PIN])
    directory = mount_directory(DIGEST)
    archive = f"{directory}/package.oafx"
    trust = "/oaf/trust/trust.json"

    # The box user reads both: the trust root the runner read, and the package's own bytes.
    code, out = await sh(harness, box, f"cat {trust}")
    assert code == 0 and json.loads(out) == json.loads(TRUST.model_dump_json())
    code, out = await sh(harness, box, f"cat {archive}")
    assert code == 0 and out.encode() == archive_for(DIGEST)
    code, out = await sh(harness, box, f"stat -c '%u %a' {trust} {archive} /oaf/trust {directory}")
    assert code == 0 and out.split() == ["0", "444", "0", "444", "0", "555", "0", "555"]

    # ...and changes nothing: no write, append, new file, rename, removal or mode change.
    for attempt in (
        f"echo x > {trust}",
        f"echo x >> {archive}",
        "touch /oaf/trust/other.json",
        f"touch {directory}/planted.sig",
        "mkdir /oaf/packages/planted",
        f"mv {archive} {archive}.old",
        f"rm -f {trust}",
        f"chmod 0666 {trust}",
        "chmod 0777 /oaf/packages",
    ):
        code, _ = await sh(harness, box, attempt)
        assert code != 0, attempt
    code, out = await sh(harness, box, f"cat {trust}")
    assert json.loads(out) == json.loads(TRUST.model_dump_json())
    code, _ = await sh(harness, box, f"test -f {archive}.old || test -f /oaf/trust/other.json")
    assert code != 0

    # The control: the same user writes its own scratch space, so the probes above can succeed.
    code, _ = await sh(harness, box, "echo x > /tmp/probe && cat /tmp/probe")
    assert code == 0


async def test_every_staged_path_has_its_owner_and_mode_in_the_box(
    harness: Phase3Harness,
) -> None:
    """The whole of what a box start stages, read from inside the box: every path under
    ``/run/oaf`` and ``/oaf``, its owner, group and mode, and nothing else. Two writer execs (root's
    for the mounts, the box user's for its files) must leave exactly what one exec per file did."""
    box = await harness.start_box_with_packages([PIN], [PIN])
    directory = mount_directory(DIGEST)
    code, out = await sh(
        harness, box, "find /run/oaf /oaf -mindepth 1 -exec stat -c '%n %u %g %a' {} + | sort"
    )
    assert code == 0, out
    assert out.splitlines() == sorted(
        [
            "/oaf/packages 0 0 555",
            f"{directory} 0 0 555",
            f"{directory}/certificate-0.cert 0 0 444",
            f"{directory}/package.oafx 0 0 444",
            f"{directory}/signature-0.sig 0 0 444",
            "/oaf/trust 0 0 555",
            "/oaf/trust/trust.json 0 0 444",
            "/run/oaf/fencing 10001 10001 400",
            "/run/oaf/run_token 10001 10001 400",
        ]
    )


async def test_the_venvs_tmpfs_takes_an_executable_file_where_tmp_refuses_one(
    harness: Phase3Harness,
) -> None:
    box = await harness.start_box_with_packages([PIN], [PIN])
    script = "printf '#!/bin/sh\\necho ran\\n' > {0}/run.sh && chmod 0700 {0}/run.sh && {0}/run.sh"
    code, out = await sh(harness, box, script.format("/tmp/oaf/venvs"))
    assert (code, out.strip()) == (0, "ran")
    code, out = await sh(harness, box, "stat -c '%u %a' /tmp/oaf/venvs")
    assert code == 0 and out.split() == ["10001", "700"]
    # The control: /tmp is noexec, so the same file there does not run.
    code, _ = await sh(harness, box, script.format("/tmp"))
    assert code != 0


async def test_a_minted_token_is_in_its_tmpfs_file_and_never_in_the_environment(
    harness: Phase3Harness,
) -> None:
    box = await harness.start_box_minting([CONNECTION])
    (token,) = [m for m in harness.minting.vault.minted if m.run_id == box.run_id]
    value = harness.minting.vault._open_minted(token).decode()
    path = f"/run/oaf/{minted_file(CONNECTION)}"
    code, out = await sh(harness, box, f'cat "${minted_env(CONNECTION)}"')
    assert code == 0 and json.loads(out)["value"] == value
    code, out = await sh(harness, box, f"stat -c '%u %a' {path}")
    assert code == 0 and out.split() == ["10001", "400"]
    inspected = await harness.api.inspect_container(_ref(harness, box))
    assert value not in json.dumps(inspected)
    assert f"{minted_env(CONNECTION)}={path}" in inspected["Config"]["Env"]


async def test_a_box_without_packages_or_minted_tokens_has_none_of_their_mounts(
    harness: Phase3Harness,
) -> None:
    run_id = new_id("run")
    box = await harness.boxes.start_box(
        run_context(harness.tenant("A"), run_id), probe_spec(run_id=run_id)
    )
    code, _ = await sh(harness, box, "test -e /oaf || test -e /tmp/oaf/venvs")
    assert code != 0
    code, _ = await sh(harness, box, "ls /run/oaf | grep -q minted")
    assert code != 0


async def test_a_box_started_through_the_production_clients_holds_the_signed_package(
    harness: Phase3Harness, tmp_path: Any
) -> None:
    """oaf-kernel#185 on a real daemon: ``RemoteMinter``, ``RemotePackages`` (chunked) and
    ``RemoteTrust`` over the kernel's callee fakes. The box user reads, from inside the box, the
    very bytes M5 installed and M18 stored, the trust root M5 answers, and the minted token."""
    import hashlib

    from oaf_kernel.contracts.m10_runner import ConnectionRef
    from oaf_kernel.fakes.m03_vault import FakeVaultInternal

    from oaf_runner.clients import RemoteMinter
    from tests.test_box_start_clients import KernelInstall

    install = KernelInstall()
    pin = await install.install_signed(tmp_path / "pkg")
    tenant = harness.tenant("A")
    ctx = await install.run_context(tenant, [pin])
    await harness.minting.plant(tenant, ctx.actor.id, CONNECTION)
    harness.boxes.minter = RemoteMinter(FakeVaultInternal(harness.minting.vault))
    install.wire(harness.boxes)
    wanted = probe_spec(run_id=ctx.actor.id).model_copy(
        update={"packages": [pin], "minted": [ConnectionRef(connection_id=CONNECTION, route=None)]}
    )
    box = await harness.boxes.start_box(ctx, wanted)

    directory = mount_directory(pin.identity_digest or "")
    (archive,) = [
        b for (k, h), b in install.store._installation.items() if k == "extension_archive"
    ]
    code, out = await sh(harness, box, f"sha256sum {directory}/package.oafx")
    assert code == 0 and out.split()[0] == hashlib.sha256(archive).hexdigest()
    code, out = await sh(harness, box, f"ls {directory}")
    assert code == 0 and sorted(out.split()) == [
        "certificate-0.cert",
        "package.oafx",
        "signature-0.sig",
    ]
    code, out = await sh(harness, box, "cat /oaf/trust/trust.json")
    trust = (await install.catalogue.get_trust_policy()).model_dump_json()
    assert code == 0 and json.loads(out) == json.loads(trust)
    (token,) = [m for m in harness.minting.vault.minted if m.run_id == ctx.actor.id]
    code, out = await sh(harness, box, f'cat "${minted_env(CONNECTION)}"')
    assert (
        code == 0 and json.loads(out)["value"] == harness.minting.vault._open_minted(token).decode()
    )


def test_the_names_are_exactly_the_suites_phase_3_box_names() -> None:
    wanted = {
        n
        for n in dir(M10RunnerSuite)
        if n.startswith("test_") and ("minted" in n or "package_mount" in n)
    }
    assert wanted == set(NAMES)
