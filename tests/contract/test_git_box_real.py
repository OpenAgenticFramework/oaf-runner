# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A real box clones and pushes through the real broker, and nothing in it holds the token
(oaf-runner#39, slice 2 S14; plan section 1 *Outside the API*). The same rig runs exit check E8's
provider form (oaf-runner#4): a box calls its model route at ``OAF_PROVIDER_BASE_URL`` with busybox
``wget``, the provider receives the run's key, and the same scans find no form of it in the box.

**These need a Docker host and are deselected by default** (``-m "not docker"``), like
``test_m10_real.py``. Run them on a development machine with memory to spare, never on a
constrained one:

```
uv run pytest tests/contract/test_git_box_real.py -m docker -v
```

What is real: a box made by ``DockerBackend.create_box`` (read-only root, the ``/w`` workspace
tmpfs, ``HOME=/w/home``, the box user), a ``git`` inside it, the broker's listener and request
path, and the kernel's ``FakeGitHub`` (``git http-backend``) behind it, which accepts only
``Basic base64("x-access-token:<token>")``. The broker runs in this process, bound to the host's
address on a test network the box is on; the upstream address is mapped to ``FakeGitHub`` by the
broker harness's backend, so the address check runs as in production.

**The test network is not the per-run network.** It is a plain bridge, so the box can reach a
broker in this process; the per-run network's isolation is ``test_m10_real.py``'s subject. What
this file claims is about the token: the box clones and pushes its run branch with no secret in
it, is refused ``main`` at the broker, and the scan finds none of the secret's forms.

**The scan never runs in the box with the secret in hand.** Its needles would be in its own
command line or environment, and so in ``/proc`` -- the scan would find itself. Instead the box's
``/proc/*/environ``, ``/proc/*/cmdline`` and a tar of its readable filesystem (``/w``, ``/tmp``,
``/run`` and ``/``, less ``/proc``, ``/sys`` and ``/dev``) are copied out through ``exec`` and
searched here.

**Processes are scanned while git runs**, not only after: a leak in a git process's arguments or
environment lives only as long as the process. ``GatedRelay`` holds the push's first upstream
request, so git is alive and waiting when ``/proc`` is copied; the copy must show that git (its
``push``/``origin`` arguments), or it proves nothing.

**It is proven to bite**, twice: a control git run with the ``Basic`` form in its **environment**
must be reported by the live scan, taken the same way; and a control box with the form planted in
``/w/home/.netrc`` must be reported by the file scan. A marker the run wrote into ``/w`` must be in
the copy, so an empty copy cannot pass as a clean one.

The box image needs ``git`` and ``sh`` and must declare no ``VOLUME``: ``OAF_TEST_GIT_IMAGE``, by
default ``oaf-probe-git:local``, which the box-tests job builds from ``alpine:3.20`` with ``apk add
git``. The test gives the box ``sleep`` as its entry point.
"""

import asyncio
import base64
import ipaddress
import json
import os
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m07_engines import run_branch
from oaf_kernel.contracts.m10_runner import Limits, NetworkHandle, ResolvedBoxSpec, RouteBinding
from oaf_kernel.testing.fake_github import FakeGitHub
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.backends import docker as docker_module
from oaf_runner.backends.docker import (
    LABEL_INSTALL,
    LABEL_MANAGED,
    LABEL_RUN,
    LABEL_RUNNER,
    MANAGED_BY,
    DockerBackend,
)
from oaf_runner.backends.docker_api import DockerApi, NotFound
from oaf_runner.boxes.service import provider_base_url
from oaf_runner.broker.server import Listener, serve
from tests.boxes.doubles import spec
from tests.broker_harness import Sink, World, world
from tests.support import Reply
from tests.test_git_routes import GH_GIT, GIT, REPO, _all_forms

pytestmark = pytest.mark.docker

# Built by the box-tests job (``FROM alpine:3.20`` + ``apk add git``). Not ``alpine/git``: it
# declares ``VOLUME /git``, and ``create_box`` refuses an image with a volume, as it should.
GIT_IMAGE = os.environ.get("OAF_TEST_GIT_IMAGE", "oaf-probe-git:local")
# A /28 of its own, outside test_m10_real's pool, so neither file's leftovers collide.
TEST_SUBNET = os.environ.get("OAF_TEST_GIT_SUBNET", "172.31.237.0/28")
UPSTREAM_ADDRESS = "151.101.6.6"
BOX_USER = "10001:10001"
LIMITS = Limits(cpu=1, memory_mb=1024, disk_mb=256, run_time_s=600, workspace_mb=256)
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=3600, workspace_mb=2048)
PREFIX = "oaf-probe-git"
# This run's own runner and installation ids: the backend selects only objects carrying both, so
# the test network below is labelled with them, and nothing another stack made is ever selected.
RUNNER_ID = f"oaf-probe-git-{secrets.token_hex(4)}"
INSTALL_ID = f"oaf-probe-git-install-{secrets.token_hex(4)}"


def docker_host() -> str:
    return os.environ.get("OAF_TEST_DOCKER_HOST", "unix:///var/run/docker.sock")


@pytest.fixture(scope="module", autouse=True)
def daemon_is_there() -> None:
    """Fail, do not skip: a file selected with ``-m docker`` was selected on purpose. A plain
    fixture with its own short loop: an async module-scoped fixture would need a module-scoped
    event loop, and the tests here run on function-scoped ones."""

    async def ping() -> bool:
        api = DockerApi(docker_host())
        try:
            return await api.ping()
        finally:
            await api.aclose()

    assert asyncio.run(ping()), f"no Docker daemon at {docker_host()}"


class Rig:
    """The test network, the backend that makes boxes on it, the broker world and the forge."""

    def __init__(self, api: DockerApi, w: World, forge: FakeGitHub, tmp: Path) -> None:
        self.api = api
        self.w = w
        self.forge = forge
        self.tmp = tmp
        self.network_id = ""
        self.gateway = ""
        self.boxes: list[str] = []
        self.backend = DockerBackend(
            api,
            subnet_pool=TEST_SUBNET,
            subnet_prefix=28,
            broker_container="",
            box_broker_url="http://unused:8080",
            box_api_url="http://unused:8081",
            box_user=BOX_USER,
            pids_limit=256,
            box_command=["600"],
            runner_id=RUNNER_ID,
            install_id=INSTALL_ID,
        )

    async def network(self) -> None:
        subnet = ipaddress.ip_network(TEST_SUBNET)
        self.gateway = str(next(subnet.hosts()))
        self.network_id = await self.api.create_network(
            {
                "Name": f"{PREFIX}-{secrets.token_hex(3)}",
                "Driver": "bridge",
                "Internal": False,  # see the module doc: the host's listener must be reachable
                "Attachable": False,
                "IPAM": {"Config": [{"Subnet": TEST_SUBNET, "Gateway": self.gateway}]},
                "Labels": {
                    LABEL_MANAGED: MANAGED_BY,
                    LABEL_RUNNER: RUNNER_ID,
                    LABEL_INSTALL: INSTALL_ID,
                    LABEL_RUN: "probe",
                },
            }
        )

    async def box(
        self,
        run_id: str,
        broker_token: str,
        injected: dict[str, SecretValue] | None = None,
        provider_base_url: str | None = None,
    ) -> tuple[str, str]:
        """A box made by ``DockerBackend.create_box``, with ``sleep`` as its entry point."""
        resolved = ResolvedBoxSpec.resolve(
            spec(run_id=run_id, image=GIT_IMAGE, limits=LIMITS), MAXIMUM
        )
        self.backend.stage_run(
            run_id,
            SecretStr(broker_token),
            injected=injected,
            provider_base_url=provider_base_url,
        )
        box = await self.backend.create_box(resolved, NetworkHandle(network_id=self.network_id))
        self.boxes.append(box.ref)
        assert box.address, "the box has no address on the test network"
        return box.ref, box.address

    async def sh(self, ref: str, script: str, env: dict[str, str] | None = None) -> tuple[int, str]:
        code, out = await self.api.exec_run(ref, ["sh", "-c", script], env or {})
        return code, out.decode(errors="replace")

    async def copy_out(self, ref: str) -> bytes:
        """What the scan reads: every process's environment and command line, and a tar of the
        box's readable files. Copied out; the needles never enter the box."""
        script = (
            "cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null; "
            "tar -cf - /w /tmp /run 2>/dev/null; "
            "tar -cf - --exclude=./proc --exclude=./sys --exclude=./dev -C / . 2>/dev/null; "
            "true"
        )
        _code, out = await self.api.exec_run(ref, ["sh", "-c", script])
        return out

    async def copy_out_processes(self, ref: str) -> bytes:
        """Every live process's environment and command line, copied out."""
        script = "cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null; true"
        _code, out = await self.api.exec_run(ref, ["sh", "-c", script])
        return out

    async def during_git(
        self, relay: "GatedRelay", ref: str, script: str, env: dict[str, str]
    ) -> "Held":
        """Run ``script`` in the box with every upstream request it makes held, and copy the
        box's processes out at **each** hold, while git is alive and waiting on that request."""
        relay.armed = True
        task = asyncio.create_task(self.sh(ref, script, env))
        copies: list[tuple[str, bytes]] = []
        try:
            while True:
                getter = asyncio.ensure_future(relay.held.get())
                done, _ = await asyncio.wait(
                    {getter, task}, timeout=60, return_when=asyncio.FIRST_COMPLETED
                )
                if getter not in done:
                    getter.cancel()
                    assert done, "git neither made a request nor finished in 60 s"
                    break
                line, release = getter.result()
                try:
                    copies.append((line, await self.copy_out_processes(ref)))
                finally:
                    release.set()
        finally:
            relay.armed = False
        async with asyncio.timeout(60):
            result = await task
        return Held(copies, result)

    async def cleanup(self) -> None:
        for ref in self.boxes:
            await self.api.remove_container(ref)
        if self.network_id:
            await self.api.remove_network(self.network_id)


@pytest.fixture
async def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Rig]:
    # The image's entry point is ``git``: the box gets ``sleep 600`` instead, and nothing else of
    # what ``create_box`` asks the daemon for changes.
    original = docker_module.container_config

    def sleeping(*args: Any, **kwargs: Any) -> dict[str, Any]:
        body = original(*args, **kwargs)
        body["Entrypoint"] = ["sleep"]
        return body

    monkeypatch.setattr(docker_module, "container_config", sleeping)
    api = DockerApi(docker_host())
    (tmp_path / "forge").mkdir()
    forge = FakeGitHub(root=tmp_path / "forge")
    async with world() as w:
        built = Rig(api, w, forge, tmp_path)
        try:
            await built.network()
            yield built
        finally:
            await built.cleanup()
            await api.aclose()


def found(copy: bytes, forms: list[str]) -> list[str]:
    return [form for form in forms if form.encode() in copy]


async def test_clone_and_push_through_broker_with_token_absent_from_box(rig: Rig) -> None:
    spec_ = replace(GH_GIT, addresses=(UPSTREAM_ADDRESS,))
    run = await rig.w.broker_run(routes=(spec_,), bind=False)
    secret = await rig.w.route_secret("ghc.github_git")
    rig.forge.add_repository(REPO)
    rig.forge.add_token(secret, [REPO])
    main_before = rig.forge.branches(REPO)["main"]
    branch = run_branch(run.run_id)
    marker = f"workspace-marker-{secrets.token_hex(8)}"
    forms = _all_forms(secret)
    basic = f"Basic {base64.b64encode(f'x-access-token:{secret}'.encode()).decode()}"

    ref, address = await rig.box(run.run_id, run.token)
    rig.w.tokens.bind(run.run_id, BrokerBinding(box_address=address))
    control_run = await rig.w.broker_run(routes=(spec_,), bind=False)
    control, control_address = await rig.box(control_run.run_id, control_run.token)
    rig.w.tokens.bind(control_run.run_id, BrokerBinding(box_address=control_address))
    with rig.forge.serve() as url:
        relay = GatedRelay(int(url.rsplit(":", 1)[1]))
        async with relay:
            rig.w.backend.route(UPSTREAM_ADDRESS, spec_.port, relay)  # type: ignore[arg-type]
            listener = Listener(rig.w.broker.handle, max_body_bytes=1 << 20)
            server = await serve(listener, rig.gateway, 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                remote = f"http://{rig.gateway}:{port}{GIT}"
                git = (
                    'git -c "http.extraHeader=X-Api-Key: $OAF_BROKER_TOKEN" '
                    "-c core.hooksPath=/dev/null"
                )
                # Clone, then push, each scanned at **every** upstream request it makes.
                clone = await rig.during_git(
                    relay,
                    ref,
                    f"set -e; cd /w; {git} clone --depth 50 --branch main {remote} repo",
                    {},
                )
                assert clone.result[0] == 0, clone.result[1]
                assert clone.requests()[:2] == ["refs?git-upload-pack", "git-upload-pack"], (
                    clone.requests()
                )
                assert_live_clean(clone, b"clone\x00--depth", forms)
                code, out = await rig.sh(
                    ref,
                    f"set -e; cd /w/repo; git checkout -b {branch}; echo {marker} > HELLO.md; "
                    "git add HELLO.md; git -c user.name=oaf-bot -c user.email=bot@oaf.test "
                    "commit -q -m 'Add HELLO.md'",
                )
                assert code == 0, out
                push = await rig.during_git(
                    relay, ref, f"cd /w/repo && {git} push origin {branch}", {}
                )
                assert push.result[0] == 0, push.result[1]
                assert push.requests() == ["refs?git-receive-pack", "git-receive-pack"], (
                    push.requests()
                )
                assert_live_clean(push, b"push\x00origin", forms)

                refused, said = await rig.sh(
                    ref, f"cd /w/repo && {git} push origin HEAD:refs/heads/main"
                )
                assert refused != 0 and "403" in said, said
                deletion, said = await rig.sh(
                    ref, f"cd /w/repo && {git} push origin :refs/heads/{branch}"
                )
                assert deletion != 0, said

                # The workspace, as the contract states it: a tmpfs, the box user's, HOME in it.
                code, mounts = await rig.sh(
                    ref, "grep ' /w ' /proc/mounts; stat -c '%u %a' /w /w/home"
                )
                assert code == 0 and "tmpfs" in mounts and "10001 700" in mounts, mounts
                code, home = await rig.sh(ref, 'echo "$HOME"')
                assert home.strip() == "/w/home"

                copy = await rig.copy_out(ref)

                # Control 1, live processes: a push whose git has the Basic form in its
                # **environment** (never a file), scanned the same way at each of its requests,
                # receive-pack included, must be reported at every one.
                code, out = await rig.sh(
                    control,
                    f"set -e; cd /w; {git} clone -q --depth 50 --branch main {remote} repo; "
                    f"cd repo; git checkout -q -b {run_branch(control_run.run_id)}; "
                    "echo control > C.md; git add C.md; "
                    "git -c user.name=c -c user.email=c@oaf.test commit -q -m c",
                )
                assert code == 0, out
                planted = await rig.during_git(
                    relay,
                    control,
                    f"cd /w/repo && {git} push origin {run_branch(control_run.run_id)}",
                    {"LEAK": basic},
                )
                assert planted.requests() == ["refs?git-receive-pack", "git-receive-pack"], (
                    planted.requests()
                )
                for line, live in planted.copies:
                    assert b"push\x00origin" in live, f"the control's git was not running at {line}"
                    assert basic in found(live, forms), f"the live scan did not bite at {line}"
    after = rig.forge.branches(REPO)
    assert after["main"] == main_before and branch in after

    assert marker.encode() in copy, "the copy did not include /w: an empty scan proves nothing"
    assert found(copy, forms) == [], "a form of the secret is in the box"

    # Control 2, a file: the Basic header form planted in /w/home/.netrc must be reported.
    code, out = await rig.sh(
        control, 'printf "machine broker header %s\\n" "$LEAK" > /w/home/.netrc', {"LEAK": basic}
    )
    assert code == 0, out
    assert basic in found(await rig.copy_out(control), forms), "the scan did not bite"


async def test_workspace_tmpfs_removed_with_box_on_a_real_daemon(rig: Rig) -> None:
    run = await rig.w.broker_run(routes=(), bind=False)
    ref, _ = await rig.box(run.run_id, run.token)
    code, out = await rig.sh(ref, "echo kept > /w/home/file && cat /w/home/file")
    assert code == 0 and out.strip() == "kept"
    inspected = await rig.api.inspect_container(ref)
    assert not [m for m in inspected.get("Mounts") or [] if m.get("Type") in ("bind", "volume")]

    await rig.api.remove_container(ref)
    rig.boxes.remove(ref)

    with pytest.raises(NotFound):
        await rig.api.inspect_container(ref)


async def test_injected_secret_lands_only_in_its_tmpfs_file_on_a_real_daemon(rig: Rig) -> None:
    """Way 3 on a real box (oaf-runner#4): the secret is in ``/run/oaf/injected.<id>.json``,
    ``0400`` and the box user's, and in no process's environment or command line, no other file
    and not in what ``docker inspect`` shows."""
    connection = "con_" + secrets.token_hex(16)
    planted = f"inj-PLANTED-real-{secrets.token_hex(6)}"
    run = await rig.w.broker_run(routes=(), bind=False)
    value = SecretValue(kind="key_value", fields={"token": planted})
    ref, _ = await rig.box(run.run_id, run.token, injected={connection: value})
    name = f"/run/oaf/injected.{connection}.json"

    code, out = await rig.sh(ref, f"stat -c '%a %u' {name} && cat {name}")
    assert code == 0, out
    mode_owner, _, content = out.partition("\n")
    assert mode_owner == f"400 {BOX_USER.split(':')[0]}"
    assert planted in content
    # Everywhere else: processes, the rest of the filesystem, and the daemon's record.
    assert planted.encode() not in await rig.copy_out_processes(ref)
    script = (
        "tar -cf - --exclude=./proc --exclude=./sys --exclude=./dev "
        f"--exclude=.{name} -C / . 2>/dev/null; true"
    )
    _code, rest = await rig.api.exec_run(ref, ["sh", "-c", script])
    assert b"/run/oaf/run_token" in rest or b"run/oaf/run_token" in rest, "the copy is not empty"
    assert planted.encode() not in rest
    assert planted not in json.dumps(await rig.api.inspect_container(ref))


# E8's provider form: the model route an agent or diagnostic box is given as
# ``OAF_PROVIDER_BASE_URL`` (M10 section 2), its key injected as ``x-api-key``.
LLM = RouteSpec(
    "llm",
    "provider",
    inject_header="x-api-key",
    methods=frozenset({"POST"}),
    paths=("/v1/",),
    addresses=(UPSTREAM_ADDRESS,),
)
# The box's call, as an engine makes it: the broker token in ``X-Api-Key``, the rest of the URL
# from ``OAF_PROVIDER_BASE_URL``. Busybox ``wget`` is in the probe image; it exits non-zero on any
# answer other than 2xx, so a refusal cannot pass as a delivered call.
WGET = (
    'wget -q -O /w/answer.json --header "X-Api-Key: $OAF_BROKER_TOKEN" '
    "--header 'Content-Type: application/json' "
    """--post-data '{"model":"planted-model","max_tokens":8}' """
    '"$OAF_PROVIDER_BASE_URL/v1/messages"'
)


async def held_call(
    rig: Rig, sink: Sink, ref: str, script: str, env: dict[str, str]
) -> tuple[bytes, tuple[int, str]]:
    """Run ``script`` in the box with the provider's answer held, and copy the box's processes
    out once the request has reached the provider: the caller is alive and waiting then, with
    whatever it was handed in its arguments and environment."""
    hold = asyncio.Event()
    before = len(sink.seen)
    sink.reply = replace(sink.reply, hold=hold)
    task = asyncio.create_task(rig.sh(ref, script, env))
    try:
        async with asyncio.timeout(60):
            while len(sink.seen) == before:
                if task.done():
                    raise AssertionError(f"the call never reached the provider: {task.result()}")
                await asyncio.sleep(0.05)
        live = await rig.copy_out_processes(ref)
    finally:
        hold.set()
    async with asyncio.timeout(60):
        result = await task
    return live, result


async def test_brokered_provider_call_reaches_service_with_secret_absent_from_box(
    rig: Rig,
) -> None:
    """Exit check E8, provider form (oaf-runner#4): a real box calls its model route through the
    real broker, the provider receives the run's key, the box gets the answer, and no form of the
    key is in the box -- not in a live process while the call is in flight, not in a file after.

    The provider echoes the key back in its answer, as a provider's error page may, so the scan
    also covers the broker's response redaction. Both scans are proven to bite on a control box.
    """
    run = await rig.w.broker_run(routes=(LLM,), bind=False)
    secret = await rig.w.route_secret("llm")
    forms = _all_forms(secret)
    marker = f"answer-marker-{secrets.token_hex(8)}"
    sink = rig.w.sinks["llm"]
    sink.reply = Reply(
        200,
        [("content-type", "application/json")],
        json.dumps(
            {
                "model": "planted-model",
                "content": [{"type": "text", "text": marker}],
                "echo": secret,  # a provider repeating the key: the broker redacts it
                "usage": {"input_tokens": 3, "output_tokens": 5},
            }
        ).encode(),
    )
    listener = Listener(rig.w.broker.handle, max_body_bytes=1 << 20)
    server = await serve(listener, rig.gateway, 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        # The box's provider base URL as start_box computes it from the run's routes.
        base_url = provider_base_url(
            f"http://{rig.gateway}:{port}", [RouteBinding(route="llm", provider_id="prv_llm")]
        )
        assert base_url == f"http://{rig.gateway}:{port}/c/llm"
        ref, address = await rig.box(run.run_id, run.token, provider_base_url=base_url)
        rig.w.tokens.bind(run.run_id, BrokerBinding(box_address=address))
        control_run = await rig.w.broker_run(routes=(LLM,), bind=False)
        control, control_address = await rig.box(
            control_run.run_id, control_run.token, provider_base_url=base_url
        )
        rig.w.tokens.bind(control_run.run_id, BrokerBinding(box_address=control_address))

        live, (code, out) = await held_call(rig, sink, ref, WGET, {})
        assert code == 0, out
        assert b"wget\x00-q" in live, "wget was not running when the box was copied"
        assert found(live, forms) == [], "a form of the key is in a live process"

        # The provider got the run's key, once, and nothing of the box's token.
        (sent,) = sink.seen
        assert sent.method == "POST" and sent.target == "/v1/messages"
        assert [v for k, v in sent.headers if k.lower() == "x-api-key"] == [secret]
        assert not [k for k, v in sent.headers if run.token in v], "the broker token went upstream"

        # The box got the answer, with the echoed key redacted out of it.
        code, answer = await rig.sh(ref, "cat /w/answer.json")
        assert code == 0 and marker in answer, answer
        copy = await rig.copy_out(ref)

        # Control 1, a live process: the same call with the key in the caller's environment must
        # be reported by the same copy, taken at the same moment.
        planted_live, (code, out) = await held_call(
            rig, sink, control, WGET, {"LEAK": f"x-api-key: {secret}"}
        )
        assert code == 0, out
        assert b"wget\x00-q" in planted_live, "the control's wget was not running"
        assert found(planted_live, forms), "the live scan did not bite"

    assert marker.encode() in copy, "the copy did not include /w: an empty scan proves nothing"
    assert found(copy, forms) == [], "a form of the key is in the box"

    # Control 2, a file: the key planted in the control box's workspace must be reported.
    code, out = await rig.sh(control, 'printf "%s\\n" "$LEAK" > /w/home/.key', {"LEAK": secret})
    assert code == 0, out
    assert found(await rig.copy_out(control), forms), "the file scan did not bite"


@dataclass
class Held:
    copies: list[tuple[str, bytes]]  # (the held request line, the processes copied then)
    result: tuple[int, str]

    def requests(self) -> list[str]:
        return [
            line.split(" ")[1].split("?")[0].rsplit("/", 1)[-1] + _service(line)
            for line, _ in self.copies
        ]


def _service(line: str) -> str:
    return "?" + line.split("service=")[1].split(" ")[0] if "service=" in line else ""


def assert_live_clean(held: Held, marker: bytes, forms: list[str]) -> None:
    """At every hold the running git is in the copy, and no form of the secret is."""
    assert held.copies, "no upstream request was held: nothing was scanned live"
    for line, copy in held.copies:
        assert marker in copy, f"git was not running at {line}"
        assert found(copy, forms) == [], f"a form of the secret is in a live process at {line}"


class GatedRelay:
    """A TCP relay to the forge that holds **every** upstream request while armed: it reads the
    request line, queues ``(request line, release event)`` and waits for the release before
    connecting on and piping both ways. The broker opens a fresh upstream connection per
    exchange, so each git request (``info/refs``, ``git-upload-pack``, ``git-receive-pack``) is
    one held connection. Unarmed, it pipes at once."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.port = 0
        self.armed = False
        self.held: asyncio.Queue[tuple[str, asyncio.Event]] = asyncio.Queue()
        self._releases: list[asyncio.Event] = []
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> "GatedRelay":
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        for release in self._releases:
            release.set()
        self._server.close()
        await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await reader.readuntil(b"\r\n")
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()
            return
        if self.armed:
            release = asyncio.Event()
            self._releases.append(release)
            await self.held.put((line.decode("latin-1").strip(), release))
            await release.wait()
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.target_port)
        up_writer.write(line)

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
            except ConnectionError:
                pass
            finally:
                dst.close()

        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


# --- oaf-runner#77: a pinned MCP server's route --------------------------------------------------

# The box's MCP client (oaf-box#27) as busybox can make it: one ``tools/call`` POSTed to the
# server's route, ``OAF_ROUTE_MCPS_<ID>``, with the broker token as its only credential.
MCP_CALL = (
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}'
)
MCP_WGET = (
    f"printf '%s' '{MCP_CALL}' > /w/call.json && "
    'wget -q -O /w/answer.json --header "Authorization: Bearer $OAF_BROKER_TOKEN" '
    "--header 'Content-Type: application/json' "
    "--header 'Accept: application/json, text/event-stream' "
    '--post-file /w/call.json "$MCP_ROUTE"'
)


async def test_a_box_calls_a_pinned_mcp_tool_through_the_broker_with_no_credential_in_it(
    rig: Rig,
) -> None:
    """oaf-runner#77 and oaf-kernel#192: a real box calls a pinned MCP server's route through the
    real broker, whose route comes from the production ``RemoteMcpServerRoutes`` over the kernel's
    M05 callee (a server registered through ``FakeTools``' registration path, its connection's
    ``secret_hosts`` holding the host, the run's version pinning one of its tools) and whose
    secret comes from the production ``RemoteBrokerVault`` over M03's callee
    (``credential_for_broker`` with ``mcp_server_id``). The fake MCP server, over TLS on its
    registered ``https`` endpoint, receives the connection's secret; the box gets the tool's
    answer; no form of the secret is in the box, live or after. The server echoes the secret, so
    the broker's redaction is covered too. The file scan is proven to bite."""
    from oaf_kernel.context import Actor, TenantContext
    from oaf_kernel.contracts.m03_vault import SecretValue
    from oaf_kernel.fakes.m03_vault import FakeVaultInternal
    from oaf_kernel.fakes.m05_tools import FakeTools, FakeToolsInternal
    from oaf_kernel.ids import new_id

    from oaf_runner.clients import RemoteBrokerVault, RemoteMcpServerRoutes
    from tests.broker.test_mcp_routes import MCP_SECRET
    from tests.support import Upstream, make_ca

    host, address = "mcp.planted.test", "151.101.7.9"
    url = f"https://{host}/mcp"
    run = await rig.w.broker_run(bind=False)
    tenant = rig.w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
    builder = TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash="0" * 64,
        source="ui",
        request_id=new_id("req"),
    )
    # M05: the server, registered with its connection, and the run's version pinning its tool.
    tools = FakeTools()
    tools.set_role(builder.actor.id, "builder")
    connection = tools.add_connection(builder, name="mcp", repository="acme/demo", secret="unused")
    await tools.update_connection(
        builder, connection.connection_id, secret_hosts=["api.github.com", "github.com", host]
    )
    tools.serve_mcp(url, [{"name": "search", "inputSchema": {"type": "object"}}])
    server = await tools.register_mcp_server(builder, url, connection_id=connection.connection_id)
    tools.pin_run_tools(tenant, run.run_id, [f"{server}.search"])
    # M03: the connection's secret, for the run that pins the server.
    secret = await rig.w.vault.create_secret(
        builder, "mcp", SecretValue(kind="key_value", fields={"token": SecretStr(MCP_SECRET)})
    )
    rig.w.vault.bind_mcp(tenant, run.run_id, server, secret.id)
    rig.w.broker._mcp = RemoteMcpServerRoutes(FakeToolsInternal(tools, None))  # type: ignore[arg-type,attr-defined]
    rig.w.broker._vault = RemoteBrokerVault(FakeVaultInternal(rig.w.vault))  # type: ignore[arg-type,attr-defined]
    rig.w.broker.open_run(
        tenant,
        run.run_id,
        broker_token=SecretStr(run.token),
        mcp_servers=[server],
        mcp_tools=[f"{server}.search"],
    )

    forms = _all_forms(MCP_SECRET)
    marker = f"mcp-answer-{secrets.token_hex(8)}"
    sink = Sink()
    sink.reply = Reply(
        200,
        [("content-type", "application/json")],
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"content": [{"type": "text", "text": marker}], "echo": MCP_SECRET},
            }
        ).encode(),
    )

    def answer(seen: Any) -> Reply:
        sink.seen.append(seen)
        return sink.reply

    ca = make_ca(rig.tmp, [host])
    rig.w.dns.table[host] = [address]
    rig.w.broker._ssl = ca.client  # type: ignore[attr-defined]  # trusts the test authority
    listener = Listener(rig.w.broker.handle, max_body_bytes=1 << 20)
    async with Upstream(answer, tls=ca.server) as upstream:
        rig.w.backend.route(address, 443, upstream)
        server_socket = await serve(listener, rig.gateway, 0)
        port = server_socket.sockets[0].getsockname()[1]
        async with server_socket:
            route_url = f"http://{rig.gateway}:{port}/c/{server}"
            ref, box_address = await rig.box(run.run_id, run.token)
            rig.w.tokens.bind(run.run_id, BrokerBinding(box_address=box_address))
            live, (code, out) = await held_call(rig, sink, ref, MCP_WGET, {"MCP_ROUTE": route_url})
            assert code == 0, out
            assert b"wget\x00-q" in live, "wget was not running when the box was copied"
            assert found(live, forms) == [], "a form of the MCP secret is in a live process"

            (sent,) = sink.seen
            assert (sent.method, sent.target) == ("POST", "/mcp")
            assert b'"tools/call"' in sent.body
            assert [v for k, v in sent.headers if k.lower() == "authorization"] == [
                f"Bearer {MCP_SECRET}"
            ]
            assert not [k for k, v in sent.headers if run.token in v], "the broker token went up"

            code, reply = await rig.sh(ref, "cat /w/answer.json")
            assert code == 0 and marker in reply, reply
            copy = await rig.copy_out(ref)

    assert marker.encode() in copy, "the copy did not include /w: an empty scan proves nothing"
    assert found(copy, forms) == [], "a form of the MCP secret is in the box"
    code, out = await rig.sh(ref, 'printf "%s\\n" "$LEAK" > /w/home/.key', {"LEAK": MCP_SECRET})
    assert code == 0, out
    assert found(await rig.copy_out(ref), forms), "the file scan did not bite"
