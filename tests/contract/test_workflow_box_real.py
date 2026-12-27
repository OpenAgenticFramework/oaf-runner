# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two-container workflow box (P4-4d; ADR 0004 points 2-3, 5) on a **real** Docker daemon with
the **real** workflow image (oaf-box's ``images/workflow``).

Deselected by default (``-m "not docker"``). Run on a Linux Docker host with a built workflow image:

```
OAF_TEST_WORKFLOW_IMAGE=<image> uv run pytest tests/contract/test_workflow_box_real.py -m docker -v
```

Without ``OAF_TEST_WORKFLOW_IMAGE`` they fail rather than skip. Every object they make carries this
run's own runner and installation labels and is removed at the end; nothing else is touched.

The executor container runs ``sleep`` instead of the step executor (there is no API to claim steps
from here); the code container runs the image's real code runner. Each test drives the executor's
real channel client (``oaf_box.executor.channel.CodeChannel``) from inside the executor container,
as user 10001, against the code runner in the code container, as user 10002, over the shared scratch
volume -- the same two processes and the same socket a workflow run uses.

**The connection tests** (OpenAgenticFramework#671 slice 1a) start the box through the real
``BoxService`` with a package and connection routes, and call from the executor container with the
built-in tools' own broker client (``oaf_box.builtin._route.send``) and the box's own token. The
broker is the real ``Broker`` behind its real listener, in this process, on the host's address of
the run's network; the upstream is ``broker_harness.World``'s. A box can only reach a broker in this
process when the host holds an address there, so **these runs' networks are the production
``network_config`` without Docker's isolated gateway mode**: still ``Internal``, no route off the
subnet. The production network, with a broker container as its one peer, is
``test_the_executor_reaches_its_broker_and_nothing_else``'s subject.
"""

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import secrets
from collections.abc import AsyncIterator, Sequence
from dataclasses import replace
from typing import Any

import httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m10_runner import (
    AllowedRequest,
    BackendBox,
    Limits,
    NetworkHandle,
    ResolvedBoxSpec,
    RouteBinding,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.backends import docker as docker_module
from oaf_runner.backends.docker import LABEL_INSTALL, LABEL_RUNNER, MANAGED_LABEL, DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError
from oaf_runner.backends.docker_workflow import (
    LABEL_PAIR,
    ROLE_WORKFLOW_CODE,
    WorkflowShares,
    code_container_config,
)
from oaf_runner.boxes.service import BoxService, NullBrokerControl
from oaf_runner.boxes.store import BoxStore
from oaf_runner.broker.server import Listener, serve
from oaf_runner.packages.mounts import mount_directory
from oaf_runner.sweeper import BoxSweeper
from tests.boxes.doubles import spec
from tests.broker_harness import World, world
from tests.phase3_doubles import TRUST, Packages, archive_for
from tests.support import Reply
from tests.test_git_routes import _all_forms

pytestmark = pytest.mark.docker

TEST_POOL = os.environ.get("OAF_TEST_BOX_SUBNET_POOL", "172.31.224.0/20")
MAXIMUM = Limits(cpu=4, memory_mb=8192, disk_mb=20480, run_time_s=7 * 24 * 3600)
LIMITS = Limits(cpu=2, memory_mb=2048, disk_mb=1024, run_time_s=600)
RUNNER_ID = f"oaf-probe-{secrets.token_hex(4)}"
INSTALL_ID = f"oaf-probe-install-{secrets.token_hex(4)}"
OWNED = [MANAGED_LABEL, f"{LABEL_RUNNER}={RUNNER_ID}", f"{LABEL_INSTALL}={INSTALL_ID}"]
BROKER_TOKEN = "brk_planted_" + secrets.token_hex(12)
EXECUTOR = "10001:10001"


def _image() -> str:
    image = os.environ.get("OAF_TEST_WORKFLOW_IMAGE", "")
    assert image, "OAF_TEST_WORKFLOW_IMAGE names the workflow image under test"
    return image


def docker_host() -> str:
    return os.environ.get("OAF_TEST_DOCKER_HOST", "unix:///var/run/docker.sock")


# Runs in the executor container as 10001: one invocation through the real channel client, printed
# as one JSON line. argv: code, then the mode, then the timeout.
INVOKE = r"""
import asyncio, json, sys
from pathlib import Path
from oaf_box.executor.channel import CodeChannel
async def main():
    channel = CodeChannel(None, scratch=Path("/scratch"))
    out = await channel.invoke(sys.argv[1], {"n": 1}, sys.argv[2], int(sys.argv[3]))
    print(json.dumps({"kind": out.kind, "reason": out.reason, "value": out.value}))
asyncio.run(main())
"""

# Runs in the executor container: ``n`` trivial invocations over one connection, per-item
# latencies in milliseconds, printed as one JSON line (the oaf-box#33 measurement, in the box).
MEASURE = r"""
import asyncio, json, sys, time
from pathlib import Path
from oaf_box.executor.channel import CodeChannel
CODE = "def run(item):\n    return {'n': item['n'] + 1}\n"
async def main():
    channel = CodeChannel(None, scratch=Path("/scratch"))
    times = []
    for i in range(int(sys.argv[1])):
        t = time.perf_counter()
        out = await channel.invoke(CODE, {"n": i}, "per_item", 30)
        times.append((time.perf_counter() - t) * 1000)
        assert out.kind is None and out.value == {"n": i + 1}, out
    print(json.dumps(times))
asyncio.run(main())
"""


@pytest.fixture(scope="module", autouse=True)
def daemon_is_there() -> None:
    async def ping() -> bool:
        api = DockerApi(docker_host())
        try:
            return await api.ping()
        finally:
            await api.aclose()

    assert asyncio.run(ping()), f"no Docker daemon at {docker_host()}: a failed run, not a skip"
    _image()


class Box:
    def __init__(self, api: DockerApi, backend: DockerBackend, box: BackendBox) -> None:
        self.api, self.backend, self.box = api, backend, box

    async def code_ref(self) -> str:
        labels = ((await self.api.inspect_container(self.box.ref)).get("Config") or {})["Labels"]
        found = await self.api.list_containers([*OWNED, f"{LABEL_PAIR}={labels[LABEL_PAIR]}"])
        (code,) = [c for c in found if (c.get("Labels") or {}).get("org.openagenticframework.role")]
        return str(code["Id"])

    async def invoke(self, code: str, mode: str = "per_item", timeout: int = 30) -> dict[str, Any]:
        rc, out = await self.api.exec_run(
            self.box.ref,
            ["python", "-c", INVOKE, code, mode, str(timeout)],
            {},
            user=EXECUTOR,
        )
        text = out.decode(errors="replace").strip()
        assert rc == 0, text
        return dict(json.loads(text.splitlines()[-1]))


async def _start(backend: DockerBackend) -> BackendBox:
    resolved = ResolvedBoxSpec.resolve(
        spec(
            run_id=new_id("run"),
            kind="workflow",
            image=_image(),
            with_engine=False,
            limits=LIMITS,
        ),
        MAXIMUM,
    )
    backend.stage_run(resolved.run_id, SecretStr(BROKER_TOKEN), box_id=new_id("box"))
    network = await backend.create_network(resolved.run_id)
    return await backend.create_box(resolved, network)


@pytest.fixture
async def workflow() -> AsyncIterator[Box]:
    # A long read bound: the measurement is one exec of many invocations.
    api = DockerApi(docker_host(), timeout=httpx.Timeout(900.0, connect=5.0))
    backend = DockerBackend(
        api,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
        subnet_pool=TEST_POOL,
        subnet_prefix=28,
        broker_container="",
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=EXECUTOR,
        pids_limit=256,
        # No API to claim steps from here: the executor container idles, and each test drives
        # the executor's channel client in it by exec.
        box_command=["sleep", "900"],
    )
    try:
        yield Box(api, backend, await _start(backend))
    finally:
        await _remove_owned(api)
        await api.aclose()


async def _remove_owned(api: DockerApi) -> None:
    for found in await api.list_containers(OWNED):
        await api.remove_container(str(found["Id"]))
    for volume in await api.list_volumes(OWNED):
        await api.remove_volume(str(volume["Name"]))
    for network in await api.list_networks(OWNED):
        await api.remove_network(str(network["Id"]))


async def _left(api: DockerApi) -> tuple[int, int, int]:
    return (
        len(await api.list_containers(OWNED)),
        len(await api.list_volumes(OWNED)),
        len(await api.list_networks(OWNED)),
    )


# --- isolation ---------------------------------------------------------------------------------

PROBE = r"""
import json, os, socket
def run(item):
    found = {"uid": os.getuid(), "env": sorted(os.environ)}
    for path in ("/run/oaf/run_token", "/run/oaf/channel_secret", "/proc/1/environ"):
        try:
            found[path] = open(path, "rb").read().decode("utf-8", "replace")
        except OSError as refused:
            found[path] = type(refused).__name__
    found["interfaces"] = sorted(
        line.split(":")[0].strip() for line in open("/proc/net/dev").read().splitlines()[2:]
    )
    reach = {}
    # A listener of the code's own on loopback: the probe's control, it must connect.
    ear = socket.socket(); ear.bind(("127.0.0.1", 0)); ear.listen(1)
    targets = [("127.0.0.1", ear.getsockname()[1]), ("1.1.1.1", 443), ("8.8.8.8", 53),
               (item["executor"], 8080), (item["gateway"], 2375)]
    for host, port in targets:
        s = socket.socket(); s.settimeout(2)
        try:
            s.connect((host, port)); reach[f"{host}:{port}"] = "connected"
        except OSError as refused:
            reach[f"{host}:{port}"] = type(refused).__name__
        finally:
            s.close()
    ear.close()
    found["reach"] = reach
    try:
        found["shadow"] = open("/etc/shadow").read()[:5]
    except OSError as refused:
        found["shadow"] = type(refused).__name__
    found["mounts"] = [l.split()[1] for l in open("/proc/self/mounts").read().splitlines()]
    return found
"""


async def test_workflow_box_code_container_has_no_tokens_and_no_network(workflow: Box) -> None:
    """From inside a code node, through the real channel: user 10002; no token in the environment
    or on disk; only loopback; nothing beyond it reachable (its own loopback listener is, which is
    the probe's control); no host file; the scratch volume the only extra mount."""
    inspected = await workflow.api.inspect_container(workflow.box.ref)
    networks = inspected["NetworkSettings"]["Networks"]
    (net,) = networks.values()
    executor_ip, gateway = net["IPAddress"], net.get("Gateway") or "172.17.0.1"
    code = PROBE.replace('item["executor"]', repr(executor_ip)).replace(
        'item["gateway"]', repr(gateway)
    )
    answer = await workflow.invoke(code)
    assert answer["kind"] is None, answer
    found = answer["value"]
    assert found["uid"] == 10002
    assert not [n for n in found["env"] if "TOKEN" in n or n.startswith("OAF_")], found["env"]
    assert found["/run/oaf/run_token"] == "FileNotFoundError"
    assert found["/run/oaf/channel_secret"] in ("FileNotFoundError", "PermissionError")
    assert found["interfaces"] == ["lo"]
    reach = found["reach"]
    controls = [k for k in reach if k.startswith("127.0.0.1:")]
    assert [reach[k] for k in controls] == ["connected"], "the probe could not connect at all"
    assert [k for k, v in reach.items() if v == "connected"] == controls, reach
    assert found["shadow"] == "PermissionError"
    assert "/scratch" in found["mounts"]
    assert not [m for m in found["mounts"] if m.startswith(("/host", "/var/run/docker"))]

    code_ref = await workflow.code_ref()
    code_inspect = await workflow.api.inspect_container(code_ref)
    assert code_inspect["HostConfig"]["NetworkMode"] == "none"
    assert code_inspect["HostConfig"]["PidsLimit"] == 128
    assert BROKER_TOKEN not in json.dumps(code_inspect)


SCAN = r"""
import os, sys
needles = [os.environ["A1"] + os.environ["B1"], os.environ["A2"] + os.environ["B2"]]
needles = [n.encode() for n in needles]
me = str(os.getpid())
hits = []
for pid in [p for p in os.listdir("/proc") if p.isdigit() and p != me]:
    for name in ("environ", "cmdline"):
        try:
            data = open(f"/proc/{pid}/{name}", "rb").read()
        except OSError:
            continue
        hits += [f"{pid}/{name}" for n in needles if n in data]
for top in ("/scratch", "/tmp", "/run"):
    for root, _, files in os.walk(top):
        for f in files:
            try:
                data = open(os.path.join(root, f), "rb").read(1 << 20)
            except OSError:
                continue
            hits += [os.path.join(root, f) for n in needles if n in data]
print(len(hits), hits)
"""


async def test_the_code_container_holds_neither_token(workflow: Box) -> None:
    """Scanned in the code container: no process environment or command line and no file on its
    writable paths holds the run token or the broker token. Control: the same scan finds a token
    planted there on purpose. (Each needle reaches the scan in two halves, so its own environment
    never holds a whole one.)"""
    run_token = "planted-run-token-" + "7" * 16
    halves = {"A1": run_token[:9], "B1": run_token[9:], "A2": BROKER_TOKEN[:9]}
    halves["B2"] = BROKER_TOKEN[9:]
    code_ref = await workflow.code_ref()
    rc, out = await workflow.api.exec_run(code_ref, ["python", "-c", SCAN], halves)
    assert rc == 0 and out.decode().startswith("0 "), out
    # The executor really holds both, so the scan was looking for something that exists.
    rc, held = await workflow.api.exec_run(workflow.box.ref, ["cat", "/run/oaf/run_token"], {})
    assert rc == 0 and held.decode() == run_token
    plant = f"printf %s {run_token} > /tmp/control"
    assert (await workflow.api.exec_run(code_ref, ["sh", "-c", plant], {}))[0] == 0
    rc, out = await workflow.api.exec_run(code_ref, ["python", "-c", SCAN], halves)
    assert rc == 0 and out.decode().startswith("1 "), out


async def test_the_channel_needs_the_per_box_secret(workflow: Box) -> None:
    """The secret M10 wrote lets the executor in; the code runner removed its own copy; an
    executor holding a different secret is refused (the code runner refuses it too)."""
    assert (await workflow.invoke("def run(item):\n    return {'ok': True}\n"))["value"] == {
        "ok": True
    }
    code_ref = await workflow.code_ref()
    rc, _ = await workflow.api.exec_run(code_ref, ["test", "-e", "/run/oaf/channel_secret"], {})
    assert rc == 1, "the code runner removes its copy before any code runs"
    rc, mode = await workflow.api.exec_run(
        workflow.box.ref, ["stat", "-c", "%a %u", "/run/oaf/channel_secret"], {}
    )
    assert rc == 0 and mode.decode().strip() == "400 10001"
    wrong = secrets.token_hex(32)
    swap = f"chmod 600 /run/oaf/channel_secret && printf %s {wrong} > /run/oaf/channel_secret"
    assert (await workflow.api.exec_run(workflow.box.ref, ["sh", "-c", swap], {}))[0] == 0
    answer = await workflow.invoke("def run(item):\n    return {'ok': True}\n")
    assert (answer["kind"], answer["reason"]) == ("channel_refused", "runner_not_proven")


# --- limits ------------------------------------------------------------------------------------

# Forks until the system refuses, and its children only wait. They stay small, so the process limit
# is what is reached, never the memory limit.
SMALL_FORK_BOMB = """
import os, signal
def run(item):
    while os.fork():
        pass
    signal.pause()
"""

# Every process forks. Each copy of Python also writes to its own memory, and 128 of them can fill
# the container's 1 GiB before or while the process limit is answered.
FORK_BOMB = """
import os
def run(item):
    while True:
        os.fork()
"""


async def test_fork_bomb_in_code_container_fails_run_with_process_limit_reason(
    workflow: Box,
) -> None:
    """A fork bomb in a code node: the code container's PID bound (128) stops it, the invocation
    ends as ``process_limit`` (the step's ``step.process_limit``, so the run shows *failed: process
    limit reached in a code node*), the executor container is untouched, and the code runner serves
    the next invocation."""
    code_ref = await workflow.code_ref()
    rc, limit = await workflow.api.exec_run(code_ref, ["cat", "/sys/fs/cgroup/pids.max"], {})
    assert rc == 0 and limit.decode().strip() == "128"
    answer = await workflow.invoke(SMALL_FORK_BOMB, timeout=20)
    assert answer["kind"] == "process_limit", answer
    rc, peak = await workflow.api.exec_run(code_ref, ["cat", "/sys/fs/cgroup/pids.peak"], {})
    assert rc == 0 and int(peak.decode()) == 128, "the bomb reached the bound and did not pass it"
    for ref in (workflow.box.ref, code_ref):
        assert (await workflow.api.inspect_container(ref))["State"]["Running"] is True
    after = await workflow.invoke("def run(item):\n    return {'still': 'serving'}\n")
    assert after["value"] == {"still": "serving"}, after
    rc, current = await workflow.api.exec_run(code_ref, ["cat", "/sys/fs/cgroup/pids.current"], {})
    assert rc == 0 and int(current.decode()) < 16, "the bomb's processes were swept"


async def test_a_fork_bomb_that_fills_the_memory_is_stopped_and_removed(workflow: Box) -> None:
    """A bomb whose every process forks can reach the memory limit too, and then the box may have no
    memory left to say which limit it was (oaf-runner#15). So the reason is not asserted here. What
    must hold: the invocation fails in time, both limits were on, the executor container is
    untouched, and nothing of the box is left once it is removed."""
    code_ref = await workflow.code_ref()
    for name, bound in (("pids.max", "128"), ("memory.max", str(1024 * 1024 * 1024))):
        rc, out = await workflow.api.exec_run(code_ref, ["cat", f"/sys/fs/cgroup/{name}"], {})
        assert rc == 0 and out.decode().strip() == bound, name
    loop = asyncio.get_running_loop()
    began = loop.time()
    answer = await workflow.invoke(FORK_BOMB, timeout=20)
    took = loop.time() - began
    print(f"fork bomb: {answer['kind']} ({answer['reason']}) after {took:.1f} s")
    assert answer["kind"] is not None and answer["value"] is None, answer
    # The invocation's 20 s, the executor's 10 s past it, and room for a busy host.
    assert took < 60, answer
    executor = await workflow.api.inspect_container(workflow.box.ref)
    assert executor["State"]["Running"] is True
    # Docker may answer 500 while the processes are still ending; the sweeper asks again too.
    deadline = loop.time() + 90
    while True:
        try:
            await workflow.backend.destroy_box(workflow.box)
        except DockerError:
            pass
        if await _left(workflow.api) == (0, 0, 0):
            break
        assert loop.time() < deadline, await _left(workflow.api)
        await asyncio.sleep(2)


async def test_the_code_containers_memory_bound_is_its_share(workflow: Box) -> None:
    code_ref = await workflow.code_ref()
    rc, memory = await workflow.api.exec_run(code_ref, ["cat", "/sys/fs/cgroup/memory.max"], {})
    assert rc == 0 and int(memory.decode()) == 1024 * 1024 * 1024
    rc, cpu = await workflow.api.exec_run(code_ref, ["cat", "/sys/fs/cgroup/cpu.max"], {})
    assert rc == 0 and cpu.decode().split()[0] == "100000"
    assert await workflow.backend.applied_limits(workflow.box) == LIMITS


# --- teardown ----------------------------------------------------------------------------------


async def test_both_containers_removed_by_stop_and_by_sweeper(workflow: Box) -> None:
    """``destroy_box`` (what ``stop_box`` calls) removes both containers, the volume and the
    network; so does the sweeper for a box whose claim is not current."""
    assert await _left(workflow.api) == (2, 1, 1)
    await workflow.backend.destroy_box(workflow.box)
    assert await _left(workflow.api) == (0, 0, 0)

    workflow.box = await _start(workflow.backend)
    assert await _left(workflow.api) == (2, 1, 1)

    class NotCurrent:
        async def claim_is_current(self, run_id: str, fencing: int) -> bool:
            return False

    sweeper = BoxSweeper(
        workflow.backend,
        NotCurrent(),
        busy=frozenset,
        box_id_of=lambda ref: None,
        on_swept=None,
        interval_s=1.0,
    )
    swept = await sweeper.sweep_once()
    assert [reason for _, _, reason in swept] == ["stale_claim", "no_box"]
    assert await _left(workflow.api) == (0, 0, 0)


async def test_a_code_container_left_without_its_executor_is_swept(workflow: Box) -> None:
    await workflow.api.remove_container(workflow.box.ref)
    assert await _left(workflow.api) == (1, 1, 1)
    # A suspect on the first pass (a live start looks the same), removed on the second.
    assert await workflow.backend.remove_orphan_workflow_parts(busy=frozenset) == 0
    removed = await workflow.backend.remove_orphan_workflow_parts(busy=frozenset)
    assert removed == 2
    assert (await _left(workflow.api))[:2] == (0, 0)
    code = await workflow.api.list_containers(
        [*OWNED, f"org.openagenticframework.role={ROLE_WORKFLOW_CODE}"]
    )
    assert code == []


# --- the measurement -----------------------------------------------------------------------------


async def test_measure_per_item_latency_inside_the_workflow_box(workflow: Box) -> None:
    """oaf-box#33's per-item measurement, inside the real containers: ``OAF_TEST_MEASURE_N``
    trivial invocations (default 200) through the real channel; p50 and p99 printed. Asserts only
    that every invocation answered: the figure is reported, not gated."""
    n = int(os.environ.get("OAF_TEST_MEASURE_N", "200"))
    rc, out = await workflow.api.exec_run(
        workflow.box.ref, ["python", "-c", MEASURE, str(n)], {}, user=EXECUTOR
    )
    assert rc == 0, out
    times = sorted(json.loads(out.decode().strip().splitlines()[-1]))
    assert len(times) == n

    def pct(p: float) -> float:
        return times[min(len(times) - 1, int(round(p * (len(times) - 1))))]

    print(
        f"per-item latency over {n}: p50 {pct(0.5):.1f} ms, p99 {pct(0.99):.1f} ms, "
        f"max {times[-1]:.1f} ms"
    )


async def test_the_code_runner_starts_with_an_empty_environment(workflow: Box) -> None:
    """Round 1, P3. The workflow image has ``ENV`` lines (``PATH``, ``OAF_BUILTIN_DIR``,
    ``OAF_PLATFORM_ROOT_FINGERPRINT``...), which Docker merges into every container whatever
    ``Env`` says. The code container is created from the backend's own ``code_container_config``
    and read before its channel secret arrives (the runner turns non-dumpable once it has read the
    secret, after which its ``environ`` is closed even to its own user): PID 1's environment is
    empty. Control: an exec in the same container gets the merged image ``ENV``, so the image under
    test really carries the variables the entry point has to clear."""
    resolved = ResolvedBoxSpec.resolve(
        spec(
            run_id=new_id("run"), kind="workflow", image=_image(), with_engine=False, limits=LIMITS
        ),
        MAXIMUM,
    )
    volume = f"oaf-probe-env-{secrets.token_hex(4)}"
    labels = dict(item.split("=", 1) for item in OWNED)
    await workflow.api.create_volume({"Name": volume, "Labels": labels})
    body = code_container_config(
        resolved,
        shares=WorkflowShares.of(resolved),
        volume=volume,
        pair=secrets.token_hex(6),
        box_id=None,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
    )
    ref = await workflow.api.create_container(f"oaf-probe-env-{secrets.token_hex(4)}", body)
    await workflow.api.start_container(ref)
    rc, environ = await workflow.api.exec_run(ref, ["cat", "/proc/1/environ"], {})
    assert rc == 0, environ
    assert environ == b"", environ.split(b"\0")
    rc, merged = await workflow.api.exec_run(ref, ["env"], {})
    assert rc == 0 and b"OAF_BUILTIN_DIR=" in merged, "control: the image ENV is merged into execs"


# --- a connection, through the broker (OpenAgenticFramework#671 slice 1a) ----------------------

DIGEST = "sha256:" + "c4" * 32
PIN = PackagePin(package="acme.tools", version="1.0.0", identity_digest=DIGEST)
LOG_MARKER = "oaf-probe-executor-log"
ORDERS = "/v1/orders"

# Runs in the executor container as 10001: each (route, method, path) through the built-in tools'
# own broker client, with the box's own broker address and token; one JSON line. (``OAF_BROKER_URL``
# and ``OAF_BROKER_TOKEN`` are the container's environment, which an exec inherits.)
SEND = r"""
import json, os, sys
from oaf_box.builtin import _route
out = []
for route, method, path in json.loads(sys.argv[1]):
    answer = _route.send(os.environ["OAF_BROKER_URL"] + "/c/" + route, method, path)
    out.append([answer.status, answer.broker_code(), answer.body.decode("utf-8", "replace")])
print(json.dumps(out))
"""

# Runs in either container. The needles come as halves, so no process of the scan holds a whole one.
# ``files`` false scans the live processes only. Prints what matched and what was read; a scan that
# read nothing cannot pass as a clean one.
SEARCH = r"""
import json, os, sys
ask = json.loads(sys.argv[1])
needles = [(a + b).encode() for a, b in ask["halves"]]
keep = max(map(len, needles)) - 1
me = str(os.getpid())
hits, processes, read = [], [], []
def look(path, name):
    tail = b""
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                data = tail + chunk
                if any(n in data for n in needles):
                    hits.append(name)
                    return
                tail = data[-keep:]
    except OSError:
        return
    read.append(name)
for pid in [p for p in os.listdir("/proc") if p.isdigit() and p != me]:
    try:
        processes.append(open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", "replace"))
    except OSError:
        continue
    for name in ("environ", "cmdline"):
        look(f"/proc/{pid}/{name}", f"{pid}/{name}")
if ask["files"]:
    for root, dirs, files in os.walk("/"):
        if root == "/":
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
        for f in files:
            path = os.path.join(root, f)
            if os.path.isfile(path):
                look(path, path)
wanted = [p for p in ask["must_read"] if p in read]
print(json.dumps({"hits": hits, "processes": processes, "read": len(read), "wanted": wanted}))
"""


def connection_route(connection_id: str, address: str) -> RouteSpec:
    """A connection's ``<connection_id>.http`` route: exactly one request is allowed on it."""
    return RouteSpec(
        f"{connection_id}.http",
        "connection",
        inject_header="Authorization",
        inject_format="Bearer {}",
        allowed=(AllowedRequest(method="GET", path=ORDERS),),
        addresses=(address,),
        auth="api_key",
    )


class WorldTokens:
    """M1's three broker-token operations over the broker world's M01: the token ``start_box``
    issues and binds is the one the broker resolves."""

    def __init__(self, w: World) -> None:
        self.w = w
        self.issued: dict[str, str] = {}

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        self.issued[run_id] = self.w.tokens.issue(ctx, f"ver_planted_{run_id}")
        return SecretStr(self.issued[run_id])

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        self.w.tokens.bind(run_id, binding)

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        self.w.tokens.revoke(run_id)


class InProcessBroker(NullBrokerControl):
    """``BrokerControl`` over the world's broker: the run is opened with what ``start_box`` sends
    for the spec's routes, and nothing of the harness's."""

    requires_address = True

    def __init__(self, w: World) -> None:
        self.w = w

    async def open_run(
        self,
        tenant_id: str,
        run_id: str,
        routes: Sequence[RouteBinding],
        listen_address: str,
        broker_token: SecretStr,
        **extras: Any,
    ) -> None:
        self.w.broker.open_run(
            tenant_id,
            run_id,
            routes,
            extras["credential_free"],
            broker_token=broker_token,
            injected_digests=extras["injected_digests"],
            model_limits=extras["model_limits"],
            mcp_servers=extras["mcp_servers"],
            mcp_tools=extras["mcp_tools"],
        )


class HostBrokerBackend(DockerBackend):
    """``DockerBackend`` whose broker is this process, listening on the host's address of each
    run's network."""

    world: World
    servers: list[asyncio.Server]
    gateways: dict[str, str]

    async def create_network(self, run_id: str, *, box_id: str | None = None) -> NetworkHandle:
        network = await super().create_network(run_id, box_id=box_id)
        found = await self._api.inspect_network(network.network_id)
        gateway = str(found["IPAM"]["Config"][0]["Gateway"])
        listener = Listener(self.world.broker.handle, max_body_bytes=1 << 20)
        server = await serve(listener, gateway, 0)
        self.servers.append(server)
        self.gateways[network.network_id] = gateway
        self._box_broker_url = f"http://{gateway}:{server.sockets[0].getsockname()[1]}"
        return network

    async def broker_address(self, network: NetworkHandle) -> str | None:
        return self.gateways[network.network_id]


class LiveRun(Box):
    """A workflow run's box, started by ``BoxService``, and its connections."""

    def __init__(self, live: "Live", box: BackendBox, run_id: str, routes: list[str]) -> None:
        super().__init__(live.api, live.backend, box)
        self.live, self.run_id, self.routes = live, run_id, routes
        self.token = live.tokens.issued[run_id]

    async def send(
        self, *calls: tuple[str, str, str], token: str | None = None
    ) -> list[tuple[int, str | None, str]]:
        env = {} if token is None else {"OAF_BROKER_TOKEN": token}
        rc, out = await self.api.exec_run(
            self.box.ref, ["python", "-c", SEND, json.dumps(calls)], env, user=EXECUTOR
        )
        text = out.decode(errors="replace").strip()
        assert rc == 0, text
        return [(status, code, body) for status, code, body in json.loads(text.splitlines()[-1])]

    async def search(
        self,
        ref: str,
        needles: Sequence[str],
        *,
        user: str,
        files: bool = True,
        must_read: Sequence[str] = (),
    ) -> dict[str, Any]:
        halves = [(n[: len(n) // 2], n[len(n) // 2 :]) for n in needles]
        ask = json.dumps({"halves": halves, "files": files, "must_read": list(must_read)})
        rc, out = await self.api.exec_run(ref, ["python", "-c", SEARCH, ask], {}, user=user)
        text = out.decode(errors="replace").strip()
        assert rc == 0, text
        return dict(json.loads(text.splitlines()[-1]))

    async def logs(self, ref: str) -> bytes:
        answer = await self.api._client.get(
            f"/containers/{ref}/logs", params={"stdout": "1", "stderr": "1"}
        )
        assert answer.status_code == 200, answer.text
        return answer.content


class Live:
    def __init__(self, api: DockerApi, w: World) -> None:
        self.api, self.w = api, w
        self.packages = Packages()
        self.tokens = WorldTokens(w)
        self.backend = HostBrokerBackend(
            api,
            runner_id=RUNNER_ID,
            install_id=INSTALL_ID,
            subnet_pool=TEST_POOL,
            subnet_prefix=28,
            broker_container="",
            box_broker_url="http://replaced-per-run:8080",
            box_api_url="http://broker:8081",
            box_user=EXECUTOR,
            pids_limit=256,
            # A line in the container's log, so reading an empty log cannot pass as a clean one.
            box_command=["sh", "-c", f"echo {LOG_MARKER}; exec sleep 900"],
            venv_mb=32,
        )
        self.backend.world, self.backend.servers, self.backend.gateways = w, [], {}
        self.service = BoxService(
            self.backend,
            tokens=self.tokens,
            allowed_images={_image()},
            maximum_limits=MAXIMUM,
            box_broker_url="http://replaced-per-run:8080",
            store=BoxStore(),
            broker=InProcessBroker(w),
            run_pins=self.packages,
            package_source=self.packages,
            trust=self.packages,
        )
        self.service.package_identity = self.packages.archive_identity

    async def start(self, *addresses: str) -> LiveRun:
        """A workflow box as M9 sends one: a package, one connection route per address, no engine
        spec. M01's scope and M03's secrets are the harness's; the routes are the spec's."""
        specs = [connection_route("con_" + secrets.token_hex(16), a) for a in addresses]
        run = await self.w.broker_run(routes=specs, bind=False)
        self.w.tokens.revoke(run.run_id)  # the harness's own token: ``start_box`` issues the box's
        ctx = self.w._runs[run.run_id]
        bindings = [
            RouteBinding(route=s.route, connection_id=s.route.partition(".")[0]) for s in specs
        ]
        self.packages.plant(PIN)
        self.packages.pin_run(run.run_id, [PIN])
        wanted = spec(
            run_id=run.run_id,
            kind="workflow",
            image=_image(),
            with_engine=False,
            limits=LIMITS,
            routes=bindings,
        ).model_copy(update={"packages": [PIN]})
        box = await self.service.start_box(ctx, wanted)
        (record,) = [r for r in self.service.store.all() if r.box.id == box.id]
        for s in specs:
            secret = await self.w.route_secret(s.route)
            # A service repeating the secret, as an error page may: the broker redacts it.
            self.w.sinks[s.route].reply = Reply(
                200,
                [("content-type", "application/json")],
                json.dumps({"orders": [7], "echo": secret}).encode(),
            )
        return LiveRun(self, record.backend, run.run_id, [s.route for s in specs])

    def seen(self, route: str) -> list[tuple[str, str]]:
        return [(s.method, s.target) for s in self.w.sinks[route].seen]


@pytest.fixture
async def live(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Live]:
    production = docker_module.network_config

    def with_a_host_address(name: str, run_id: str, subnet: str, *args: Any) -> dict[str, Any]:
        body = production(name, run_id, subnet, *args)
        del body["Options"]  # the isolated gateway mode, and nothing else (the module docstring)
        gateway = str(next(ipaddress.ip_network(subnet).hosts()))
        body["IPAM"]["Config"] = [{"Subnet": subnet, "Gateway": gateway}]
        assert body["Internal"] is True
        return body

    monkeypatch.setattr(docker_module, "network_config", with_a_host_address)
    api = DockerApi(docker_host(), timeout=httpx.Timeout(300.0, connect=5.0))
    async with world() as w:
        built = Live(api, w)
        try:
            yield built
        finally:
            for server in built.backend.servers:
                server.close()
            await built.service.aclose()
            await _remove_owned(api)
            await api.aclose()


async def test_a_workflow_box_reaches_its_connection_through_the_broker(live: Live) -> None:
    """The executor's request to its connection's allowed request reaches the service with the
    connection's secret and not the broker token; the box gets the answer with the echoed secret
    redacted."""
    run = await live.start("151.101.6.11")
    (route,) = run.routes
    secret = await live.w.route_secret(route)

    ((status, code, body),) = await run.send((route, "GET", ORDERS))

    assert (status, code) == (200, None), body
    assert json.loads(body)["orders"] == [7]
    assert secret not in body, "the broker let an echoed secret into the box"
    (sent,) = live.w.sinks[route].seen
    assert (sent.method, sent.target, sent.body) == ("GET", ORDERS, b"")
    assert [v for k, v in sent.headers if k.lower() == "authorization"] == [f"Bearer {secret}"]
    assert not [k for k, v in sent.headers if run.token in v], "the broker token went upstream"


async def test_a_workflow_box_is_refused_every_other_path_connection_and_run(live: Live) -> None:
    """Every refusal is the broker's own, names its reason and reaches no service; a destination
    not bound is refused before its route is looked up. Each request refused here is one its own
    run is answered on: the last calls are the control."""
    run = await live.start("151.101.6.11")
    other = await live.start("151.101.6.12")
    (mine,), (theirs,) = run.routes, other.routes

    paths = [
        ("GET", "/v1/admin"),
        ("GET", f"{ORDERS}/7"),
        ("GET", "/"),
        ("GET", f"{ORDERS}?limit=1"),
        ("POST", ORDERS),
        ("DELETE", ORDERS),
    ]
    answers = await run.send(*[(mine, method, path) for method, path in paths])
    assert [(s, c) for s, c, _ in answers] == [(403, "broker.path_refused")] * len(paths)

    # Another run's connection; the same connection under a template it has not; one that is not.
    nobody = "con_" + secrets.token_hex(16)
    elsewhere = [theirs, f"{mine.partition('.')[0]}.other", f"{nobody}.http"]
    answers = await run.send(*[(route, "GET", ORDERS) for route in elsewhere])
    assert [(s, c) for s, c, _ in answers] == [(403, "broker.destination_not_bound")] * 3

    assert set(live.w.connections.calls) == {(mine.partition(".")[0], "http")}

    # Another run's token, from this box's address: on its route and on this run's. Its own box
    # has just used it, so the broker holds its grant.
    ((status, code, _),) = await other.send((theirs, "GET", ORDERS))
    assert (status, code) == (200, None)
    answers = await run.send((theirs, "GET", ORDERS), (mine, "GET", ORDERS), token=other.token)
    assert [(s, c) for s, c, _ in answers] == [(403, "broker.source_mismatch")] * 2

    assert live.seen(mine) == [], "a refused request reached a service"
    assert live.seen(theirs) == [("GET", ORDERS)], "a refused request reached a service"
    ((status, code, _),) = await run.send((mine, "GET", ORDERS))
    assert (status, code) == (200, None)
    assert live.seen(mine) == [("GET", ORDERS)]


async def test_a_running_box_is_told_its_connection_is_not_assigned_and_again_that_it_is(
    live: Live, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OpenAgenticFramework#671 slice 1b, in a real box: the code its own client reads, on the next
    request after a removal and gone on the next after an assignment, with nothing sent to the
    service between. What M05 and M03 decide is ``tests/broker/test_connection_not_assigned.py``'s;
    here M05's answer is planted."""
    run = await live.start("151.101.6.11")
    (route,) = run.routes
    answers = live.w.connections.connection_route
    assigned = True

    async def decided(ctx: TenantContext, connection_id: str, template: str) -> Any:
        if not assigned:
            raise ApiError("connection.not_assigned", status=403)
        return await answers(ctx, connection_id, template)

    monkeypatch.setattr(live.w.connections, "connection_route", decided)
    for assigned, expected in (
        (True, (200, None)),
        (False, (403, "broker.connection_not_assigned")),
        (True, (200, None)),
    ):
        ((status, code, body),) = await run.send((route, "GET", ORDERS))
        assert (status, code) == expected, body
        assert assigned or route.partition(".")[0] not in body
    assert live.seen(route) == [("GET", ORDERS)] * 2


async def test_known_limit_a_step_can_use_another_steps_route_of_its_own_run(live: Live) -> None:
    """**The limit as it is (oaf-box#25), not the goal.** A run's steps share one executor container
    and one broker token, and the broker knows the run and not the step. The box gives a step's tool
    only its own routes' addresses, so this takes code that names the other step's route; the broker
    then answers it, with that connection's secret injected. What holds is the run: a connection no
    step of this run binds is refused (the test above). When oaf-box#25 gives each step a token of
    its own, this test is the one to turn round."""
    run = await live.start("151.101.6.11", "151.101.6.12")
    first, second = run.routes
    ((status, code, _),) = await run.send((second, "GET", ORDERS))
    assert (status, code) == (200, None)
    (sent,) = live.w.sinks[second].seen
    secret = await live.w.route_secret(second)
    assert [v for k, v in sent.headers if k.lower() == "authorization"] == [f"Bearer {secret}"]
    assert secret != await live.w.route_secret(first) and live.seen(first) == []


async def test_the_executor_holds_the_package_mounts_and_cannot_change_them(live: Live) -> None:
    run = await live.start("151.101.6.11")
    directory = mount_directory(DIGEST)
    archive, trust = f"{directory}/package.oafx", "/oaf/trust/trust.json"
    assert len(directory.removeprefix("/oaf/packages/")) == 64

    async def sh(script: str) -> tuple[int, str]:
        rc, out = await run.api.exec_run(run.box.ref, ["sh", "-c", script], {}, user=EXECUTOR)
        return rc, out.decode(errors="replace")

    rc, out = await sh(f"cat {archive}")
    assert rc == 0 and out.encode() == archive_for(DIGEST)
    rc, out = await sh(f"cat {trust}")
    assert rc == 0 and json.loads(out) == json.loads(TRUST.model_dump_json())
    rc, out = await sh(f"stat -c '%u %a' {archive} {trust} {directory} /oaf/packages /oaf/trust")
    assert rc == 0 and out.split() == ["0", "444"] * 2 + ["0", "555"] * 3
    for attempt in (
        f"echo x > {trust}",
        f"echo x >> {archive}",
        f"touch {directory}/planted.sig",
        "touch /oaf/trust/other.json",
        "mkdir /oaf/packages/planted",
        f"mv {archive} {archive}.old",
        f"rm -f {trust}",
        f"chmod 0666 {trust}",
        "chmod 0777 /oaf/packages",
    ):
        rc, out = await sh(attempt)
        assert rc != 0, (attempt, out)
    rc, out = await sh(f"cat {archive}")
    assert rc == 0 and out.encode() == archive_for(DIGEST)

    # The venvs tmpfs is the executor's and runs files; /tmp takes the same file and refuses it.
    script = "printf '#!/bin/sh\\necho ran\\n' > {0}/x.sh && chmod 0700 {0}/x.sh && {0}/x.sh"
    assert await sh(script.format("/tmp/oaf/venvs")) == (0, "ran\n")
    rc, out = await sh("stat -c '%u %a' /tmp/oaf/venvs")
    assert rc == 0 and out.split() == ["10001", "700"]
    rc, out = await sh(script.format("/tmp"))
    assert rc != 0 and "denied" in out.lower(), out
    rc, out = await sh("cat /tmp/x.sh")
    assert rc == 0 and "echo ran" in out, "the /tmp control never wrote its file"


CODE_PROBE = r"""
import os, socket
def run(item):
    found = {"uid": os.getuid(), "env": sorted(os.environ)}
    found["paths"] = [p for p in ("/oaf", "/tmp/oaf", "/run/oaf/run_token") if os.path.exists(p)]
    found["interfaces"] = sorted(
        line.split(":")[0].strip() for line in open("/proc/net/dev").read().splitlines()[2:]
    )
    ear = socket.socket(); ear.bind(("127.0.0.1", 0)); ear.listen(1)
    reach = {}
    for name, target in (("loopback", ear.getsockname()), ("broker", BROKER), ("executor", EXEC)):
        s = socket.socket(); s.settimeout(2)
        try:
            s.connect(target); reach[name] = "connected"
        except OSError as refused:
            reach[name] = type(refused).__name__
        finally:
            s.close()
    ear.close()
    found["reach"] = reach
    return found
"""


async def test_the_code_container_of_a_box_with_a_connection_has_none_of_it(live: Live) -> None:
    """From inside a code node of the very box whose executor holds a package, a trust root, a
    route and a token: none of them, no network, and the broker's address unreachable (the
    executor's call to it and the probe's own loopback are the controls)."""
    run = await live.start("151.101.6.11")
    (route,) = run.routes
    gateway, _, port = (live.backend._box_broker_url.removeprefix("http://")).partition(":")
    code = CODE_PROBE.replace("BROKER", repr((gateway, int(port)))).replace(
        "EXEC", repr((run.box.address, 8080))
    )
    answer = await run.invoke(code)
    assert answer["kind"] is None, answer
    found = answer["value"]
    assert found["uid"] == 10002
    assert found["paths"] == []
    assert not [n for n in found["env"] if "TOKEN" in n or n.startswith("OAF_")], found["env"]
    assert found["interfaces"] == ["lo"]
    assert found["reach"].pop("loopback") == "connected", "the probe could not connect at all"
    assert "connected" not in found["reach"].values(), found["reach"]

    code_ref = await run.code_ref()
    inspected = await run.api.inspect_container(code_ref)
    assert inspected["HostConfig"]["NetworkMode"] == "none"
    assert set(inspected["HostConfig"]["Tmpfs"]) == {"/tmp", "/run/oaf"}
    assert run.token not in json.dumps(inspected)
    assert run.token in json.dumps(await run.api.inspect_container(run.box.ref)), "the control"
    run_token = "planted-run-token-" + "7" * 16
    tokens = [run.token, run_token]
    for user in ("10002:10002", "0:0"):
        clean = await run.search(code_ref, tokens, user=user, must_read=["/etc/passwd"])
        assert (clean["hits"], clean["wanted"]) == ([], ["/etc/passwd"])
    # The controls: the executor has every one of these, and the same scan finds both its tokens.
    rc, _ = await run.api.exec_run(
        run.box.ref, ["sh", "-c", "test -d /oaf/packages && test -d /oaf/trust"], {}
    )
    assert rc == 0
    for token in tokens:
        held = await run.search(run.box.ref, [token], user=EXECUTOR, files=token == run_token)
        assert held["hits"], "the scan did not bite"
    ((status, code_, _),) = await run.send((route, "GET", ORDERS))
    assert (status, code_) == (200, None)


async def test_the_connections_secret_is_in_neither_container(
    live: Live, caplog: pytest.LogCaptureFixture
) -> None:
    """No form of the connection's secret is in a file, a process, the daemon's record or the log
    of either container, while the call is in flight or after it, nor in the runner's or broker's
    own log. Every scan is proven to find a planted one."""
    caplog.set_level(logging.DEBUG)
    run = await live.start("151.101.6.11")
    (route,) = run.routes
    secret = await live.w.route_secret(route)
    forms = _all_forms(secret)
    code_ref = await run.code_ref()
    users = {run.box.ref: EXECUTOR, code_ref: "10002:10002"}

    # In flight: the service holds its answer, so the caller is alive and waiting when scanned.
    sink = live.w.sinks[route]
    hold = asyncio.Event()
    sink.reply = replace(sink.reply, hold=hold)
    call = asyncio.create_task(run.send((route, "GET", ORDERS)))
    try:
        async with asyncio.timeout(60):
            while not sink.seen and not call.done():
                await asyncio.sleep(0.05)
        during = {
            ref: await run.search(ref, forms, user=user, files=False) for ref, user in users.items()
        }
    finally:
        hold.set()
    ((status, code, _),) = await call
    assert (status, code) == (200, None)
    assert any(ORDERS in p for p in during[run.box.ref]["processes"]), "the call was not running"
    assert [d["hits"] for d in during.values()] == [[], []]

    must_read = {run.box.ref: ["/run/oaf/run_token", "/etc/passwd"], code_ref: ["/etc/passwd"]}
    for ref, user in users.items():
        for who in (user, "0:0"):
            wanted = must_read[ref] if who == user else ["/etc/passwd"]
            after = await run.search(ref, forms, user=who, must_read=wanted)
            assert (after["hits"], after["wanted"]) == ([], wanted)
            assert after["read"] > 100, after
        assert not [f for f in forms if f in json.dumps(await run.api.inspect_container(ref))]
        log = await run.logs(ref)
        assert not [f for f in forms if f.encode() in log]
    assert LOG_MARKER.encode() in await run.logs(run.box.ref), "the log read was empty"
    lines = [*live.w.logs.lines, *caplog.messages]
    assert lines and not [line for line in lines if any(f in line for f in forms)]

    # The scans bite: a file in each container, and a process of each, holding one form.
    planted = forms[0]
    for ref, user in users.items():
        rc, out = await run.api.exec_run(
            ref, ["sh", "-c", 'printf %s "$LEAK" > /tmp/leak'], {"LEAK": planted}, user=user
        )
        assert rc == 0, out
        bitten = await run.search(ref, forms, user=user)
        assert "/tmp/leak" in bitten["hits"], "the file scan did not bite"
        sleeper = asyncio.create_task(
            run.api.exec_run(ref, ["sleep", "6"], {"LEAK": planted}, user=user)
        )
        await asyncio.sleep(1)
        bitten = await run.search(ref, forms, user=user, files=False)
        assert [h for h in bitten["hits"] if h.endswith("/environ")], "the live scan did not bite"
        await sleeper


REACH = r"""
import json, socket, sys
out = {}
for host, port in json.loads(sys.argv[1]):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, port)); out[f"{host}:{port}"] = "connected"
    except OSError as refused:
        out[f"{host}:{port}"] = type(refused).__name__
    finally:
        s.close()
print(json.dumps(out))
"""


async def test_the_executor_reaches_its_broker_and_nothing_else() -> None:
    """The production network of a workflow run, its isolated gateway included: the executor
    connects to its broker by the name it is given, and not to the same listener's address on
    another network, the outside, the daemon's own bridge, or any other address of its subnet. A
    refused connection is an answer too -- a host that holds the address -- so none may be one. A
    container that answers on 8080 stands in for the broker's."""
    api = DockerApi(docker_host(), timeout=httpx.Timeout(300.0, connect=5.0))
    stand_in = await api.create_container(
        f"oaf-probe-broker-{secrets.token_hex(4)}",
        {
            "Image": _image(),
            "Entrypoint": ["python", "-m", "http.server", "8080", "--directory", "/scratch"],
            "Cmd": [],
            "User": EXECUTOR,
            "HostConfig": {"NetworkMode": "bridge"},
        },
    )
    backend = DockerBackend(
        api,
        runner_id=RUNNER_ID,
        install_id=INSTALL_ID,
        subnet_pool=TEST_POOL,
        subnet_prefix=28,
        broker_container=stand_in,
        broker_aliases=["broker"],
        box_broker_url="http://broker:8080",
        box_api_url="http://broker:8081",
        box_user=EXECUTOR,
        pids_limit=256,
        box_command=["sleep", "900"],
    )
    try:
        await api.start_container(stand_in)
        box = await _start(backend)

        async def reach(ref: str, *targets: tuple[str, int]) -> dict[str, str]:
            rc, out = await api.exec_run(
                ref, ["python", "-c", REACH, json.dumps(targets)], {}, user=EXECUTOR
            )
            assert rc == 0, out
            return dict(json.loads(out.decode().strip().splitlines()[-1]))

        networks = (await api.inspect_container(stand_in))["NetworkSettings"]["Networks"]
        elsewhere = networks["bridge"]["IPAddress"]
        bridge = networks["bridge"]["Gateway"]
        ((_, inside),) = [(n, e) for n, e in networks.items() if n != "bridge"]
        subnet = ipaddress.ip_network(f"{inside['IPAddress']}/{inside['IPPrefixLen']}", False)
        peers = {inside["IPAddress"], str(box.address)}
        # The stand-in listens on every network it is on, so its other address is a live listener.
        with contextlib.suppress(asyncio.TimeoutError):
            async with asyncio.timeout(30):
                while (await reach(stand_in, (elsewhere, 8080))) != {
                    f"{elsewhere}:8080": "connected"
                }:
                    await asyncio.sleep(0.5)
        assert (await reach(stand_in, (elsewhere, 8080)))[f"{elsewhere}:8080"] == "connected"

        found = await reach(
            box.ref,
            ("broker", 8080),
            (elsewhere, 8080),
            (bridge, 8080),
            ("1.1.1.1", 443),
            ("8.8.8.8", 53),
            *[(str(h), 8080) for h in subnet.hosts() if str(h) not in peers],
        )
        assert found.pop("broker:8080") == "connected"
        assert len(found) >= 15
        assert not {"connected", "ConnectionRefusedError"} & set(found.values()), found
    finally:
        await api.remove_container(stand_in)
        await _remove_owned(api)
        await api.aclose()
