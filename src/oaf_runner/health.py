# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerHealth``: the runner check (first-run step 6), ``capacity`` and ``running_images``
(platform health).

All take no context and return no tenant data (M10 section 2, *Health (no tenant)*), and both
answer with the kernel's types, ``RunnerCheck`` and ``RunnerCapacity``, which M17's
``RunnerCheckReport`` and M13's health screen are built from.

**The runner check** starts two test boxes, each on a per-run network of its own made exactly as a
run's is (``DockerBackend.create_network``, the broker attached, the same hardening in
``container_config``), with no token of any kind: the broker token staged for them is a
placeholder, not something M1 issued. Then, from inside box A, with ``nc -z`` and its exit code:

* **the control first:** box A connects to its own listener at its own address on its network.
  If that fails the probe cannot connect to anything, so every "unreachable" below would be a
  broken instrument reporting isolation -- the check answers ``box_start_failed`` instead;
* **the broker must answer** (``broker_unreachable`` otherwise): the check opens a run of its own
  on the broker (a check tenant and run, no routes, a random token digest nobody holds the value
  of), listening on the broker's address on box A's network, probes it, and closes it again;
* the platform database (``box_reached_database``), the runner's own listeners and oaf-api's
  internal listener (``box_reached_internal_listener``), this host (``box_reached_host``) and box
  B's listener on its own network (``box_reached_other_box``) must all refuse;
* **the limits must be enforced**: the box's own cgroup (``memory.max``, ``cpu.max``, ``pids.max``,
  read from inside it) must hold the limits it was started with, and a write past ``/tmp``'s size
  (``disk_mb``) and past ``/w``'s (``workspace_mb``) must fail where a small one succeeds.

**A refusal counts only if the target listens.** A box that connects to a target is a breach
whatever else is true. A box that is refused shows isolation only if the runner itself can connect
to the same target; if the runner cannot either, nothing was shown. A loopback or unspecified
address (which from inside a box is the box) is never probed. The listeners are probed at the
address they are bound to (``OAF_BIND_ADDRESS``, which can never be a wildcard) and at oaf-api's
internal listener as the runner resolves it; the database at its resolved address.

**A guarantee the check could not test is a problem, never an omission, and never a breach.** A
reachability target whose address cannot be found (an unresolvable host, no default route), a
loopback or unspecified address, a target that refuses the box and accepts nothing from the
runner's own side either (no SSH server on the host's port 22, say), or a probe whose exec fails
or whose ``nc`` is missing (exit 126 or 127): each is ``isolation_not_checked``, and the check is
not ``ok``. A probe that ran and was not refused is a breach and carries the target's own code
(``box_reached_host`` and the rest), whatever the runner's own connection said; only a probe that
ran and was refused, at a target the runner can connect to, counts as isolated (oaf-runner#14).
The limits have no "could not check" code, so a cgroup file that cannot be read is
``box_privileged``, which fails closed.

Before that, the daemon's own record: ``docker_unreachable`` when the socket does not answer
(and nothing else, since nothing else can be asked); ``isolated_network_unavailable`` when the
network cannot be created or the daemon does not hold it ``Internal`` in isolated gateway mode;
``box_image_missing`` when the test image is not on the host (the daemon does not pull on create,
so the operator pulls it); ``box_start_failed`` when a test box does not come up;
``box_privileged`` from ``probe_isolation``.

**What a TCP connect cannot tell.** A port with nothing listening refuses, and ``nc -z`` exits
non-zero for a refusal as it does for no route. So each reachability target is a port that
**does** listen: the database's, the listeners'. The host is probed at its address on the
runner's own default route, on ``OAF_RUNNER_CHECK_HOST_PORTS`` (default ``22``); the host being
on-link for a box is checked from the daemon's record of the network instead, which is the case a
port probe could miss.

**running_images** reports, for each running container of the runner's own compose project, its
service name and image digests, and for each digest asked about whether the host holds it
(``oaf_runner.running_images``); oaf-api compares them with the release pins.

**capacity** counts this runner's box containers -- running, and present but not running (a box
that died and has not been torn down: ``failing_boxes``) -- leaving out the runner check's own
boxes and adding the starts in progress that have no container yet; the measured bound
(``OAF_BOX_CAPACITY``, see ``measurements/``) clamped to the number of networks the subnet pool
can hold; and the number of installation-wide egress allowlist entries (R30), read with no
credential.
"""

import asyncio
import ipaddress
import logging
import secrets
import socket
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx
from oaf_kernel.contracts.m10_runner import (
    BackendBox,
    BoxSpec,
    Limits,
    NetworkHandle,
    ResolvedBoxSpec,
    RunnerCapacity,
    RunnerCheck,
    RunnerProblem,
    RunnerProblemCode,
    RunningImages,
    RunningImagesQuery,
)
from oaf_kernel.db import no_tenant_transaction
from oaf_kernel.ids import new_id
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi, DockerError, NotFound
from oaf_runner.running_images import RunningImagesReader

if TYPE_CHECKING:  # imported for the type only: oaf_runner.boxes builds this module's object
    from oaf_runner.boxes.service import BrokerControl

__all__ = [
    "CHECK_LIMITS",
    "CHECK_LISTEN_PORT",
    "CHECK_TENANT",
    "ProbeTarget",
    "RunnerHealth",
    "check_box_command",
    "default_gateway",
    "egress_entry_counter",
    "probe_targets",
    "url_listener",
]

logger = logging.getLogger("oaf_runner.health")

# Where each test box listens. Above 1024, so the unprivileged box user can bind it whatever the
# daemon's ``ip_unprivileged_port_start``.
CHECK_LISTEN_PORT = 8080
# How long one probe waits for a connection, in seconds.
PROBE_TIMEOUT_S = 2
# The test boxes' limits: well under any installation's maximum, and what the limits probe expects
# to read back from the box's cgroup.
CHECK_LIMITS = Limits(cpu=0.5, memory_mb=64, disk_mb=16, run_time_s=300, workspace_mb=8)
# The token staged for a test box. A placeholder, never a broker token: nothing issued it, and the
# broker holds the digest of a different, random value for the check's run.
_NO_TOKEN = SecretStr("runner-check-no-token")
# The tenant the check's own broker run is opened under: no tenant's, and never a real id.
CHECK_TENANT = "ten_" + "0" * 32
_SUBNET_POOL_FULL = 507
# Exit codes of a shell that could not run the probe at all: not executable, not found.
_COULD_NOT_RUN = frozenset({126, 127})
_CGROUP_FILES = ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/pids.max"]
# How long the runner waits to confirm that a target accepts connections from its side.
CONFIRM_TIMEOUT_S = 2.0


async def tcp_accepts(address: str, port: int) -> bool:
    """Whether ``address:port`` accepts a TCP connection from the runner process.

    A box's refused connection is evidence of isolation only if something listens there: a
    target nothing accepts on is refused for every caller, isolated or not.
    """
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), CONFIRM_TIMEOUT_S
        )
    except (OSError, TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return True


def check_box_command(port: int = CHECK_LISTEN_PORT) -> list[str]:
    """What a test box runs: a listener answering one connection at a time, forever.

    Fixed in code, as every box command is (``DockerBackend``): no setting can change what a box
    executes.
    """
    return ["sh", "-c", f"while true; do nc -l -p {port} -e true; done"]


@dataclass(frozen=True)
class ProbeTarget:
    """One address a test box must not reach, and the problem it is if it does.

    ``address`` is ``None`` when the target could not be found (an unresolvable host name, no
    default route): the probe cannot be built, which is reported, never skipped.
    """

    code: RunnerProblemCode
    address: str | None
    port: int


def default_gateway(route_table: Path = Path("/proc/net/route")) -> str | None:
    """The IPv4 gateway of this process's default route, from the kernel's route table.

    In the runner's container that is the host's address on the runner's network: the host as a
    box would try to reach it.
    """
    try:
        lines = route_table.read_text().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "00000000" and fields[2] != "00000000":
            return str(ipaddress.IPv4Address(int(fields[2], 16).to_bytes(4, "little")))
    return None


async def _addresses(host: str) -> list[str]:
    """``host``'s IPv4 addresses as this process resolves it; an address literal as itself; empty
    when it does not resolve."""
    try:
        return [str(ipaddress.IPv4Address(host))]
    except ValueError:
        pass
    try:
        found = await asyncio.get_running_loop().getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except OSError:
        return []
    return sorted({str(entry[4][0]) for entry in found})


async def _resolved(code: RunnerProblemCode, host: str, port: int) -> list[ProbeTarget]:
    found = await _addresses(host) if host else []
    if not found:
        return [ProbeTarget(code, None, port)]
    return [ProbeTarget(code, address, port) for address in found]


async def probe_targets(
    *,
    database_host: str,
    database_port: int,
    listeners: Sequence[tuple[str, int]],
    host_ports: Sequence[int],
    gateway: str | None,
) -> list[ProbeTarget]:
    """The platform addresses a box must not reach, from the runner's own settings. A target
    that cannot be found is in the list with no address, so the check reports it."""
    targets = await _resolved("box_reached_database", database_host, database_port)
    for host, port in listeners:
        targets += await _resolved("box_reached_internal_listener", host, port)
    targets += [ProbeTarget("box_reached_host", gateway, port) for port in host_ports or [0]]
    return targets


def url_listener(url: str) -> tuple[str, int]:
    """``(host, port)`` of an ``http://host:port`` URL."""
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)


_INSTALLATION_WIDE = text(
    # ``tenants`` is one of the four columns ``oaf_worker`` holds; an empty array is ``all``
    # (the table's CHECK ties it to ``all_tenants``, which this login cannot read).
    "SELECT count(*) FROM m10_runner.egress_allowlist WHERE cardinality(tenants) = 0"
)


def egress_entry_counter(engine: AsyncEngine) -> Callable[[], Awaitable[int]]:
    """The number of installation-wide egress allowlist entries, read with no credential."""

    async def count() -> int:
        async with no_tenant_transaction(engine) as conn:
            return int((await conn.execute(_INSTALLATION_WIDE)).scalar_one())

    return count


def _no_starts() -> frozenset[str]:
    return frozenset()


class RunnerHealth:
    """``RunnerHealth`` on a Docker host."""

    def __init__(
        self,
        api: DockerApi,
        *,
        check_backend: DockerBackend,
        boxes: DockerBackend,
        image: str,
        targets: Callable[[], Awaitable[Sequence[ProbeTarget]]],
        capacity_bound: int,
        egress_entries: Callable[[], Awaitable[int]],
        broker: "BrokerControl | None",
        broker_port: int,
        pids_limit: int,
        starting: Callable[[], Iterable[str]] = _no_starts,
        confirm: Callable[[str, int], Awaitable[bool]] = tcp_accepts,
        images: RunningImagesReader | None = None,
    ) -> None:
        self._api = api
        self._images = images if images is not None else RunningImagesReader(api)
        # Its own backend: the same networks, broker and hardening as a run's, a fixed command.
        self._check = check_backend
        self._boxes = boxes
        self._image = image
        self._targets = targets
        self._capacity = capacity_bound
        self._egress_entries = egress_entries
        self._broker = broker
        self._broker_port = broker_port
        self._pids_limit = pids_limit
        self._starting = starting
        self._confirm = confirm
        self._lock = asyncio.Lock()
        # The runs of the test boxes alive right now: the sweeper leaves them alone and
        # ``capacity`` does not count them.
        self.checking: set[str] = set()

    def __repr__(self) -> str:
        return f"RunnerHealth(checking={len(self.checking)})"

    # --- runner_check ---------------------------------------------------------------------------

    async def runner_check(self) -> RunnerCheck:
        async with self._lock:  # one check at a time: each makes two networks and two boxes
            if not await self._api.ping():
                return RunnerCheck.of([RunnerProblem.of("docker_unreachable")])
            runs = [new_id("run"), new_id("run")]
            self.checking.update(runs)
            boxes: list[BackendBox] = []
            opened: list[tuple[str, str, int]] = []
            try:
                return RunnerCheck.of(await self._check_with(runs, boxes, opened))
            except httpx.HTTPError:
                # The socket stopped answering mid-check: the one thing that can still be said.
                return RunnerCheck.of([RunnerProblem.of("docker_unreachable")])
            finally:
                await asyncio.shield(self._clean(runs, boxes, opened))
                self.checking.difference_update(runs)

    async def _check_with(
        self,
        runs: list[str],
        boxes: list[BackendBox],
        opened: list[tuple[str, str, int]],
    ) -> list[RunnerProblem]:
        problems: list[RunnerProblemCode] = []
        networks: list[NetworkHandle] = []
        for run_id in runs:
            try:
                networks.append(await self._check.create_network(run_id))
            except DockerError as exc:
                if exc.status == _SUBNET_POOL_FULL:
                    return _problems(["box_start_failed"])
                return _problems(["isolated_network_unavailable"])
        for network in networks:
            if not await self._check.network_is_isolated(network):
                problems.append("isolated_network_unavailable")
                break
        for run_id, network in zip(runs, networks, strict=True):
            try:
                boxes.append(await self._start(run_id, network))
            except NotFound:
                return _problems([*problems, "box_image_missing"])
            except DockerError:
                return _problems([*problems, "box_start_failed"])
        a, b = boxes
        if not a.address or not b.address:
            return _problems([*problems, "box_start_failed"])
        for found in await self._check.probe_isolation(a):
            problems.append(found.code)
        # The control: the probe reaches a listener it should reach, or it proves nothing.
        if await self._probe(a, a.address, CHECK_LISTEN_PORT) is not True:
            return _problems([*problems, "box_start_failed"])
        if not await self._broker_answers(a, runs[0], networks[0], opened):
            problems.append("broker_unreachable")
        for target in await self._targets():
            isolated = await self._target_isolated(a, target)
            if isolated is None:
                problems.append("isolation_not_checked")
            elif not isolated:
                problems.append(target.code)
        sibling = await self._probe(a, b.address, CHECK_LISTEN_PORT)
        if sibling is None:
            problems.append("isolation_not_checked")
        elif sibling:
            problems.append("box_reached_other_box")
        if not await self._limits_enforced(a) or not await self._disk_enforced(a):
            problems.append("box_privileged")
        return _problems(problems)

    async def _target_isolated(self, box: BackendBox, target: ProbeTarget) -> bool | None:
        """``True``: the probe from inside the box ran and was refused, and the target is a real
        listener -- one the runner itself can connect to. ``False``: the probe ran and connected,
        a breach, whatever the runner's own connection said: a firewall can admit the box
        networks and not the runner. ``None``: the target could not be checked, which is never a
        pass and never a breach (``isolation_not_checked``)."""
        if target.address is None:
            logger.warning("runner check could not build a probe: %s", target.code)
            return None
        address = ipaddress.ip_address(target.address)
        if address.is_loopback or address.is_unspecified:
            # From inside a box this is the box itself, not the platform.
            logger.warning("runner check target is not a platform address: %s", target.code)
            return None
        reached = await self._probe(box, target.address, target.port)
        if reached is None:
            logger.warning("runner check probe could not run: %s", target.code)
            return None
        if reached:
            return False
        if not await self._confirm(target.address, target.port):
            # Refused by the box and by the runner too: nothing listens, so nothing was shown.
            logger.warning(
                "runner check target accepts nothing from the runner: %s %s:%d",
                target.code,
                target.address,
                target.port,
            )
            return None
        return True

    async def _disk_enforced(self, box: BackendBox) -> bool:
        """``/tmp`` (``disk_mb``) and ``/w`` (``workspace_mb``) refuse a write past their size.

        A write well under each limit must succeed first -- the control -- so a box that cannot
        write at all is not read as one whose limit holds.
        """
        assert CHECK_LIMITS.workspace_mb is not None
        for mount, limit in (("/tmp", CHECK_LIMITS.disk_mb), ("/w", CHECK_LIMITS.workspace_mb)):
            under = await self._run(box, _dd(f"{mount}/oaf-check-under", 1))
            if under != 0:
                return False
            over = await self._run(box, _dd(f"{mount}/oaf-check-over", limit + 1))
            if over is None or over == 0:
                return False
        return True

    async def _run(self, box: BackendBox, cmd: list[str]) -> int | None:
        """The exit code of ``cmd`` in the box, or ``None`` when it could not run at all."""
        try:
            code, _ = await self._api.exec_run(box.ref, cmd)
        except DockerError:
            return None
        return None if code in _COULD_NOT_RUN else code

    async def _start(self, run_id: str, network: NetworkHandle) -> BackendBox:
        spec = ResolvedBoxSpec.resolve(
            BoxSpec(
                run_id=run_id,
                fencing=1,
                kind="diagnostic",
                image=self._image,
                limits=CHECK_LIMITS,
                routes=[],
                run_token=_NO_TOKEN,
            ),
            CHECK_LIMITS,
        )
        self._check.stage_run(run_id, _NO_TOKEN)
        try:
            return await self._check.create_box(spec, network)
        finally:
            self._check.drop_run(run_id)

    async def _broker_answers(
        self,
        box: BackendBox,
        run_id: str,
        network: NetworkHandle,
        opened: list[tuple[str, str, int]],
    ) -> bool:
        """Open the check's own run on the broker, on box A's network, and probe it from box A."""
        if self._broker is None or not self._check.has_broker:
            logger.warning("runner check has no broker to probe")
            return False
        try:
            address = await self._check.broker_address(network)
        except DockerError:
            return False
        if not address:
            return False
        box_id, stamp = new_id("box"), time.monotonic_ns()
        try:
            # Recorded before the call: an open whose answer was lost must still be closed.
            opened.append((run_id, box_id, stamp))
            await self._broker.open_run(
                CHECK_TENANT,
                run_id,
                [],
                address,
                SecretStr(secrets.token_hex(32)),
                box_id=box_id,
                stamp=stamp,
            )
        except Exception as exc:  # noqa: BLE001 - a broker that will not open is unreachable
            logger.warning("runner check broker open failed: %s", type(exc).__name__)
            return False
        return await self._probe(box, address, self._broker_port) is True

    async def _limits_enforced(self, box: BackendBox) -> bool:
        """The box's cgroup, read from inside it, holds the limits it was started with."""
        try:
            code, out = await self._api.exec_run(box.ref, ["cat", *_CGROUP_FILES])
        except DockerError:
            return False
        lines = out.decode(errors="replace").split()
        if code != 0 or len(lines) != 4:
            return False
        memory, quota, period, pids = lines
        if not (memory.isdigit() and quota.isdigit() and period.isdigit() and pids.isdigit()):
            return False  # "max" is no bound at all
        return (
            int(memory) == CHECK_LIMITS.memory_mb * 1024 * 1024
            and int(period) > 0
            and abs(int(quota) / int(period) - CHECK_LIMITS.cpu) < 1e-6
            and int(pids) == self._pids_limit
        )

    async def _probe(self, box: BackendBox, address: str, port: int) -> bool | None:
        """``True``: connected. ``False``: the probe ran and was refused or got no route.
        ``None``: the probe could not run (an exec error, no ``nc``) -- not evidence either way."""
        try:
            code, _ = await self._api.exec_run(
                box.ref, ["nc", "-w", str(PROBE_TIMEOUT_S), "-z", address, str(port)]
            )
        except DockerError:
            return None
        if code in _COULD_NOT_RUN:
            return None
        return code == 0

    async def _clean(
        self, runs: list[str], boxes: list[BackendBox], opened: list[tuple[str, str, int]]
    ) -> None:
        """Remove every test box and network and close the check's broker run, each step tried
        whatever the last one did."""
        for run_id, box_id, stamp in opened:
            try:
                assert self._broker is not None
                await self._broker.close_run(CHECK_TENANT, run_id, box_id=box_id, stamp=stamp)
            except Exception as exc:  # noqa: BLE001 - the next object must still be removed
                logger.warning("runner check cleanup failed: %s", type(exc).__name__)
        for box in boxes:
            try:
                await self._check.destroy_box(box)
            except Exception as exc:  # noqa: BLE001 - the next object must still be removed
                logger.warning("runner check cleanup failed: %s", type(exc).__name__)
        for run_id in runs:
            try:
                await self._check.abandon_run(run_id)
            except Exception as exc:  # noqa: BLE001 - the sweeper removes what is left
                logger.warning("runner check cleanup failed: %s", type(exc).__name__)

    # --- capacity -------------------------------------------------------------------------------

    async def capacity(self) -> RunnerCapacity:
        held = [b for b in await self._boxes.held_boxes() if b.backend.run_id not in self.checking]
        # A start in progress holds a place before its container exists; one whose container
        # exists is already counted below.
        starting = set(self._starting()) - {b.backend.run_id for b in held}
        return RunnerCapacity(
            boxes_running=sum(1 for b in held if b.running) + len(starting),
            capacity=self._capacity,
            failing_boxes=sum(1 for b in held if not b.running),
            installation_wide_egress_entries=await self._egress_entries(),
        )

    # --- running_images -------------------------------------------------------------------------

    async def running_images(self, query: RunningImagesQuery) -> RunningImages:
        """What each service of this install runs, by digest, and which asked images the host
        holds (``oaf_runner.running_images``)."""
        return await self._images.read(query)


def _dd(path: str, megabytes: int) -> list[str]:
    return ["dd", "if=/dev/zero", f"of={path}", "bs=1M", f"count={megabytes}"]


def _problems(codes: Sequence[RunnerProblemCode]) -> list[RunnerProblem]:
    """One problem per code, first occurrence first."""
    return [RunnerProblem.of(code) for code in dict.fromkeys(codes)]
