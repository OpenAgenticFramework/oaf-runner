# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 OQ 6 (Gaps G16): what one network per run costs on this Docker host.

Measures, on the daemon at ``--docker-host``:

* the time to create ``N`` per-run networks **at once** (``Internal``, isolated gateway mode, one
  ``/28`` each -- ``network_config``, exactly as a run's), p50 and p95, for each ``N`` in
  ``--concurrency`` (default 1, 50 and 200);
* how many of those networks one container -- standing in for the broker, which is attached to
  every run's network -- can be attached to, up to ``--attach`` (default 200), and the attach time.

Every object it makes is named ``oaf-probe-netcap-<run>-*``, carries the label
``org.openagenticframework.measurement=network-per-run-<run>`` (``<run>`` random per invocation,
so its cleanup removes only its own objects) and **not** the runner's managed label (so
no runner's sweeper takes them mid-measurement), and is removed before it exits, whatever happened.
It prunes nothing and touches nothing else.

    uv run python measurements/network_per_run.py --pool 172.31.128.0/18 > \\
        measurements/results/network-per-run-$(date +%F).txt
"""

import argparse
import asyncio
import ipaddress
import secrets
import statistics
import time
from typing import Any

from oaf_runner.backends.docker import network_config
from oaf_runner.backends.docker_api import DockerApi

LABEL = "org.openagenticframework.measurement"
# Unique to this invocation: the cleanup removes only what this run made, never another
# invocation's networks running beside it on the same daemon.
VALUE = f"network-per-run-{secrets.token_hex(4)}"
PREFIX = f"oaf-probe-netcap-{VALUE[-8:]}"


def _p(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))]


def _body(index: int, subnet: str) -> dict[str, Any]:
    body = network_config(f"{PREFIX}-{index}", f"run_{index:032x}", subnet)
    body["Labels"] = {LABEL: VALUE}
    return body


async def _free_subnets(api: DockerApi, pool: str, count: int) -> list[str]:
    used = []
    for network in await api.list_networks():
        for config in (network.get("IPAM") or {}).get("Config") or []:
            if config.get("Subnet"):
                used.append(ipaddress.ip_network(config["Subnet"], strict=False))
    free = [
        str(s)
        for s in ipaddress.ip_network(pool).subnets(new_prefix=28)
        if not any(s.overlaps(u) for u in used)
    ]
    if len(free) < count:
        raise SystemExit(f"the pool has {len(free)} free /28s, {count} needed")
    return free[:count]


async def _create_at_once(
    api: DockerApi, subnets: list[str], base: int
) -> tuple[list[str], list[float]]:
    async def one(index: int, subnet: str) -> tuple[str, float]:
        started = time.perf_counter()
        network_id = await api.create_network(_body(base + index, subnet))
        return network_id, time.perf_counter() - started

    made = await asyncio.gather(*(one(i, s) for i, s in enumerate(subnets)))
    return [m[0] for m in made], [m[1] for m in made]


async def _cleanup(api: DockerApi, container: str | None) -> None:
    if container is not None:
        await api.remove_container(container)
    for network in await api.list_networks(f"{LABEL}={VALUE}"):
        await api.remove_network(str(network["Id"]))


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--docker-host", default="unix:///var/run/docker.sock")
    parser.add_argument("--pool", required=True)
    parser.add_argument("--concurrency", default="1,50,200")
    parser.add_argument("--attach", type=int, default=200)
    parser.add_argument("--image", default="busybox:1.36")
    args = parser.parse_args()
    levels = [int(n) for n in args.concurrency.split(",")]
    api = DockerApi(args.docker_host)
    container: str | None = None
    try:
        version = await api._json("version", "GET", "/version")  # noqa: SLF001
        print(f"daemon {version.get('Version')} kernel {version.get('KernelVersion')}")
        print(f"pool {args.pool}, /28 per network, Internal + isolated gateway mode")
        base = 0
        for n in levels:
            subnets = await _free_subnets(api, args.pool, n)
            started = time.perf_counter()
            ids, times = await _create_at_once(api, subnets, base)
            wall = time.perf_counter() - started
            ms = [t * 1000 for t in times]
            print(
                f"create {n:>4} at once: p50 {statistics.median(ms):8.1f} ms  "
                f"p95 {_p(ms, 0.95):8.1f} ms  max {max(ms):8.1f} ms  wall {wall:6.2f} s"
            )
            base += n
            if n != levels[-1]:
                for network_id in ids:
                    await api.remove_network(network_id)
        held = [str(n["Id"]) for n in await api.list_networks(f"{LABEL}={VALUE}")]
        container = await api.create_container(
            f"{PREFIX}-broker",
            {
                "Image": args.image,
                "Cmd": ["sleep", "3600"],
                "Labels": {LABEL: VALUE},
                # Started on the first network: a container on ``none`` cannot be attached to
                # any other (the daemon answers 400), and the broker always sits on a network.
                "HostConfig": {"NetworkMode": held[0]},
            },
        )
        await api.start_container(container)
        attached, attach_ms, failure = 1, [], ""
        for network_id in held[1 : args.attach]:
            started = time.perf_counter()
            try:
                await api.connect_network(network_id, container, aliases=())
            except Exception as exc:  # noqa: BLE001 - the failure point is the measurement
                failure = f"{type(exc).__name__} {getattr(exc, 'status', '')}"
                break
            attach_ms.append((time.perf_counter() - started) * 1000)
            attached += 1
        print(
            f"attach one container: {attached} of {min(args.attach, len(held))} networks"
            + (f", first failure {failure}" if failure else ", no failure (the measurement's cap)")
        )
        if attach_ms:
            print(
                f"attach time: p50 {statistics.median(attach_ms):.1f} ms  "
                f"p95 {_p(attach_ms, 0.95):.1f} ms  last {attach_ms[-1]:.1f} ms"
            )
    finally:
        await _cleanup(api, container)
        await api.aclose()


if __name__ == "__main__":
    asyncio.run(main())
