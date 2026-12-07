# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0019 Decision 7 under load: the time the broker adds to a streamed model call when many boxes
stream at once, on a token-cache hit and on a miss (oaf-runner#6, P3-5e).

``measurements/broker_budget.py`` (P2-2b) measured one call at a time. This runs ``--boxes`` runs at
once, each with ``--streams-per-box`` streams calling back to back for ``--duration`` seconds (half
on cache hits, then half on misses), through the real ``Broker`` of the broker test harness
(``tests/broker_harness.py``): the real request path -- token cache, live check, address check,
max spend (every run has a ``max_spend`` it never reaches, so the spend check, the price lookup,
the reservation and the cost bookkeeping run on every call), the model limits, stripping,
injection, redaction and the usage of record. One broker serves every run in one process and one
event loop, as the broker container does on a machine.

**Three processes, so each side's load is its own.** The upstream is ``--upstream-workers``
processes on one ``127.0.0.1`` port (``SO_REUSEPORT``), each answering a server-sent event stream
of ``--chunks`` events ``--gap-ms`` apart. The broker and the boxes' calls into it are the main
process. A third process runs the **direct** streams: as many as go through the broker, sending the
same request straight to the same upstream with the broker's own HTTP client, over the same
seconds.

**What is measured.** For each call, the time from the request reaching the broker (or, direct,
leaving the client) to the first byte of the answer (the head of a stream is where the broker's
work sits: the body then passes chunk by chunk). The added p95 is the p95 through the broker less
the p95 direct over the same half: under load the direct calls have a tail of their own (the host's
scheduling, the upstream's), and subtracting their median, as P2-2b's sequential measurement did,
would charge that tail to the broker. P2-2b's figure (p95 through less median direct) is printed
beside it, and so is the whole call's added p95. Any failed call, either way, fails the run.

**What it is not.** M01, M03 and M04 are the harness's in-process stand-ins, so the internal-call
round trips a deployment makes (the M01 lookup on a miss; the live check, route and key on every
call) are not in the figure; nor is a second machine, nor the box-facing HTTP listener (the boxes
call ``Broker.handle`` in process).

**Negative control.** ``--inject-delay-ms 60`` holds every call 60 ms inside the broker process
before its answer is read; the run must then report OVER BUDGET and exit 1. A run that passes with
it would prove the measurement cannot see the broker.

    uv run python load/broker_load.py --boxes 50 --streams-per-box 2 --duration 300
    uv run python load/broker_load.py --boxes 50 --streams-per-box 2 --duration 60 \\
        --inject-delay-ms 60
"""

import argparse
import asyncio
import contextlib
import ipaddress
import multiprocessing
import os
import platform
import socket
import ssl
import statistics
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from decimal import Decimal
from multiprocessing.connection import Connection
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from oaf_kernel.contracts.m01_identity import BrokerBinding  # noqa: E402
from oaf_kernel.contracts.m04_providers import ModelPrice  # noqa: E402
from oaf_kernel.testing.m10_runner import BrokerRun, RouteSpec  # noqa: E402
from tests import broker_harness  # noqa: E402

from oaf_runner.broker.core import BoxResponse  # noqa: E402
from oaf_runner.broker.upstream import Target, UpstreamFailed, open_exchange  # noqa: E402

BUDGET_HIT_MS = 10.0
BUDGET_MISS_MS = 40.0
MAX_SPEND = Decimal("1000000")  # never reached: the check and the bookkeeping still run
ROUTE = RouteSpec(
    route="llm",
    kind="provider",
    addresses=("151.101.1.1",),
    port=80,
    inject_header="x-api-key",
    inject_format="{}",
    methods=("POST",),
    paths=("/v1/",),
)
BODY = (
    b'{"model":"planted","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}'
)
#: M04's price for the model: every call reserves its most before it is forwarded (P3-5e).
PRICE = ModelPrice(
    price_per_input_token=Decimal("0.000003"),
    price_per_output_token=Decimal("0.000015"),
    price_per_cached_token=None,
)
_FORK = multiprocessing.get_context("fork")  # started before any event loop exists


@dataclass(frozen=True)
class Box:
    """One box: its run, and the address it calls from on its own run's network, where the
    broker listens at that network's own address (the broker's refusal budget is per box)."""

    run: BrokerRun
    tenant_id: str
    source: str
    listener: str


@dataclass
class Samples:
    first_byte: list[float] = field(default_factory=list)
    whole: list[float] = field(default_factory=list)
    errors: int = 0
    codes: dict[str, int] = field(default_factory=dict)  # through the broker: why calls failed


def percentile(values: list[float], q: float) -> float:
    return broker_harness.percentile(values, q) if values else float("nan")


# --- the upstream: its own processes --------------------------------------------------------------


def _events(chunks: int) -> list[bytes]:
    events = [
        b'event: message_start\ndata: {"type":"message_start","message":{"model":"planted",'
        b'"usage":{"input_tokens":12,"output_tokens":1}}}\n\n'
    ]
    events += [
        b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":'
        b'{"type":"text_delta","text":"token"}}\n\n'
    ] * max(0, chunks - 2)
    events.append(
        b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":8}}\n\n'
    )
    return events


def _upstream_worker(port: int, chunks: int, gap: float) -> None:
    events = [f"{len(e):x}\r\n".encode() + e + b"\r\n" for e in _events(chunks)]
    head = (
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n"
        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            length = 0
            for line in request.split(b"\r\n"):
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            if length:
                await reader.readexactly(length)
            writer.write(head + events[0])
            await writer.drain()
            for event in events[1:]:
                await asyncio.sleep(gap)
                writer.write(event)
                await writer.drain()
            writer.write(b"0\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ValueError):
            pass
        finally:
            writer.close()

    async def main() -> None:
        server = await asyncio.start_server(serve, "127.0.0.1", port, reuse_port=True, backlog=4096)
        async with server:
            await server.serve_forever()

    asyncio.run(main())


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _wait_for(port: int, deadline: float) -> None:
    while True:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
            await asyncio.sleep(0.05)


# --- the direct streams: their own process --------------------------------------------------------


async def _direct(port: int, into: Samples) -> None:
    start = time.perf_counter()
    first: float | None = None
    try:
        exchange = await open_exchange(
            addresses=[ipaddress.ip_address("127.0.0.1")],
            target=Target("http", "127.0.0.1", port, b"/v1/messages"),
            method="POST",
            headers=[("content-type", "application/json"), ("Accept-Encoding", "identity")],
            body=BODY,
            ssl_context=ssl.create_default_context(),
            network_backend=None,  # httpcore's own: a real connection to the upstream processes
        )
    except UpstreamFailed:
        into.errors += 1
        await asyncio.sleep(0.01)
        return
    try:
        async for _chunk in exchange.chunks():
            if first is None:
                first = time.perf_counter()
        end = time.perf_counter()
    except UpstreamFailed:
        first = None
    finally:
        await exchange.cut()
    if first is None:
        into.errors += 1
        return
    into.first_byte.append(first - start)
    into.whole.append(end - start)


def _direct_worker(port: int, streams: int, windows: list[float], out: Connection) -> None:
    async def window(start: float, end: float) -> Samples:
        await asyncio.sleep(max(0.0, start - time.monotonic()))
        samples = Samples()
        await asyncio.gather(*(_loop(end, lambda: _direct(port, samples)) for _ in range(streams)))
        return samples

    async def main() -> list[Samples]:
        return [await window(windows[i], windows[i + 1]) for i in range(len(windows) - 1)]

    try:
        # Plain lists: the parent may have loaded this file under another module name.
        out.send([(s.first_byte, s.whole, s.errors) for s in asyncio.run(main())])
    except BaseException as exc:  # reported, not lost with the process
        out.send(f"{type(exc).__name__}: {exc}")
    finally:
        out.close()


# --- through the broker: this process -------------------------------------------------------------


async def _through(
    w: broker_harness.World, box: Box, miss: bool, delay_s: float, into: Samples
) -> None:
    if miss:
        w.broker.token_cache.drop_run(box.tenant_id, box.run.run_id)  # the next call asks M01
    request, _ = w.request(
        box.run, "/c/llm/v1/messages", body=BODY, source=box.source, listener=box.listener
    )
    start = time.perf_counter()
    response: BoxResponse = await w.broker.handle(request)
    first: float | None = None
    try:
        if delay_s:
            await asyncio.sleep(delay_s)  # the negative control: time the broker adds
        async for _chunk in response.body:
            if first is None:
                first = time.perf_counter()
        end = time.perf_counter()
    except UpstreamFailed:
        first = None
    finally:
        await response.aclose()
    if response.code is not None or first is None:
        into.errors += 1
        into.codes[response.code or "cut"] = into.codes.get(response.code or "cut", 0) + 1
        await asyncio.sleep(0.01)  # a refusal answers at once: no spinning on it
        return
    into.first_byte.append(first - start)
    into.whole.append(end - start)


async def _loop(deadline: float, call: Callable[[], Awaitable[None]]) -> None:
    while time.monotonic() < deadline:
        await call()


async def _phase(
    w: broker_harness.World,
    boxes: list[Box],
    streams: int,
    start: float,
    end: float,
    miss: bool,
    delay_s: float,
) -> Samples:
    await asyncio.sleep(max(0.0, start - time.monotonic()))
    through = Samples()
    await asyncio.gather(
        *(
            _loop(end, lambda b=box: _through(w, b, miss, delay_s, through))
            for box in boxes
            for _ in range(streams)
        )
    )
    # Unbounded over a long run otherwise: what the harness keeps of each call.
    w.backend.connects.clear()
    w.usage.rows.clear()
    w.usage.stored.clear()
    w.usage.calls.clear()
    return through


def _median_ms(values: list[float]) -> float:
    return statistics.median(values) * 1000.0 if values else float("nan")


def _added(through: Samples, direct: Samples, attr: str, *, against_median: bool = False) -> float:
    """p95 through less p95 direct (or, ``against_median``, less the median direct: P2-2b's)."""
    ours: list[float] = getattr(through, attr)
    base: list[float] = getattr(direct, attr)
    if not ours or not base:
        return float("inf")
    baseline = statistics.median(base) if against_median else percentile(base, 0.95)
    return max(0.0, percentile(ours, 0.95) - baseline) * 1000.0


async def _measure(
    args: argparse.Namespace, port: int, windows: list[float]
) -> tuple[Samples, Samples, int]:
    async with broker_harness.world() as w:
        await _wait_for(port, time.monotonic() + 10)
        boxes: list[Box] = []
        for index in range(args.boxes):
            run = await w.broker_run(routes=(ROUTE,), max_spend=MAX_SPEND, bind=False)
            # Each box on its own run network (a /30 per run from 10.200.0.0/16), as start_box
            # makes them: its token bound to its own address.
            base = 4 * index
            listener = f"10.200.{(base + 1) // 256}.{(base + 1) % 256}"
            source = f"10.200.{(base + 2) // 256}.{(base + 2) % 256}"
            w.tokens.bind(run.run_id, BrokerBinding(box_address=source))
            tenant_id = w._runs[run.run_id].tenant_id  # type: ignore[attr-defined]
            boxes.append(Box(run, tenant_id, source, listener))
        w.usage.prices[("prv_llm", "planted")] = PRICE
        # The route's address now leads to the upstream processes.
        w.backend.routes[(ROUTE.addresses[0], ROUTE.port)] = port
        delay = args.inject_delay_ms / 1000.0
        streams = args.streams_per_box
        hit = await _phase(w, boxes, streams, windows[0], windows[1], False, delay)
        miss = await _phase(w, boxes, streams, windows[1], windows[2], True, delay)
        return hit, miss, w.broker.usage_writes_lost


def run_load(args: argparse.Namespace) -> int:
    port = _free_port()
    upstreams = [
        _FORK.Process(
            target=_upstream_worker, args=(port, args.chunks, args.gap_ms / 1000.0), daemon=True
        )
        for _ in range(args.upstream_workers)
    ]
    for process in upstreams:
        process.start()
    # Both sides run the same two windows of the same clock (CLOCK_MONOTONIC is system-wide).
    begin = time.monotonic() + args.setup_s
    half = args.duration / 2.0
    windows = [begin, begin + half, begin + 2 * half]
    receive, send = _FORK.Pipe(duplex=False)
    direct = _FORK.Process(
        target=_direct_worker,
        args=(port, args.boxes * args.streams_per_box, windows, send),
        daemon=True,
    )
    direct.start()
    try:
        hit, miss, lost = asyncio.run(_measure(args, port, windows))
        if not receive.poll(args.duration + 60):
            print("the direct streams did not report")
            return 1
        answer = receive.recv()
        if isinstance(answer, str):
            print(f"the direct streams failed: {answer}")
            return 1
        hit_direct, miss_direct = (Samples(*half) for half in answer)
    finally:
        for process in [direct, *upstreams]:
            if process.is_alive():
                process.terminate()
            process.join(5)

    hit_ms = _added(hit, hit_direct, "first_byte")
    miss_ms = _added(miss, miss_direct, "first_byte")
    print(
        f"boxes: {args.boxes}, streams per box: {args.streams_per_box}, "
        f"direct streams: {args.boxes * args.streams_per_box}, duration: {args.duration:g} s "
        f"(half on cache hits, half on misses)"
    )
    print(
        f"stream: {args.chunks} server-sent events, {args.gap_ms:g} ms apart; "
        f"upstream processes: {args.upstream_workers}"
    )
    print(f"injected delay: {args.inject_delay_ms:g} ms")
    for label, ours, base in (("hit", hit, hit_direct), ("miss", miss, miss_direct)):
        print(
            f"{label}: {len(ours.first_byte)} calls through the broker ({ours.errors} failed), "
            f"{len(base.first_byte)} direct ({base.errors} failed)"
        )
        if ours.codes:
            print(f"  failed through the broker: {dict(sorted(ours.codes.items()))}")
        print(
            f"  first byte p50/p95/p99 through: "
            f"{percentile(ours.first_byte, 0.50) * 1000:.3f} / "
            f"{percentile(ours.first_byte, 0.95) * 1000:.3f} / "
            f"{percentile(ours.first_byte, 0.99) * 1000:.3f} ms; direct median "
            f"{_median_ms(base.first_byte):.3f} ms, p95 "
            f"{percentile(base.first_byte, 0.95) * 1000:.3f} ms"
        )
        print(
            f"  added p95, first byte: {_added(ours, base, 'first_byte'):.3f} ms; "
            f"p95 less direct median (P2-2b's formula): "
            f"{_added(ours, base, 'first_byte', against_median=True):.3f} ms; "
            f"whole call: {_added(ours, base, 'whole'):.3f} ms"
        )
    print(f"usage writes lost: {lost}")
    print(f"added p95 on a cache hit:  {hit_ms:.3f} ms (budget {BUDGET_HIT_MS} ms)")
    print(f"added p95 on a cache miss: {miss_ms:.3f} ms (budget {BUDGET_MISS_MS} ms)")
    failed = hit.errors + miss.errors + hit_direct.errors + miss_direct.errors
    within = hit_ms <= BUDGET_HIT_MS and miss_ms <= BUDGET_MISS_MS and failed == 0 and lost == 0
    print("within budget" if within else "OVER BUDGET")
    return 0 if within else 1


def _header() -> str:
    commit = "unknown"
    with contextlib.suppress(OSError, subprocess.CalledProcessError):
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            cwd=Path(__file__).resolve().parent,
        ).stdout.strip()
    return (
        f"host: {platform.node()}, commit {commit}, {time.strftime('%Y-%m-%d %H:%M:%S %Z')}, "
        f"python {platform.python_version()}, {os.cpu_count()} cpus, "
        f"load average {' '.join(f'{x:.2f}' for x in os.getloadavg())}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--boxes", type=int, default=50)
    parser.add_argument("--streams-per-box", type=int, default=2)
    parser.add_argument("--duration", type=float, default=300.0, help="seconds, both halves")
    parser.add_argument("--chunks", type=int, default=20, help="events per streamed answer")
    parser.add_argument("--gap-ms", type=float, default=10.0, help="between two events")
    parser.add_argument("--upstream-workers", type=int, default=4)
    parser.add_argument("--setup-s", type=float, default=3.0, help="before the first window")
    parser.add_argument("--inject-delay-ms", type=float, default=0.0, help="negative control")
    args = parser.parse_args(argv)
    if (
        args.boxes < 1
        or args.streams_per_box < 1
        or args.duration <= 0
        or args.chunks < 2
        or args.upstream_workers < 1
    ):
        parser.error("boxes, streams, duration and workers are positive; chunks at least 2")
    print(_header())
    return run_load(args)


if __name__ == "__main__":
    raise SystemExit(main())
