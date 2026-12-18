# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Spike (glue#55): hold or poll while a person answers a ``host_access`` card.

N runs each ask for one new host at the same moment; the person answers every card after DELAY
seconds. For each shape: the most box requests the broker held open at once, the box requests
sent, M9 ``ask_host`` calls (each run from its own address, as each box has its own), wall time and peak Python memory. In-process broker, local upstream.

    PYTHONPATH=src python measurements/host_access_wait.py --runs 50 --delay 30
"""

import argparse
import asyncio
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from oaf_kernel.contracts.m01_identity import BrokerBinding  # noqa: E402

from oaf_runner.broker.credential_free import FreeHostRoutes  # noqa: E402
from tests.broker.test_credential_free import DOCS, FREE  # noqa: E402
from tests.broker_harness import HARNESS_LIMITS, world  # noqa: E402

BOX_RESEND_S = 1.0
BROKER_ASK_S = 5.0  # the broker's own pace of asking M9, set apart from the box's


class Person:
    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.opened: dict[str, float] = {}
        self.calls = 0

    async def ask_host(self, ctx, run_id: str, host: str) -> str:
        self.calls += 1
        now = time.monotonic()
        first = self.opened.setdefault(run_id, now)
        return "allowed" if now - first >= self.delay else "pending"


async def one_shape(shape: str, runs: int, delay: float) -> dict[str, float]:
    person = Person(delay)
    held = {"now": 0, "most": 0, "sent": 0, "long": 0}
    async with world() as w:
        w.broker._credential_free = FreeHostRoutes(scheme="http", port=DOCS.port)
        w.broker._host_access = person
        w.broker._host_wait = shape
        w.broker._host_deadline_s = delay * 4
        w.broker._host_poll_s = BROKER_ASK_S
        opened = []
        for _ in range(runs):
            run = await w.broker_run(routes=[DOCS], bound=[], bind=False)
            w.broker.open_run(w._runs[run.run_id].tenant_id, run.run_id, [], [],
                              model_limits=HARNESS_LIMITS, web_access="ask")
            opened.append(run)

        sources = {r.run_id: f"10.77.{i // 250}.{i % 250 + 1}" for i, r in enumerate(opened)}
        for run_id, address in sources.items():
            w.tokens.bind(run_id, BrokerBinding(box_address=address))

        async def send(run):
            held["sent"] += 1
            held["now"] += 1
            held["most"] = max(held["most"], held["now"])
            t = time.monotonic()
            try:
                return await w.broker_call(run, f"/c/{FREE}/page", method="GET", body=b"",
                                         source=sources[run.run_id])
            finally:
                held["now"] -= 1
                held["long"] = max(held["long"], time.monotonic() - t)

        async def box(run) -> int:
            while True:
                answer = await send(run)
                if answer.code != "broker.host_access_pending":
                    return answer.status if answer.status == 200 else answer.code
                await asyncio.sleep(BOX_RESEND_S)

        tracemalloc.start()
        t0 = time.monotonic()
        statuses = await asyncio.gather(*(box(r) for r in opened))
        wall = time.monotonic() - t0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    return {
        "ok": sum(s == 200 for s in statuses),
        "other": sorted({s for s in statuses if s != 200}), "held_at_once": held["most"], "longest_request_s": round(held["long"], 1),
        "box_requests": held["sent"], "m9_asks": person.calls,
        "wall_s": round(wall, 1), "peak_kib": peak // 1024,
    }


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--runs", type=int, default=50)
    p.add_argument("--delay", type=float, default=30.0)
    p.add_argument("--shape", choices=("hold", "poll"), action="append")
    a = p.parse_args()
    print(f"runs={a.runs} answer_after={a.delay}s box_resend={BOX_RESEND_S}s broker_asks_m9_every={BROKER_ASK_S}s")
    for shape in a.shape or ("hold", "poll"):
        print(shape, await one_shape(shape, a.runs, a.delay))


if __name__ == "__main__":
    asyncio.run(main())
