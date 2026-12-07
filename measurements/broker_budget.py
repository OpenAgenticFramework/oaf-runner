# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0019 Decision 7: the time the broker adds to one call, on a token-cache hit and a miss.

Sequential, ``--calls`` per side (default 1,000), through the real ``Broker`` of the broker test
harness (``tests/broker_harness.py``): the real request path, address check, header stripping,
injection, redaction and an HTTP/1.1 upstream on ``127.0.0.1``. M01, M03 and M04 are the harness's
in-process stand-ins, so this measures the broker's own work and the cache's effect on it, **not**
the internal-call round trips to ``oaf-api`` that a deployment adds on a miss (M01 lookup) and on
every call (the live check, the route and the key). The figure is the p95 of the broker's whole
time less the median of the same request sent straight to the upstream.

Concurrent streaming load is phase 3 (M10 phase table; ``load/broker_load.py``, P3-5e).

    uv run python measurements/broker_budget.py > \\
        measurements/results/broker-budget-$(date +%F).txt
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from oaf_kernel.testing.m10_runner import RouteSpec  # noqa: E402
from tests import broker_harness  # noqa: E402

BUDGET_HIT_MS = 10.0
BUDGET_MISS_MS = 40.0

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


async def measure(calls: int) -> tuple[float, float]:
    broker_harness.LATENCY_CALLS = calls
    async with broker_harness.world() as w:
        run = await w.broker_run(routes=(ROUTE,))
        miss = await w.added_latency_ms(run, "/c/llm/v1/messages", cached=False)
        hit = await w.added_latency_ms(run, "/c/llm/v1/messages", cached=True)
    return hit, miss


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--calls", type=int, default=1000)
    args = parser.parse_args()
    hit, miss = asyncio.run(measure(args.calls))
    print(f"calls per side: {args.calls}, sequential")
    print(f"added p95 on a cache hit:  {hit:.3f} ms (budget {BUDGET_HIT_MS} ms)")
    print(f"added p95 on a cache miss: {miss:.3f} ms (budget {BUDGET_MISS_MS} ms)")
    within = hit <= BUDGET_HIT_MS and miss <= BUDGET_MISS_MS
    print("within budget" if within else "OVER BUDGET")
    return 0 if within else 1


if __name__ == "__main__":
    raise SystemExit(main())
