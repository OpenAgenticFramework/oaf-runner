# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``load/broker_load.py`` (oaf-runner#6, P3-5e): the concurrent streaming load test of ADR 0019's
budget. The measured run is recorded in ``load/results/``; here, at a scale that fits a unit
run, the script's own negative control: 60 ms held inside the broker must read as over budget, and
the measurement must have made calls through the broker and direct, none failing."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "load" / "broker_load.py"


def _load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("broker_load", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_injected_delay_fails_the_budget(capsys: pytest.CaptureFixture[str]) -> None:
    load = _load()
    small = ["--boxes", "2", "--streams-per-box", "2", "--duration", "2", "--setup-s", "0.5"]
    assert load.main([*small, "--inject-delay-ms", "60"]) == 1
    out = capsys.readouterr().out
    assert "OVER BUDGET" in out
    hit = float(out.split("added p95 on a cache hit:")[1].split("ms")[0])
    miss = float(out.split("added p95 on a cache miss:")[1].split("ms")[0])
    assert hit >= 55 and miss >= 55  # the 60 ms is seen, on both halves


def test_the_load_makes_calls_on_both_paths_with_none_failing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    load = _load()
    load.main(["--boxes", "2", "--streams-per-box", "1", "--duration", "2", "--setup-s", "0.5"])
    out = capsys.readouterr().out
    for half in ("hit:", "miss:"):
        line = next(x for x in out.splitlines() if x.startswith(half))
        through = int(line.split()[1])
        direct = int(line.split("), ")[1].split()[0])
        assert through > 0 and direct > 0 and "(0 failed)" in line
    assert "usage writes lost: 0" in out
