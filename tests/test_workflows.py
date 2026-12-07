# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The licence workflow checks the runtime set on every pull request (audit G56)."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def test_licences_workflow_checks_the_runtime_set() -> None:
    text = (WORKFLOWS / "licences.yml").read_text()
    assert re.search(r"^\s+pull_request:$", text, re.M), "the check must run on every pull request"
    assert "uv sync --frozen --no-dev\n" in text
    assert ".venv/bin/python -I scripts/licences/check_licences.py" in text
    assert "--allowlist scripts/licences/allowlist.txt" in text
    assert "--repo-licence Apache-2.0" in text  # glue#587
    assert "continue-on-error" not in text
    assert "secrets." not in text.replace("secrets.OAF_KERNEL_DEPLOY_KEY", "")
