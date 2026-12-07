# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every workflow under .github/workflows/ must parse, and parse without a repeated key.

PyYAML keeps the LAST of two equal keys in a mapping and says nothing, so a job that carries two
`if:` lines loads fine here. GitHub Actions rejects the file: every run ends `failure` with no job
executed, and a required check never reports. That is how two merged gates (#96 and #103) left
`test.yml` and `image.yml` unparseable on main while the suites that guard them sat in the repo.

This file is not gated by the documentation-only decision: it runs in the `test` job, which has no
job-level `if:` and no `needs:`, so a documentation-only change still runs it.
"""

from pathlib import Path

import pytest
import yaml
from yaml.constructor import ConstructorError

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


class DuplicateKey(Exception):
    pass


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with a repeated key."""

    def construct_mapping(self, node, deep=False):  # type: ignore[no-untyped-def]
        seen: dict[object, int] = {}
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            line = key_node.start_mark.line + 1
            if key in seen:
                raise DuplicateKey(
                    f"duplicate key {key!r} at line {line} (first at line {seen[key]})"
                )
            seen[key] = line
        return super().construct_mapping(node, deep)


def problem(name: str, text: str) -> str | None:
    """The fault in one workflow's text, naming the file, the key and the line; None if sound."""
    try:
        doc = yaml.load(text, Loader=UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    except DuplicateKey as e:
        return f"{name}: {e}"
    except (yaml.YAMLError, ConstructorError) as e:
        return f"{name}: does not parse: {e}"
    if not isinstance(doc, dict) or "jobs" not in doc:
        return f"{name}: no top-level `jobs:`"
    return None


def workflow_files() -> list[Path]:
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def test_the_workflow_files_are_found() -> None:
    assert len(workflow_files()) >= 5, "the glob reads nothing: every check below would pass on it"


@pytest.mark.parametrize("path", workflow_files(), ids=lambda p: p.name)
def test_a_workflow_parses_without_a_repeated_key(path: Path) -> None:
    assert problem(path.name, path.read_text()) is None


def test_the_reader_can_fail() -> None:
    # A duplicate `if:` on a job, as on main before #105: the plain loader accepts it, this refuses.
    text = (WORKFLOWS / "test.yml").read_text()
    planted = text.replace(
        "    name: test\n", "    name: test\n    if: ${{ true }}\n    if: ${{ false }}\n", 1
    )
    assert planted != text, "could not plant"
    assert isinstance(yaml.safe_load(planted), dict), "the plain loader should have accepted it"
    got = problem("test.yml", planted)
    assert got is not None and got.startswith("test.yml: duplicate key 'if' at line "), got
    assert "(first at line " in got
    assert problem("x.yml", "a: [") is not None
    assert problem("x.yml", "on: push\n") == "x.yml: no top-level `jobs:`"
