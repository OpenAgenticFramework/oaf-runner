# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every runtime dependency's licence is on the allowlist (audit G56, ADR 0010). Usage:

    .venv/bin/python -I check_licences.py --allowlist allowlist.txt --repo-licence AGPL-3.0 \\
        [--own-path <checkout>] [--path <site-packages> ...]

Run with the interpreter of the environment to check (after `uv sync --frozen --no-dev`, so only
runtime dependencies are installed). It reads each installed distribution's metadata: the
`License-Expression` (PEP 639) first, then a `License` field that is an SPDX expression or a known
alias, then the `License :: ...` classifiers (all of them must be allowed). A distribution whose
licence cannot be read, or whose licence is not allowed for this repository's licence, fails and is
named. The organization's own packages (installed from github.com/OpenAgenticFramework, or from a
path inside `--own-path`) carry the repository's own licence and are skipped, by name in the output.

Standard library only. A local copy of the glue repository's scripts/licences/check_licences.py at
v0.1.0 (f403197), which its reusable licence workflow embeds, plus one alias (marked below). Drop
this copy and call that workflow once a glue tag carries the alias.
"""

import argparse
import json
import re
import sys
from importlib import metadata
from pathlib import Path
from urllib.parse import unquote, urlparse

REPO_LICENCES = {
    "AGPL-3.0": "agpl",
    "AGPL-3.0-only": "agpl",
    "AGPL-3.0-or-later": "agpl",
    "Apache-2.0": "apache",
}
SCOPES = {"all", "agpl"}

# Deprecated SPDX identifiers still found in metadata, and the identifier they mean.
DEPRECATED = {"LGPL-3.0": "LGPL-3.0-only", "LGPL-3.0+": "LGPL-3.0-or-later"}

# A `License` field that is not an SPDX expression but names exactly one licence.
ALIASES = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    # Local addition: protobuf's wheels carry exactly this field and no classifier or expression.
    "3-clause bsd license": "BSD-3-Clause",
    "isc license": "ISC",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
}

# Trove classifiers that name one licence. "BSD License" is absent on purpose: it does not say
# which BSD licence, and BSD-4-Clause is not allowed.
CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: MIT No Attribution License (MIT-0)": "MIT-0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Zero-Clause BSD (0BSD)": "0BSD",
    "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v3 or later (LGPLv3+)": (
        "LGPL-3.0-or-later"
    ),
}

OWN_URL = re.compile(r"^(git\+)?(ssh|https)://(git@)?github\.com[/:]OpenAgenticFramework/", re.I)
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+-]+)")


class LicenceError(Exception):
    """A licence or the allowlist could not be read; the message says what."""


# ------------------------------------------------------------------------------- the allowlist


def normalise(name: str) -> str:
    """A distribution name as PEP 503 compares it: lowercase, runs of -_. collapsed to -."""
    return re.sub(r"[-_.]+", "-", (name or "").strip()).lower()


def load_allowlist(text: str) -> dict[str, tuple[str, frozenset[str] | None]]:
    """``{spdx_id: (scope, packages)}``; refuses any line outside ``<id> <scope> [packages]``.

    ``packages`` is ``None`` when the entry covers every distribution, or a frozenset of
    PEP 503-normalised names when the entry is limited to those. A weak-copyleft licence is
    admitted this way -- named, not as a class -- so that adding a second LGPL dependency is a
    decision somebody has to make rather than something that passes.
    """
    allowed: dict[str, tuple[str, frozenset[str] | None]] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) not in (2, 3) or parts[1] not in SCOPES:
            raise LicenceError(
                f"allowlist line {n}: expected '<SPDX id> all|agpl [pkg,pkg]', got {raw!r}"
            )
        if parts[0] in allowed:
            raise LicenceError(f"allowlist line {n}: {parts[0]} given twice")
        packages = None
        if len(parts) == 3:
            names = [normalise(x) for x in parts[2].split(",") if x.strip()]
            if not names:
                raise LicenceError(f"allowlist line {n}: the package list is empty, got {raw!r}")
            packages = frozenset(names)
        allowed[parts[0]] = (parts[1], packages)
    if not allowed:
        raise LicenceError("the allowlist is empty")
    return allowed


# ------------------------------------------------------------------------------- SPDX expressions


def parse_expression(text: str):
    """A tree of ``("id", name)``, ``("and", [..])``, ``("or", [..])``; ``LicenceError`` otherwise.

    ``WITH`` binds an exception to an identifier; the pair is kept as one identifier
    (``"X WITH Y"``), which no allowlist line names, so it is refused.
    """
    pos, tokens = 0, []
    while pos < len(text.rstrip()):
        m = TOKEN.match(text, pos)
        if not m:
            raise LicenceError(f"cannot read {text!r} as an SPDX expression")
        tokens.append(m.group(1))
        pos = m.end()
    if not tokens:
        raise LicenceError("empty licence expression")

    def peek_op():
        return tokens[0].upper() if tokens and tokens[0].upper() in ("AND", "OR", "WITH") else None

    def atom():
        if not tokens:
            raise LicenceError(f"{text!r} ends early")
        tok = tokens.pop(0)
        if tok == "(":
            node = disjunction()
            if not tokens or tokens.pop(0) != ")":
                raise LicenceError(f"unbalanced parentheses in {text!r}")
            return node
        if tok == ")" or tok.upper() in ("AND", "OR", "WITH"):
            raise LicenceError(f"unexpected {tok!r} in {text!r}")
        name = DEPRECATED.get(tok, tok)
        if peek_op() == "WITH":
            tokens.pop(0)
            if not tokens or tokens[0] in ("(", ")"):
                raise LicenceError(f"WITH without an exception in {text!r}")
            name = f"{name} WITH {tokens.pop(0)}"
        return ("id", name)

    def conjunction():
        parts = [atom()]
        while peek_op() == "AND":
            tokens.pop(0)
            parts.append(atom())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def disjunction():
        parts = [conjunction()]
        while peek_op() == "OR":
            tokens.pop(0)
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else ("or", parts)

    tree = disjunction()
    if tokens:
        raise LicenceError(f"cannot read {text!r} as an SPDX expression")
    return tree


def allowed_by(
    tree, allowed: dict[str, tuple[str, frozenset[str] | None]], scope: str, package: str
) -> bool:
    """Is this SPDX expression permitted for *package* in a repository of *scope*?

    ``package`` is required rather than defaulted: an entry limited to named packages must not
    silently cover everything because a caller forgot to say which distribution it was reading.
    A guard that fails open is not a guard.
    """
    kind, value = tree
    if kind == "id":
        entry = allowed.get(value)
        if entry is None:
            return False
        entry_scope, packages = entry
        if entry_scope != "all" and not (scope == "agpl" and entry_scope == "agpl"):
            return False
        return packages is None or normalise(package) in packages
    results = [allowed_by(t, allowed, scope, package) for t in value]
    return all(results) if kind == "and" else any(results)


# ------------------------------------------------------------------------------- distributions


def licence_of(meta) -> tuple[str, str]:
    """``(expression, where it came from)``, or ``LicenceError`` when nothing names a licence."""
    expr = (meta.get("License-Expression") or "").strip()
    if expr:
        parse_expression(expr)
        return expr, "License-Expression"
    field = (meta.get("License") or "").strip()
    if field.upper() == "UNKNOWN":  # what old setuptools writes when nothing was declared
        field = ""
    if field and "\n" not in field:
        if field.lower() in ALIASES:
            return ALIASES[field.lower()], "License"
        try:
            parse_expression(field)
            return field, "License"
        except LicenceError:
            pass
    ids = [
        CLASSIFIERS.get(c, c)
        for c in meta.get_all("Classifier") or []
        if c.startswith("License ::")
    ]
    if ids:
        unknown = [i for i in ids if i.startswith("License ::")]
        if unknown:
            raise LicenceError(f"licence classifier names no single SPDX licence: {unknown[0]!r}")
        return " AND ".join(sorted(set(ids))), "classifiers"
    raise LicenceError("no licence metadata (License-Expression, License or a licence classifier)")


def own_package(dist, own_path: Path | None) -> bool:
    try:
        raw = dist.read_text("direct_url.json")
    except OSError:
        return False
    if not raw:
        return False
    try:
        url = json.loads(raw).get("url", "")
    except ValueError:
        return False
    if OWN_URL.match(url):
        return True
    parsed = urlparse(url)
    if own_path is not None and parsed.scheme == "file":
        # The caller's own project only: anything vendored below it is somebody else's code.
        return Path(unquote(parsed.path)).resolve() == own_path
    return False


def check(dists, allowed: dict[str, str], scope: str, own_path: Path | None):
    """``(failures, checked, own)``: failure lines, and the names checked and skipped as own."""
    # Every distribution is checked, including a second copy of one name (a stale environment):
    # skipping it by name would let its licence through unread.
    failures, checked, own = [], [], []
    for dist in sorted(
        dists, key=lambda d: ((d.metadata["Name"] or "").lower(), d.metadata["Version"] or "")
    ):
        meta = dist.metadata
        name = meta["Name"]
        if not name:
            failures.append(f"a distribution at {getattr(dist, '_path', '?')} has no name")
            continue
        label = f"{name} {meta['Version']}"
        if own_package(dist, own_path):
            own.append(label)
            continue
        checked.append(label)
        try:
            expr, source = licence_of(meta)
        except LicenceError as exc:
            failures.append(f"{label}: {exc}")
            continue
        if not allowed_by(parse_expression(expr), allowed, scope, name):
            where = "an AGPL-3.0" if scope == "agpl" else "an Apache-2.0"
            named = sorted(
                n
                for ident, (_, pkgs) in allowed.items()
                if pkgs is not None and ident in expr
                for n in pkgs
            )
            why = f"; {expr} is permitted only for {', '.join(named)}" if named else ""
            failures.append(
                f"{label}: licence {expr!r} (from {source}) is not allowed in "
                f"{where} repository{why}"
            )
    return failures, checked, own


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--allowlist", required=True)
    ap.add_argument("--repo-licence", required=True)
    ap.add_argument("--own-path")
    ap.add_argument(
        "--path", action="append", help="a site-packages directory (default: this interpreter's)"
    )
    args = ap.parse_args(argv)

    scope = REPO_LICENCES.get(args.repo_licence)
    if scope is None:
        print(
            f"FAIL repository licence {args.repo_licence!r} "
            f"is not one of {', '.join(REPO_LICENCES)}"
        )
        return 1
    try:
        allowed = load_allowlist(Path(args.allowlist).read_text())
    except (LicenceError, OSError) as exc:
        print(f"FAIL {exc}")
        return 1
    if args.path:
        missing = [p for p in args.path if not Path(p).is_dir()]
        if missing:
            print(f"FAIL no such directory: {', '.join(missing)}")
            return 1
        dists = list(metadata.distributions(path=args.path))
    else:
        if sys.prefix == sys.base_prefix:
            print(
                "FAIL not run from a virtual environment; "
                "run it with the project's .venv/bin/python"
            )
            return 1
        dists = list(metadata.distributions())
    own_path = Path(args.own_path).resolve() if args.own_path else None
    failures, checked, own = check(dists, allowed, scope, own_path)
    for label in own:
        print(f"SKIP {label}: the organization's own package")
    for f in failures:
        print(f"FAIL {f}")
    if failures:
        return 1
    print(f"PASS {len(checked)} third-party distributions, every licence on the allowlist")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
