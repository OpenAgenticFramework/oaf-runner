# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Credential-free routes: a builder's allowed hosts as broker routes (C41; ADR 0002 rule 11).

A frozen agent's ``allowed_hosts`` (M6, checked at publish) become routes named ``free.<host>``
(oaf-box#26: the name the box's built-in tools look for), opened on the broker with the run's
other routes. Nothing is injected on them, and every incoming credential is still stripped.

* **Which hosts.** ``start_box`` reads them from ``BoxSpec.engine_spec`` -- the frozen definition
  M9 built, never anything the box sends -- and refuses (``box.start_failed``) a host that is not
  a plain lowercase DNS name: no IP literal, no port, no trailing dot, no user. The broker opens
  only the names ``start_box`` gave it, so a box cannot reach a host its agent was not allowed.
* **Where they go.** ``https://<host>`` on port 443, the scheme and port the box's tools assume
  (``oaf_box.builtin._route``). The name is the whole route: nothing else is looked up.
* **The address check** is the broker's own, on every connection, with route kind
  ``credential_free`` (R30: a provider route's allowlist entry never admits a builder's host), on
  the resolved address; the broker never follows a redirect, so a ``Location`` pointing inside is
  only an answer, and a next request to it is refused as an unbound route.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import UpstreamRoute
from oaf_kernel.errors import ApiError

__all__ = [
    "FREE_ROUTE_PREFIX",
    "MAX_FREE_ROUTES",
    "FreeHostRoutes",
    "free_host",
    "free_route_name",
    "free_routes_from_engine_spec",
]

#: A credential-free route is named ``free.<host>`` (oaf-box#26).
FREE_ROUTE_PREFIX = "free."
#: The broker opens at most this many per run (the control channel's route bound).
MAX_FREE_ROUTES = 64

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")


def free_host(host: str) -> str:
    """``host`` if it is a plain lowercase DNS name of two labels or more whose last label is not
    all digits (so never an IP literal); else ``ValueError``."""
    if not isinstance(host, str) or _HOST.fullmatch(host) is None:
        # Also every IPv6 literal: ``:`` is not a DNS name's character.
        raise ValueError("an allowed host is a lowercase DNS name")
    if host.rsplit(".", 1)[1].isdigit():
        # Every IPv4 literal, and any name a resolver might read as one.
        raise ValueError("an allowed host is a name, never an address")
    return host


def free_route_name(host: str) -> str:
    return FREE_ROUTE_PREFIX + free_host(host)


def free_routes_from_engine_spec(engine_spec: Mapping[str, Any] | None) -> list[str]:
    """The ``free.<host>`` names of the frozen agent's allowed hosts, sorted and unique; empty for
    a box that runs no engine. ``ValueError`` for anything that is not a list of valid hosts."""
    if engine_spec is None:
        return []
    definition = engine_spec.get("definition")
    if not isinstance(definition, Mapping):
        return []
    hosts = definition.get("allowed_hosts", ())
    if isinstance(hosts, str) or not isinstance(hosts, Sequence):
        raise ValueError("allowed_hosts is a list")
    names = sorted({free_route_name(h) for h in hosts})
    if len(names) > MAX_FREE_ROUTES:
        raise ValueError("too many allowed hosts")
    return names


class FreeHostRoutes:
    """The broker's ``CredentialFreeRoutes``: the route a ``free.<host>`` name names.

    ``scheme`` and ``port`` are fixed per broker (``https``, 443); a test points them at its own
    local upstream. The broker only asks for names the run was opened with."""

    def __init__(self, *, scheme: str = "https", port: int | None = None) -> None:
        if scheme not in ("https", "http"):
            raise ValueError("a credential-free route is http(s)")
        self._scheme = scheme
        self._port = port

    async def credential_free_route(self, ctx: TenantContext, route: str) -> UpstreamRoute:
        if not route.startswith(FREE_ROUTE_PREFIX):
            raise ApiError("connection.not_found", status=404)
        try:
            host = free_host(route.removeprefix(FREE_ROUTE_PREFIX))
        except ValueError:
            raise ApiError("connection.not_found", status=404) from None
        port = f":{self._port}" if self._port is not None else ""
        return UpstreamRoute(
            kind="credential_free", base_url=f"{self._scheme}://{host}{port}", inject_header=None
        )
