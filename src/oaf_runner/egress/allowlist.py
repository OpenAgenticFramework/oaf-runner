# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The operator egress allowlist (contract M10 section 2 *Egress allowlist*; rulings R18, R30).

* :class:`Allowlist` is the in-memory matcher the address check consults. An entry admits its
  target on its port, for its tenants (or ``all``) and its route kinds, and nothing else. It is
  only ever asked about a **private** address: every other refusal is applied before it.
* :func:`validate_entries` is the write-time check of ``updateEgressAllowlist``: the kernel's
  ``EgressAllowlistEntry`` validates each entry's shape, and this adds what only the callee knows
  (the installation's own networks) plus a cap on the list's length.
* :class:`AllowlistStore` reads and replaces the table ``m10_runner.egress_allowlist`` on a
  connection the caller opened through the kernel's transaction helpers: the whole list through
  A144 ``egress_allowlist_entries()``, every write through A143 ``replace_egress_allowlist(jsonb)``,
  and the address check's four columns directly (M10 sections 1 and 2; RA1).

The table is installation-scoped (no ``tenant_id``, outside the tenant wall). Tenant ids are kept as
UUIDs in the database and written ``ten_<hex>`` at the boundary (rules 7).
"""

import ipaddress
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from oaf_kernel.contracts.m10_runner import (
    EGRESS_ALLOWLIST_ENTRY_INVALID,
    EgressAllowlist,
    EgressAllowlistEntry,
    RouteKind,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# More entries than this in one list is refused; an allowlist is a short list of named exceptions.
MAX_ENTRIES = 500

__all__ = [
    "MAX_ENTRIES",
    "Allowlist",
    "AllowlistStore",
    "invalid_entry",
    "parse_allowlist",
    "host_spelling_is_ambiguous",
    "snapshot",
    "validate_entries",
]


_LETTER = re.compile(r"[a-z]", re.IGNORECASE)
_HEX_NUMBER = re.compile(r"0x[0-9a-f]*", re.IGNORECASE)


def host_spelling_is_ambiguous(host: str) -> bool:
    """Whether ``host`` is neither an IP literal in its one standard spelling nor a host name.

    A host is a canonical dotted-quad IPv4 address, a valid IPv6 literal, or a name whose last
    label holds a letter and is not a ``0x`` number. Everything else is a numeric spelling the
    system resolver reads as an IPv4 literal -- ``1684301000``, ``0x646464c8`` and
    ``100.100.25800`` are all ``100.100.100.200``, ``2852039166`` is ``169.254.169.254``, and
    ``0177.0.0.1`` is loopback -- so it is refused rather than matched or resolved as a name.
    ``host`` is compared as the address check normalises it (no trailing dot).
    """
    host = host.rstrip(".")
    if not host:
        return True
    try:
        ipaddress.ip_address(host)  # strict: no leading zeros, no short or integer forms
        return False
    except ValueError:
        pass
    if ":" in host:
        return True  # looks like IPv6 and is not a valid literal
    last = host.rsplit(".", 1)[-1]
    return _LETTER.search(last) is None or _HEX_NUMBER.fullmatch(last) is not None


def invalid_entry() -> ApiError:
    """``egress.allowlist_entry_invalid``: no details, so a refused value is never echoed."""
    return ApiError(EGRESS_ALLOWLIST_ENTRY_INVALID, status=400)


@dataclass(frozen=True)
class _Compiled:
    network: IPNetwork | None  # an IP or range target
    host: str | None  # a host-name target, already lower-case with no trailing dot
    port: int
    tenants: frozenset[str] | Literal["all"]
    route_kinds: frozenset[str]


def _compile(entry: EgressAllowlistEntry) -> _Compiled:
    try:
        network: IPNetwork | None = ipaddress.ip_network(entry.target, strict=True)
        host = None
    except ValueError:
        network, host = None, entry.target
    tenants: frozenset[str] | Literal["all"] = (
        "all" if entry.tenants == "all" else frozenset(entry.tenants)
    )
    return _Compiled(network, host, entry.port, tenants, frozenset(entry.route_kinds))


class Allowlist:
    """The entries the address check may lift a private-address refusal with."""

    def __init__(self, entries: Iterable[EgressAllowlistEntry] = ()) -> None:
        self._entries = tuple(_compile(e) for e in entries)

    @classmethod
    def compiled(cls, entries: Iterable[_Compiled]) -> "Allowlist":
        """From entries already compiled, as :meth:`AllowlistStore.for_fetch` reads them."""
        found = cls()
        found._entries = tuple(entries)
        return found

    def admits(
        self,
        address: IPAddress,
        *,
        host: str,
        port: int,
        tenant_id: str | None,
        route_kind: RouteKind,
    ) -> bool:
        """Whether one entry admits ``address`` (reached as ``host``) on ``port``.

        ``host`` is the URL's host, normalised (lower-case, no trailing dot). A host-name entry
        matches that name exactly; an IP or range entry matches the address, compared as the
        IPv4 address it embeds when it embeds one (the caller passes that form). A request with no
        tenant (``tenant_id`` ``None``) is admitted only by ``all`` entries.
        """
        for entry in self._entries:
            if entry.port != port or route_kind not in entry.route_kinds:
                continue
            if entry.tenants != "all" and (tenant_id is None or tenant_id not in entry.tenants):
                continue
            if entry.network is not None:
                if address.version == entry.network.version and address in entry.network:
                    return True
            elif entry.host == host:
                return True
        return False


#: The route kinds ``egress_allowlist`` can store: 0006's nine. Route kind ``mail`` (the broker's
#: mail routes, OpenAgenticFramework#382) joins with its own migration and the paired oaf-api guard
#: pin (OpenAgenticFramework#668 follow-up); until then an entry naming it is invalid, so a mail
#: server on a private address is not admitted, which is the stricter direction.
STORED_ROUTE_KINDS: frozenset[str] = frozenset(
    {
        "provider",
        "connection",
        "credential_free",
        "key_test",
        "watcher",
        "mcp",
        "oauth",
        "webhook_delivery",
        "chat_delivery",
    }
)


def parse_allowlist(body: bytes) -> EgressAllowlist:
    """The request body of ``updateEgressAllowlist``; any defect is ``allowlist_entry_invalid``."""
    try:
        return EgressAllowlist.model_validate_json(body)
    except (ValidationError, ValueError):
        raise invalid_entry() from None


def validate_entries(
    allowlist: EgressAllowlist, platform_networks: Sequence[IPNetwork]
) -> EgressAllowlist:
    """Refuse a list the kernel's shape check passes but this installation must not take.

    An IP or range target overlapping one of the installation's own networks (the database, the
    internal listeners, the per-run networks: only this service knows them) is invalid, as is a
    list longer than :data:`MAX_ENTRIES`, and a host-name target spelled as a number
    (:func:`host_spelling_is_ambiguous`), which the kernel's shape check admits for the ``0x``
    form.
    """
    if len(allowlist.entries) > MAX_ENTRIES:
        raise invalid_entry()
    for entry in allowlist.entries:
        if not set(entry.route_kinds) <= STORED_ROUTE_KINDS:
            # A kind the kernel names that the table's CHECK and A143 cannot hold yet: refused
            # here as invalid, never sent to the database to fail there.
            raise invalid_entry()
        compiled = _compile(entry)
        if compiled.network is None:
            if host_spelling_is_ambiguous(entry.target):
                raise invalid_entry()
            continue
        for platform in platform_networks:
            if platform.version == compiled.network.version and compiled.network.overlaps(platform):
                raise invalid_entry()
    return allowlist


# ``oaf_worker`` holds SELECT on these four columns of the table and nothing else (M10 section 1).
# An empty ``tenants`` is ``all``: the table's CHECK makes it exactly equivalent to ``all_tenants``,
# which this login cannot read.
_SELECT_FOR = text(
    "SELECT target, port, tenants, route_kinds "
    "FROM m10_runner.egress_allowlist "
    "WHERE CAST(:kind AS text) = ANY (route_kinds) "
    "AND (cardinality(tenants) = 0 OR CAST(:tenant AS uuid) = ANY (tenants))"
)
_SELECT_ALL_TENANTS_FOR = text(
    "SELECT target, port, tenants, route_kinds "
    "FROM m10_runner.egress_allowlist "
    "WHERE CAST(:kind AS text) = ANY (route_kinds) AND cardinality(tenants) = 0"
)
# A144, the only whole read and the only read of ``reason``; it refuses a non-operator caller.
_ENTRIES = text(
    'SELECT "position", target, port, tenants, route_kinds, reason '
    "FROM m10_runner.egress_allowlist_entries()"
)
# A143, the only write: it checks the caller, locks, validates every entry and replaces the list.
_REPLACE = text("SELECT m10_runner.replace_egress_allowlist(CAST(:entries AS jsonb))")
# The lock A143 takes. The store takes it first so the list it reads as ``before`` is the list
# A143 replaces; an advisory lock taken twice in one transaction is simply held twice.
_LOCK = text("SELECT pg_advisory_xact_lock(4, 0)")

# SQLSTATEs the two definers raise (M10 section 2).
_REFUSED_CALLER = "42501"
_INVALID_ENTRY = "22023"


def _tenants(row: Any) -> list[str] | Literal["all"]:
    return "all" if not row.tenants else [from_uuid(t, "ten") for t in row.tenants]


def _entry(row: Any) -> EgressAllowlistEntry:
    return EgressAllowlistEntry(
        target=row.target,
        port=row.port,
        tenants=_tenants(row),
        route_kinds=cast(list[RouteKind], list(row.route_kinds)),
        reason=row.reason,
    )


def _matcher(row: Any) -> _Compiled:
    """One row of the four granted columns, compiled for matching. There is no ``reason`` to
    build an :class:`EgressAllowlistEntry` with, and the matcher never needed one."""
    try:
        network: IPNetwork | None = ipaddress.ip_network(row.target, strict=True)
        host = None
    except ValueError:
        network, host = None, row.target
    tenants = _tenants(row)
    return _Compiled(
        network,
        host,
        row.port,
        "all" if tenants == "all" else frozenset(tenants),
        frozenset(row.route_kinds),
    )


def _sqlstate(error: DBAPIError) -> str | None:
    return getattr(error.orig, "sqlstate", None)


# The message prefix both definers raise their own refusals with. 42501 alone also means that the
# definer's owner lacks a privilege -- an installation fault, which must surface as a 500 and not
# reach an operator as "you are not an operator".
_DEFINER_MESSAGE = "egress allowlist: "


def _message(error: DBAPIError) -> str:
    diag = getattr(error.orig, "diag", None)
    return str(getattr(diag, "message_primary", None) or "")


def _refusal(error: DBAPIError) -> ApiError | None:
    """The answer for a definer's own refusal, or ``None`` for any other database error."""
    state = _sqlstate(error)
    if state == _REFUSED_CALLER and _message(error).startswith(_DEFINER_MESSAGE):
        return ApiError("auth.forbidden", status=403)
    if state == _INVALID_ENTRY:
        return invalid_entry()
    return None


class AllowlistStore:
    """``m10_runner.egress_allowlist``, on a connection opened by the kernel's helpers.

    Every read of the whole list goes through A144 and every write through A143, so both refuse
    unless the transaction is scoped to a live operator session. :meth:`for_fetch` reads the four
    columns the address check needs, which ``oaf_worker`` holds directly.
    """

    async def read(self, conn: AsyncConnection) -> EgressAllowlist:
        try:
            rows = (await conn.execute(_ENTRIES)).all()
        except DBAPIError as exc:
            refusal = _refusal(exc)
            if refusal is None:
                raise
            raise refusal from None
        return EgressAllowlist(entries=[_entry(r) for r in rows])

    async def for_fetch(
        self, conn: AsyncConnection, *, tenant_id: str | None, route_kind: RouteKind
    ) -> Allowlist:
        """Only the entries that could admit this tenant and route kind: no other tenant's."""
        if tenant_id is None:
            rows = (await conn.execute(_SELECT_ALL_TENANTS_FOR, {"kind": route_kind})).all()
        else:
            tenant = str(to_uuid(tenant_id, "ten"))
            rows = (await conn.execute(_SELECT_FOR, {"kind": route_kind, "tenant": tenant})).all()
        return Allowlist.compiled(_matcher(r) for r in rows)

    async def replace(self, conn: AsyncConnection, allowlist: EgressAllowlist) -> EgressAllowlist:
        """Replace the whole list through A143 in the caller's transaction; returns what was
        there before.

        ``before`` is read under A143's own lock, so concurrent replacements each audit the list
        they actually replaced.
        """
        await conn.execute(_LOCK)
        before = await self.read(conn)
        payload = json.dumps(
            [
                {
                    "target": e.target,
                    "port": e.port,
                    "tenants": (
                        "all" if e.tenants == "all" else [str(to_uuid(t, "ten")) for t in e.tenants]
                    ),
                    "route_kinds": list(e.route_kinds),
                    "reason": e.reason,
                }
                for e in allowlist.entries
            ]
        )
        try:
            await conn.execute(_REPLACE, {"entries": payload})
        except DBAPIError as exc:
            refusal = _refusal(exc)
            if refusal is None:
                raise
            raise refusal from None
        return before


def snapshot(allowlist: EgressAllowlist) -> dict[str, Any]:
    """The list as an audit snapshot: plain JSON values, entry order kept."""
    return cast(dict[str, Any], json.loads(allowlist.model_dump_json()))
