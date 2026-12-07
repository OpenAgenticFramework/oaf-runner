# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The address check (contract M10 section 2, steps 1 and 4; rulings R8, R18, R30).

One component for every outbound connection to an address a tenant supplied or a builder allowed.
It resolves the host **once**, classifies **every** address the name resolves to, and refuses the
whole name if any one of them is refused or private without an entry. The caller then connects only
to an address this check returned (step 2), so a second DNS answer cannot rebind the connection.

A public IPv6 destination with no allowlist entry (ruling RA2) is the one exception to "one refusal
refuses the name": it is **dropped** from the addresses returned, and the name is refused only when
nothing is left (reading 2, ruled on oaf-runner#90). So a dual-stack public host is reached over its
IPv4 addresses with no entry, and no unlisted IPv6 destination is ever connected to.

Three classes, decided in this order:

1. **Refused, always.** Loopback, link-local, unspecified, multicast, the reserved and
   special-purpose blocks around them, deprecated site-local ``fec0::/10``, the cloud-metadata
   addresses (listed, because not all of them are link-local) and the installation's own networks.
   No allowlist entry lifts these (ruled 2026-11-02).
2. **Private:** RFC 1918, ``fc00::/7`` and carrier-grade NAT ``100.64.0.0/10``. Refused unless an
   allowlist entry admits that address and port for this tenant and this route kind.
3. **Public:** everything else.

An IPv6 address that embeds an IPv4 address (IPv4-mapped, NAT64, 6to4, Teredo) is classified, and
matched against entries, as that IPv4 address. The raw IPv6 address is checked too, so a form is
refused when either reading refuses it.

A refusal raises :class:`AddressRefused`, which carries the refused range for the log line
(step 4) and nothing else: never the host, the URL or a body. Callers turn it into the one generic
``egress.unreachable``, so the reason never reaches whoever asked.
"""

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from oaf_kernel.contracts.m10_runner import RouteKind

from oaf_runner.egress.allowlist import Allowlist, host_spelling_is_ambiguous

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
# Resolves a host name to every address it has; an empty list is "does not resolve".
Resolver = Callable[[str], Awaitable[list[IPAddress]]]
AddressClass = Literal["refused", "private", "public"]

__all__ = [
    "ALWAYS_REFUSED",
    "METADATA",
    "PRIVATE",
    "AddressRefused",
    "IPAddress",
    "IPNetwork",
    "Resolver",
    "check_address",
    "classify",
    "effective_address",
    "normalise_host",
    "system_resolver",
]


def _nets(*cidrs: str) -> tuple[IPNetwork, ...]:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# Every cloud-metadata address this installation refuses by name; not all are link-local.
METADATA = _nets(
    "169.254.169.254/32",  # AWS, GCP, Azure, DigitalOcean, OpenStack (link-local anyway)
    "100.100.100.200/32",  # Alibaba Cloud (inside carrier-grade NAT, so listed)
    "fd00:ec2::254/128",  # AWS over IPv6 (inside fc00::/7, so listed)
    "fd20:ce::254/128",  # GCP over IPv6 (inside fc00::/7, so listed)
    "168.63.129.16/32",  # Azure WireServer (a public address, so listed)
)

# Refused before the allowlist is consulted, whatever an entry says.
ALWAYS_REFUSED: tuple[IPNetwork, ...] = METADATA + _nets(
    # IPv4
    "0.0.0.0/8",  # unspecified and "this network" (0.x reaches the local host on some stacks)
    "127.0.0.0/8",  # loopback
    "169.254.0.0/16",  # link-local, metadata included
    "192.0.0.0/24",  # IETF protocol assignments
    "198.18.0.0/15",  # benchmarking
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved, the limited broadcast included
    # IPv6
    "::/128",  # unspecified
    "::1/128",  # loopback
    "::/96",  # IPv4-compatible, deprecated: no embedding is read from it
    "::ffff:0:0:0/96",  # SIIT IPv4-translated: refused rather than read
    "100::/64",  # discard-only
    "fe80::/10",  # link-local
    "fec0::/10",  # deprecated site-local
    "ff00::/8",  # multicast
)

# The only refusals an allowlist entry may lift.
PRIVATE = _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_SIXTOFOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")


class AddressRefused(Exception):
    """The address check refused a name. ``refused_range`` is for the log line only."""

    def __init__(self, refused_range: str) -> None:
        super().__init__(refused_range)
        self.refused_range = refused_range


def _within(address: IPAddress, networks: Iterable[IPNetwork]) -> IPNetwork | None:
    for network in networks:
        if address.version == network.version and address in network:
            return network
    return None


def _nat64_local_candidates(address: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Every IPv4 address an RFC 6052 embedding inside ``64:ff9b:1::/48`` could carry.

    The local-use prefix may be any length from /48 to /96, and the address does not say which,
    so each reading is taken and the address is refused if any of them is (most restrictive).
    """
    raw = address.packed
    # RFC 6052 section 2.2: the IPv4 octets sit around the reserved u-octet (byte 8).
    readings = {
        48: raw[6:8] + raw[9:11],
        56: raw[7:8] + raw[9:12],
        64: raw[9:13],
        96: raw[12:16],
    }
    return [ipaddress.IPv4Address(b) for b in readings.values()]


def effective_address(address: IPAddress) -> list[IPAddress]:
    """The addresses ``address`` is checked as: itself, then any IPv4 address it embeds.

    For IPv4-mapped and NAT64 ``/96`` the embedded address is the destination, so it is also the
    address entries are matched against. 6to4 gives the relay's IPv4; Teredo gives both the server
    and the (de-obfuscated) client; the local-use NAT64 prefix gives every possible reading.
    """
    if address.version == 4:
        return [address]
    assert isinstance(address, ipaddress.IPv6Address)
    embedded: list[IPAddress] = []
    if address in _MAPPED:
        mapped = address.ipv4_mapped
        assert mapped is not None
        embedded.append(mapped)
    elif address in _NAT64:
        embedded.append(ipaddress.IPv4Address(address.packed[12:16]))
    elif address in _NAT64_LOCAL:
        embedded.extend(_nat64_local_candidates(address))
    elif address in _SIXTOFOUR:
        sixtofour = address.sixtofour
        assert sixtofour is not None
        embedded.append(sixtofour)
    elif address in _TEREDO:
        teredo = address.teredo
        assert teredo is not None
        embedded.extend(teredo)
    return [address, *embedded]


def classify(
    address: IPAddress, platform_networks: Sequence[IPNetwork] = ()
) -> tuple[AddressClass, str | None, IPAddress]:
    """``(class, refused range or None, the address entries are matched against)``.

    Every reading of ``address`` (itself and what it embeds) is checked; one refused reading
    refuses it, and one private reading makes it private.
    """
    readings = effective_address(address)
    for reading in readings:
        hit = _within(reading, ALWAYS_REFUSED) or _within(reading, platform_networks)
        if hit is not None:
            return "refused", str(hit), readings[-1]
    # Entries are matched against the embedded address when there is exactly one; an address
    # with several possible readings (Teredo, local NAT64) is never lifted by an entry.
    match_against = readings[-1]
    for reading in readings:
        hit = _within(reading, PRIVATE)
        if hit is not None:
            if len(readings) > 2:
                return "refused", str(hit), match_against
            return "private", str(hit), match_against
    return "public", None, match_against


def normalise_host(host: str) -> str:
    """The host as allowlist entries are compared: lower-case, without a trailing dot."""
    return host.lower().rstrip(".")


async def system_resolver(host: str) -> list[IPAddress]:
    """Every address ``host`` resolves to, through the system resolver; ``[]`` when none.

    ``getaddrinfo`` also reads every IP literal notation (``0x7f.1``, ``2130706433``), so what is
    checked is the address the socket would use, whatever the spelling.
    """
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    found: list[IPAddress] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        text = str(sockaddr[0])
        if "%" in text:  # a scoped (zone) address is link-local, so refused anyway
            text = text.partition("%")[0]
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return found


@dataclass(frozen=True)
class _Admission:
    host: str
    port: int
    tenant_id: str | None
    route_kind: RouteKind


async def check_address(
    host: str,
    port: int,
    *,
    tenant_id: str | None,
    route_kind: RouteKind,
    allowlist: Allowlist,
    platform_networks: Sequence[IPNetwork] = (),
    resolve: Resolver = system_resolver,
) -> list[IPAddress]:
    """M10 section 2 steps 1-4: the addresses ``host`` may be connected to, in resolver order.

    Raises :class:`AddressRefused` if the name does not resolve, or if **any** address it
    resolves to is refused. A private address passes only when an allowlist entry admits it for
    ``tenant_id`` and ``route_kind`` on ``port`` (ruling R30); one without an entry refuses the
    name. A public IPv6 destination without an entry (ruling RA2) is left out of the result
    instead, and the name is refused only when no address is left (oaf-runner#90).

    A host spelled as a number that is not a canonical IP literal (``1684301000``,
    ``0x646464c8``, ``0177.0.0.1``) is refused before it is resolved: this check refuses it on its
    own, rather than relying on every address such a spelling can reach being refused by class.
    """
    if host_spelling_is_ambiguous(normalise_host(host)):
        raise AddressRefused("numeric-host")
    addresses = await resolve(host)
    if not addresses:
        raise AddressRefused("unresolved")
    admission = _Admission(normalise_host(host), port, tenant_id, route_kind)
    admitted: list[IPAddress] = []
    for address in addresses:
        kind, refused_range, match_against = classify(address, platform_networks)
        if kind == "refused":
            raise AddressRefused(refused_range or "refused")
        # A genuine IPv6 destination needs an entry even when it is public (ruling RA2, as ruled
        # on oaf-runner#23). Requiring an entry for an IPv4-mapped form as well would admit or
        # refuse the same host by its spelling, which would put this rule in conflict with the
        # IPv4 mapping above rather than extending it.
        #
        # Only IPv4-mapped and the NAT64 well-known /96 are IPv4 destinations: the packet leaves as
        # IPv4 to that address. 6to4 and Teredo also yield an IPv4 reading -- the relay's, the
        # server's -- but the connection goes out over IPv6, so they still need an entry.
        ipv4_destination = match_against.version == 4 and (
            address.version == 4 or address in _MAPPED or address in _NAT64
        )
        needs_entry = kind == "private" or not ipv4_destination
        if needs_entry and not allowlist.admits(
            match_against,
            host=admission.host,
            port=admission.port,
            tenant_id=admission.tenant_id,
            route_kind=admission.route_kind,
        ):
            if kind == "private":
                # A private address the host must not reach refuses the whole name, so a rebinding
                # answer that mixes it with a public one is refused, not partly connected.
                raise AddressRefused(refused_range or "private")
            # A public IPv6 destination with no entry: dropped, never connected to (oaf-runner#90,
            # reading 2). The loop goes on, so a refused or private address later in the answer
            # still refuses the whole name.
            continue
        admitted.append(address)
    if not admitted:
        raise AddressRefused("ipv6")
    return admitted
