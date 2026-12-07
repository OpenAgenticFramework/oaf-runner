# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The address check on its own: classification, embedded IPv4, the allowlist's matching rules.

No database and no socket: a DNS stub answers every name. The proxy-level tests over the real
listener and database are in ``test_proxy_fetch.py``.
"""

import ipaddress

import pytest
from oaf_kernel.contracts.m10_runner import EgressAllowlist, EgressAllowlistEntry
from oaf_kernel.errors import ApiError
from pydantic import ValidationError

from oaf_runner.egress.address_check import AddressRefused, check_address, classify
from oaf_runner.egress.allowlist import Allowlist, validate_entries

from .support import StubDNS

TEN_A = "ten_" + "a" * 32
TEN_B = "ten_" + "b" * 32
PLATFORM = [ipaddress.ip_network("172.30.0.0/16"), ipaddress.ip_network("10.99.0.0/16")]

ALWAYS_REFUSED = [
    "127.0.0.1",
    "127.255.255.254",
    "0.0.0.0",
    "0.1.2.3",
    "169.254.169.254",
    "169.254.1.1",
    "100.100.100.200",  # Alibaba metadata, inside carrier-grade NAT: refused, not merely private
    "224.0.0.1",
    "239.255.255.250",
    "255.255.255.255",
    "240.0.0.1",
    "192.0.0.170",
    "198.18.0.1",
    "::",
    "::1",
    "fe80::1",
    "fec0::1",
    "ff02::1",
    "fd00:ec2::254",  # AWS metadata over IPv6, inside fc00::/7: refused, not merely private
    "::127.0.0.1",  # IPv4-compatible, deprecated
    "100::1",
    "fd20:ce::254",  # GCP metadata over IPv6, inside fc00::/7
    "168.63.129.16",  # Azure WireServer, a public address
    "::ffff:0:7f00:1",  # SIIT IPv4-translated
    # IPv4 embedded in IPv6, checked as the IPv4 address
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::7f00:1",
    "64:ff9b::a9fe:a9fe",
    "2002:7f00:1::1",
    "2002:a9fe:a9fe::1",
    # Teredo: server 65.54.227.120, client 127.0.0.1 (obfuscated as 80ff:fffe)
    "2001:0:4136:e378:8000:63bf:80ff:fffe",
    # platform-internal networks from the install configuration
    "172.30.4.5",
    "10.99.1.1",
    "::ffff:172.30.0.9",
]

PRIVATE = [
    "10.0.0.5",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "100.64.0.1",
    "fc00::1",
    "fd12:3456::1",
    "::ffff:10.0.0.5",
    "64:ff9b::a00:5",
    "2002:a00:5::1",
]

PUBLIC = ["93.184.215.14", "1.1.1.1", "2606:4700::1111", "::ffff:93.184.215.14", "64:ff9b::101:101"]


@pytest.mark.parametrize("address", ALWAYS_REFUSED)
def test_always_refused_ranges(address: str) -> None:
    assert classify(ipaddress.ip_address(address), PLATFORM)[0] == "refused"


@pytest.mark.parametrize("address", PRIVATE)
def test_private_ranges(address: str) -> None:
    assert classify(ipaddress.ip_address(address), PLATFORM)[0] == "private"


@pytest.mark.parametrize("address", PUBLIC)
def test_public_addresses(address: str) -> None:
    assert classify(ipaddress.ip_address(address), PLATFORM)[0] == "public"


def test_embedded_private_ipv4_is_never_lifted_through_teredo_or_local_nat64() -> None:
    """Several possible readings: one private reading refuses the address outright."""
    teredo_private = "2001:0:4136:e378:8000:63bf:f5ff:fffa"  # client 10.0.0.5
    local_nat64 = "64:ff9b:1::a00:5"
    for address in (teredo_private, local_nat64):
        assert classify(ipaddress.ip_address(address))[0] == "refused"


def _entry(**kw: object) -> EgressAllowlistEntry:
    fields: dict[str, object] = {
        "target": "10.0.0.0/24",
        "port": 11434,
        "tenants": [TEN_A],
        "route_kinds": ["key_test"],
        "reason": "on-premises Ollama",
    }
    fields.update(kw)
    return EgressAllowlistEntry.model_validate(fields)


async def _check(
    host: str, dns: StubDNS, allowlist: Allowlist, *, port: int = 11434, tenant: str = TEN_A
) -> list[str]:
    found = await check_address(
        host,
        port,
        tenant_id=tenant,
        route_kind="key_test",
        allowlist=allowlist,
        platform_networks=PLATFORM,
        resolve=dns,
    )
    return [str(a) for a in found]


async def test_any_refused_address_refuses_the_whole_name() -> None:
    dns = StubDNS({"mixed.example": ["93.184.215.14", "10.0.0.5"]})
    with pytest.raises(AddressRefused) as refused:
        await _check("mixed.example", dns, Allowlist())
    assert refused.value.refused_range == "10.0.0.0/8"


async def test_unresolved_name_is_refused() -> None:
    with pytest.raises(AddressRefused):
        await _check("nothing.invalid", StubDNS(), Allowlist())


async def test_entry_admits_its_range_port_tenant_and_kind_only() -> None:
    dns = StubDNS({"ollama.lan": ["10.0.0.7"], "other.lan": ["10.0.1.7"]})
    allowlist = Allowlist([_entry()])
    assert await _check("ollama.lan", dns, allowlist) == ["10.0.0.7"]
    for host, port, tenant in (
        ("ollama.lan", 11435, TEN_A),  # another port
        ("other.lan", 11434, TEN_A),  # outside the range
        ("ollama.lan", 11434, TEN_B),  # another tenant
    ):
        with pytest.raises(AddressRefused):
            await _check(host, dns, allowlist, port=port, tenant=tenant)


async def test_entry_matches_embedded_ipv4_as_ipv4() -> None:
    dns = StubDNS({"mapped.lan": ["::ffff:10.0.0.7"]})
    assert await _check("mapped.lan", dns, Allowlist([_entry()])) == ["::ffff:10.0.0.7"]


async def test_host_entry_matches_that_name_only_and_lifts_only_private() -> None:
    entry = _entry(target="ollama.lan")
    dns = StubDNS(
        {
            "ollama.lan": ["10.4.4.4"],
            "ollama.lan.evil.example": ["10.4.4.4"],
            "ollama.lan2": ["10.4.4.4"],
        }
    )
    allowlist = Allowlist([entry])
    assert await _check("OLLAMA.LAN.", dns, allowlist) == ["10.4.4.4"]
    for host in ("ollama.lan.evil.example", "ollama.lan2"):
        with pytest.raises(AddressRefused):
            await _check(host, dns, allowlist)
    # The tenant controls the name's DNS: pointing it at loopback, metadata or the platform
    # reaches nothing an IP entry could not.
    for address in (
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "172.30.0.2",
        "fd00:ec2::254",
    ):
        dns.table["ollama.lan"] = [address]
        with pytest.raises(AddressRefused):
            await _check("ollama.lan", dns, allowlist)


async def test_all_tenants_entry_and_request_without_tenant() -> None:
    dns = StubDNS({"ollama.lan": ["10.0.0.7"]})
    allowlist = Allowlist([_entry(tenants="all")])
    assert await _check("ollama.lan", dns, allowlist, tenant=TEN_B) == ["10.0.0.7"]
    # No tenant (a later phase's no-credential mode): only an "all" entry may admit it.
    with pytest.raises(AddressRefused):
        await check_address(
            "ollama.lan",
            11434,
            tenant_id=None,
            route_kind="key_test",
            allowlist=Allowlist([_entry()]),
            resolve=dns,
        )


@pytest.mark.parametrize(
    "target",
    [
        "169.254.169.254",
        "100.64.0.0/10",
        "fd00:ec2::/64",
        "127.0.0.1",
        "8.8.8.8",
        "::ffff:10.0.0.1",
    ],
)
def test_kernel_refuses_entries_that_could_reach_more_than_a_private_range(target: str) -> None:
    with pytest.raises(ValidationError):
        _entry(target=target)


def test_entry_overlapping_platform_network_is_invalid() -> None:
    with pytest.raises(ApiError) as invalid:
        validate_entries(EgressAllowlist(entries=[_entry(target="10.99.0.0/24")]), PLATFORM)
    assert invalid.value.code == "egress.allowlist_entry_invalid"
    assert invalid.value.details == {}
    validate_entries(EgressAllowlist(entries=[_entry(target="10.98.0.0/24")]), PLATFORM)


def test_route_kind_mail_is_invalid_until_the_table_can_store_it() -> None:
    """The kernel names ``mail`` (OpenAgenticFramework#382); the table's CHECK and A143 hold the
    nine of 0006. An entry naming it is refused before the database, every other kind admitted."""
    with pytest.raises(ApiError) as invalid:
        validate_entries(
            EgressAllowlist(entries=[_entry(target="10.98.0.0/24", route_kinds=["mail"])]),
            PLATFORM,
        )
    assert invalid.value.code == "egress.allowlist_entry_invalid"
    for kind in (
        "provider",
        "connection",
        "credential_free",
        "key_test",
        "watcher",
        "mcp",
        "oauth",
        "webhook_delivery",
        "chat_delivery",
    ):
        validate_entries(
            EgressAllowlist(entries=[_entry(target="10.98.0.0/24", route_kinds=[kind])]), PLATFORM
        )


def test_the_database_and_oaf_api_listener_are_platform_networks() -> None:
    """Their resolved addresses are refused and no entry may overlap them, whatever the
    configured list says (review round 1, finding 1)."""
    from oaf_runner.settings import Settings

    settings = Settings(
        bind_address="172.28.0.10",
        egress_platform_networks=["172.30.0.0/16"],
        api_internal_url="http://10.1.2.3:9000",
        database_host="10.1.2.4",
    )
    networks = settings.platform_networks()
    assert {str(n) for n in networks} == {"172.30.0.0/16", "10.1.2.3/32", "10.1.2.4/32"}
    for address in ("10.1.2.3", "10.1.2.4"):
        assert classify(ipaddress.ip_address(address), networks)[0] == "refused"
    with pytest.raises(ApiError):
        validate_entries(EgressAllowlist(entries=[_entry(target="10.1.2.0/24")]), networks)
    # A peer name that does not resolve adds nothing and breaks nothing.
    quiet = Settings(
        bind_address="172.28.0.10",
        egress_platform_networks=["172.30.0.0/16"],
        api_internal_url="http://x.invalid:9000",
        database_host="y.invalid",
    )
    assert [str(n) for n in quiet.platform_networks()] == ["172.30.0.0/16"]


# ---------------------------------------------------------------------------
# A genuine IPv6 destination needs an entry (ruling RA2, as ruled on oaf-runner#23)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_public_ipv6_destination_is_refused_without_an_entry() -> None:
    """Public is not enough for IPv6. Before this rule it was admitted with no entry at all."""
    dns = StubDNS({"v6.example": ["2606:4700::1111"]})
    with pytest.raises(AddressRefused):
        await _check("v6.example", dns, Allowlist())


@pytest.mark.asyncio
async def test_a_public_ipv6_destination_is_admitted_with_an_entry() -> None:
    """The positive control. Without it, the refusal above could be an IPv6 path that is simply
    broken rather than one that is governed."""
    dns = StubDNS({"v6.example": ["2606:4700::1111"]})
    # A **host-name** entry. Measured: an address-or-range target must be a private IPv4 range --
    # `2606:4700::/32` and even `fc00::/7` are refused by the entry validator -- so naming a host
    # is how an IPv6 destination is named at all, and the rule is satisfiable only this way.
    allowlist = Allowlist([_entry(target="v6.example")])
    assert await _check("v6.example", dns, allowlist) == ["2606:4700::1111"]


# A dual-stack host (oaf-runner#90, reading 2): an unlisted public IPv6 address is dropped from
# the candidates rather than refusing the whole host; a private or always-refused one still does.
PUBLIC_V6 = "2606:4700::1111"
PUBLIC_V6_B = "2606:4700::1001"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        [PUBLIC_V6, "93.184.215.14", PUBLIC_V6_B, "93.184.215.15"],  # IPv6 first, as resolvers do
        ["93.184.215.14", PUBLIC_V6],
    ],
)
async def test_a_dual_stack_host_without_an_entry_keeps_only_its_ipv4_addresses(
    answer: list[str],
) -> None:
    """Before reading 2 the one unlisted IPv6 address refused the whole host."""
    dns = StubDNS({"dual.example": answer})
    kept = await _check("dual.example", dns, Allowlist(), port=443)
    assert kept == [a for a in answer if ":" not in a]


@pytest.mark.asyncio
async def test_a_host_with_only_unlisted_public_ipv6_addresses_is_refused() -> None:
    """Dropping leaves nothing: refused, with the IPv6 range named for the log line."""
    dns = StubDNS({"v6only.example": [PUBLIC_V6, PUBLIC_V6_B]})
    with pytest.raises(AddressRefused) as refused:
        await _check("v6only.example", dns, Allowlist(), port=443)
    assert refused.value.refused_range == "ipv6"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "refused_range"),
    [
        (["93.184.215.14", PUBLIC_V6, "10.0.0.5"], "10.0.0.0/8"),
        ([PUBLIC_V6, "93.184.215.14", "fc00::5"], "fc00::/7"),
        ([PUBLIC_V6, "93.184.215.14", "127.0.0.1"], "127.0.0.0/8"),
        ([PUBLIC_V6, "93.184.215.14", "fd00:ec2::254"], "fd00:ec2::254/128"),
        # A dropped IPv6 is not a reason to stop looking: what follows is still checked.
        ([PUBLIC_V6, "::1"], "::1/128"),
    ],
)
async def test_a_private_or_refused_address_still_refuses_a_dual_stack_host_whole(
    answer: list[str], refused_range: str
) -> None:
    """The rebinding defence: one address the host must not reach refuses all of them, though
    the public IPv4 address alone would pass."""
    dns = StubDNS({"mixed.example": answer})
    with pytest.raises(AddressRefused) as refused:
        await _check("mixed.example", dns, Allowlist(), port=443)
    assert refused.value.refused_range == refused_range


@pytest.mark.asyncio
async def test_an_allow_listed_dual_stack_host_keeps_its_ipv6_addresses() -> None:
    """The positive control: an entry still admits IPv6, so dropping is not a blanket IPv4-only."""
    answer = [PUBLIC_V6, "93.184.215.14"]
    dns = StubDNS({"dual.example": answer})
    allowlist = Allowlist([_entry(target="dual.example", port=443)])
    assert await _check("dual.example", dns, allowlist, port=443) == answer


@pytest.mark.asyncio
async def test_an_entry_for_another_host_or_port_does_not_keep_the_ipv6_address() -> None:
    dns = StubDNS({"dual.example": [PUBLIC_V6, "93.184.215.14"]})
    for entry in (_entry(target="other.example", port=443), _entry(target="dual.example")):
        assert await _check("dual.example", dns, Allowlist([entry]), port=443) == ["93.184.215.14"]


@pytest.mark.asyncio
async def test_the_same_host_gets_the_same_answer_in_either_spelling() -> None:
    """The property the ruling asks for, rather than the branch that implements it.

    An IPv6 that embeds IPv4 is classified and matched **as** that IPv4 address, so a host must
    not be admitted or refused according to how its address is written. This is the control that
    catches a drift in either rule later: requiring an entry for the mapped form as well would
    make these two disagree, each rule correct on its own and the conflict invisible.
    """
    public = "93.184.215.14"
    for allowlist in (Allowlist(), Allowlist([_entry(target="same.example")])):
        plain = StubDNS({"same.example": [public]})
        mapped = StubDNS({"same.example": [f"::ffff:{public}"]})

        async def answer(dns: StubDNS, rules: Allowlist = allowlist) -> bool:
            # `rules` is a parameter, not a closure over the loop variable: a late-bound closure
            # would make both halves read the last iteration's allowlist and the test would
            # compare an answer with itself.
            try:
                await _check("same.example", dns, rules)
            except AddressRefused:
                return False
            return True

        assert await answer(plain) == await answer(mapped), (
            "the same host must not depend on the spelling of its address"
        )


@pytest.mark.asyncio
async def test_a_private_ipv6_still_needs_an_entry_as_it_always_did() -> None:
    """The IPv6 rule extends the private rule; it must not replace it."""
    dns = StubDNS({"fc.example": ["fc00::1"]})
    with pytest.raises(AddressRefused):
        await _check("fc.example", dns, Allowlist())
    admitted = await _check("fc.example", dns, Allowlist([_entry(target="fc.example")]))
    assert admitted == ["fc00::1"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "2002:5db8:d70e::1",  # 6to4 through relay 93.184.215.14
        "2001:0:5db8:d70e::fefe:fefe",  # Teredo, server 93.184.215.14, client 1.1.1.1
    ],
)
async def test_an_ipv6_form_with_an_ipv4_reading_but_an_ipv6_path_still_needs_an_entry(
    address: str,
) -> None:
    """6to4 and Teredo yield an IPv4 reading -- the relay's, the server's -- but the connection
    leaves over IPv6. Treating that reading as the destination let a public 6to4 AAAA skip the
    IPv6 rule. Only IPv4-mapped and the NAT64 well-known /96 are IPv4 destinations."""
    dns = StubDNS({"tunnel.example": [address]})
    with pytest.raises(AddressRefused):
        await _check("tunnel.example", dns, Allowlist())
    admitted = await _check("tunnel.example", dns, Allowlist([_entry(target="tunnel.example")]))
    assert admitted == [address]


@pytest.mark.asyncio
async def test_the_nat64_well_known_prefix_is_an_ipv4_destination() -> None:
    """The control for the case above: ``64:ff9b::/96`` is translated to IPv4, so it is treated
    as the IPv4 address it carries, as ``::ffff:`` is."""
    dns = StubDNS({"nat64.example": ["64:ff9b::5db8:d70e"]})
    assert await _check("nat64.example", dns, Allowlist()) == ["64:ff9b::5db8:d70e"]


# ---------------------------------------------------------------------------
# Numeric host spellings and metadata by address (review round 1)
# ---------------------------------------------------------------------------

# Each is read as an IPv4 literal by the system resolver, so none of them is a host name.
NUMERIC_SPELLINGS = [
    "1684301000",  # 100.100.100.200, Alibaba metadata
    "0x646464c8",  # the same, in hex
    "100.100.25800",  # the same, with the last two octets folded
    "2852039166",  # 169.254.169.254
    "0177.0.0.1",  # octal loopback
    "010.0.0.1",  # octal 8.0.0.1, which a strict parse would read as 10.0.0.1
    "0x7f.1",
    "127.1",
]


@pytest.mark.parametrize("host", NUMERIC_SPELLINGS)
async def test_a_numeric_host_spelling_is_refused_before_it_is_resolved(host: str) -> None:
    """The check refuses the spelling itself. The stub answers with a public address an entry is
    not needed for, so the only thing that can refuse is the spelling rule -- not the class of
    whatever the resolver would have returned -- and the resolver must never have been asked."""
    dns = StubDNS({host: ["93.184.215.14"]})
    with pytest.raises(AddressRefused) as refused:
        await _check(host, dns, Allowlist())
    assert refused.value.refused_range == "numeric-host"
    assert dns.calls == []


@pytest.mark.parametrize(
    "host", ["93.184.215.14", "2606:4700::1111", "api.provider.example", "x1.example", "a.b.c0x"]
)
async def test_a_canonical_literal_or_a_lettered_name_still_resolves(host: str) -> None:
    """The positive control: the rule must not refuse what it exists to tell apart."""
    dns = StubDNS({host: ["93.184.215.14"]})
    assert await _check(host, dns, Allowlist([_entry(target="x1.example")])) == ["93.184.215.14"]


METADATA_BY_ADDRESS = [
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
    "::ffff:169.254.169.254",
    "::ffff:a9fe:a9fe",
    "::ffff:100.100.100.200",
    "::ffff:6464:64c8",
]


@pytest.mark.parametrize("address", METADATA_BY_ADDRESS)
async def test_a_metadata_address_is_refused_by_address_even_under_a_host_entry(
    address: str,
) -> None:
    """By address, not by name: a host-name entry for this exact name admits any private answer,
    so only the address rule stands between it and the metadata endpoint."""
    dns = StubDNS({"ollama.lan": [address]})
    allowlist = Allowlist([_entry(target="ollama.lan", tenants="all")])
    with pytest.raises(AddressRefused):
        await _check("ollama.lan", dns, allowlist)


def test_a_numeric_host_target_is_an_invalid_entry() -> None:
    """The kernel's shape check admits ``0x646464c8`` as a host name; the runner's own validator
    must not, or the list would carry an entry A143 refuses."""
    with pytest.raises(ApiError) as invalid:
        validate_entries(EgressAllowlist(entries=[_entry(target="0x646464c8")]), PLATFORM)
    assert invalid.value.code == "egress.allowlist_entry_invalid"
    validate_entries(EgressAllowlist(entries=[_entry(target="ollama0x.lan")]), PLATFORM)


class _Diag:
    def __init__(self, message: str) -> None:
        self.message_primary = message


class _Orig(Exception):
    def __init__(self, sqlstate: str, message: str) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate
        self.diag = _Diag(message)


def test_only_the_definers_own_42501_is_forbidden_and_a_missing_grant_is_not() -> None:
    """42501 is also what Postgres raises when the definer's owner lacks a privilege. That is an
    installation fault, and must not reach an operator as "you are not an operator"."""
    from sqlalchemy.exc import DBAPIError

    from oaf_runner.egress.allowlist import _refusal

    def error(sqlstate: str, message: str) -> DBAPIError:
        return DBAPIError("SELECT 1", {}, _Orig(sqlstate, message))

    refused = _refusal(error("42501", "egress allowlist: operator credential required"))
    assert refused is not None and refused.code == "auth.forbidden"
    assert _refusal(error("42501", "permission denied for function current_subject")) is None
    invalid = _refusal(error("22023", "egress allowlist: target is not a lower-case host"))
    assert invalid is not None and invalid.code == "egress.allowlist_entry_invalid"
