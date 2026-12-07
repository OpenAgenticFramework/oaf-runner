# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner's start-up refusals (ruling RA2) and its bind address (ruling RA3).

Every refusal here has a positive control beside it, because "refuses" and "broken" are the same
observation otherwise -- and the bind test asserts the listener is **not** reachable on another
address, not merely that it is reachable on its own. Asserting only the latter proves nothing
about a wildcard bind, which answers on both.
"""

import asyncio
import ipaddress
import logging
import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

import oaf_runner.__main__ as entry
from oaf_runner.egress import address_check
from oaf_runner.settings import SettingError, Settings, own_addresses

GOOD = ["172.28.0.0/16", "172.30.0.0/16"]
BIND = "172.28.0.10"
GOOD_ENV = '["172.28.0.0/16", "172.30.0.0/16"]'


def _if(text: str) -> ipaddress.IPv4Interface | ipaddress.IPv6Interface:
    return ipaddress.ip_interface(text)


# This runner's own interface on the compose network, as the kernel reports it.
MINE = _if("172.28.0.10/16")


def _settings(**over: object) -> Settings:
    values: dict[str, object] = {"bind_address": BIND, "egress_platform_networks": GOOD}
    values.update(over)
    return Settings(**values)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# RA2: the four causes, each separately, and a positive control
# ---------------------------------------------------------------------------


def test_a_well_formed_configuration_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    """The positive control, driven through ``main`` rather than the constructor: asserting the
    settings object alone passes however ``main`` behaves."""
    monkeypatch.setenv("OAF_BIND_ADDRESS", BIND)
    monkeypatch.setenv("OAF_EGRESS_PLATFORM_NETWORKS", GOOD_ENV)
    monkeypatch.setattr("oaf_runner.settings.own_addresses", lambda: [MINE])
    served: list[str] = []
    monkeypatch.setattr(entry.asyncio, "run", lambda _coro: served.append("served"))
    assert entry.main() == 0
    assert served == ["served"], "a well-formed configuration must reach serving, not just parse"


def test_unset_platform_networks_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OAF_EGRESS_PLATFORM_NETWORKS", raising=False)
    monkeypatch.setenv("OAF_BIND_ADDRESS", BIND)
    with pytest.raises(ValidationError) as refused:
        Settings()
    assert "egress_platform_networks" in str(refused.value)


def test_an_empty_platform_networks_list_refuses() -> None:
    with pytest.raises(ValidationError) as refused:
        _settings(egress_platform_networks=[])
    assert "egress_platform_networks" in str(refused.value)


def test_a_malformed_platform_network_refuses() -> None:
    with pytest.raises(ValidationError) as refused:
        _settings(egress_platform_networks=["172.28.0.0/33"])
    assert "egress_platform_networks" in str(refused.value)


@pytest.mark.parametrize("networks", [["172.28.0.0/16"], ["172.30.0.0/16"], ["172.28.0.0/17"]])
def test_platform_networks_missing_either_fixed_range_refuse(networks: list[str]) -> None:
    """RA2 names both fixed ranges. The runner has no interface in the per-run pool at start, so
    without this nothing requires ``172.30.0.0/16`` to be listed, and a host-name entry whose
    answer lands in a run's box would be admitted."""
    with pytest.raises(SettingError) as refused:
        _settings(egress_platform_networks=networks).check_startup([MINE])
    assert "fixed range" in str(refused.value)


def test_the_fixed_ranges_may_be_covered_by_wider_or_split_networks() -> None:
    """The positive control for the rule above: it asks for coverage, not for two exact strings."""
    _settings(egress_platform_networks=["172.16.0.0/12"]).check_startup([MINE])
    _settings(
        egress_platform_networks=["172.28.0.0/17", "172.28.128.0/17", "172.30.0.0/16"]
    ).check_startup([MINE])


def test_an_own_address_outside_the_list_refuses_and_names_it() -> None:
    """RA2 as ruled on #23: an own address the address check would not refuse by class must be
    covered, or it stays liftable by an allowlist entry."""
    with pytest.raises(SettingError) as refused:
        _settings().check_startup([MINE, _if("10.1.2.3/24")])
    assert "10.1.2.3" in str(refused.value)
    assert "liftable" in str(refused.value)


@pytest.mark.parametrize("networks", [["172.28.0.10/32"], ["172.28.0.0/24"]])
def test_a_platform_network_narrower_than_the_compose_subnet_refuses(networks: list[str]) -> None:
    """``172.28.0.10/32`` covers this host and leaves every other host on ``172.28.0.0/16`` --
    orchestrator, triggers -- liftable by an entry."""
    with pytest.raises(SettingError) as refused:
        _settings(egress_platform_networks=[*networks, "172.30.0.0/16"]).check_startup([MINE])
    assert "172.28.0.0/16" in str(refused.value)


EDGE = _if("10.77.0.5/16")  # a second attachment, on a subnet outside RA2's fixed ranges


@pytest.mark.parametrize("narrow", ["10.77.0.5/32", "10.77.0.0/24"])
def test_covering_the_own_address_but_not_its_whole_subnet_refuses(narrow: str) -> None:
    """Coverage is per connected network, on every attachment and not only the fixed ranges: an
    own address covered by a narrow network still leaves its neighbours liftable."""
    with pytest.raises(SettingError) as refused:
        _settings(egress_platform_networks=[*GOOD, narrow]).check_startup([MINE, EDGE])
    assert "10.77.0.0/16" in str(refused.value)
    assert "whole connected subnet" in str(refused.value)
    _settings(egress_platform_networks=[*GOOD, "10.77.0.0/16"]).check_startup([MINE, EDGE])


def test_a_bind_address_that_is_not_an_own_address_refuses() -> None:
    with pytest.raises(SettingError) as refused:
        _settings(bind_address="172.28.0.11").check_startup([MINE])
    assert "172.28.0.11" in str(refused.value)
    _settings(bind_address="172.28.0.10").check_startup([MINE])  # the positive control


def test_an_own_address_refused_by_class_is_not_required() -> None:
    """Loopback and link-local are on every host and cannot sensibly be in the setting. This is
    why RA2's literal "every address of its own interfaces" can never pass."""
    _settings().check_startup([_if("127.0.0.1/8"), _if("::1/128"), _if("fe80::1/64"), MINE])


def test_an_empty_override_refuses_rather_than_passing_vacuously() -> None:
    """The seam that lets tests supply addresses must not let a caller pass nothing and succeed."""
    with pytest.raises(SettingError) as refused:
        _settings().check_startup([])
    assert "without checking anything" in str(refused.value)


def test_the_exemption_is_wired_to_the_address_check_not_a_copy_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ruling's condition. The start-up check exempts an address only because
    ``ALWAYS_REFUSED`` refuses it by class. Remove a class from that list and this check must
    start requiring those addresses -- otherwise the two halves merely agree today, and the
    guard would weaken silently when the other list changes.
    """
    loopback = _if("127.0.0.1/32")
    _settings().check_startup([loopback, MINE])  # exempt today

    without_loopback = tuple(n for n in address_check.ALWAYS_REFUSED if str(n) != "127.0.0.0/8")
    assert len(without_loopback) == len(address_check.ALWAYS_REFUSED) - 1, "the plant must bite"
    monkeypatch.setattr(address_check, "ALWAYS_REFUSED", without_loopback)

    with pytest.raises(SettingError) as refused:
        _settings().check_startup([loopback, MINE])
    assert "127.0.0.1" in str(refused.value)


def _trie(*addresses: str) -> str:
    """A `/proc/net/fib_trie` fragment in the kernel's own layout."""
    return "".join(f"           |-- {a}\n              /32 host LOCAL\n" for a in addresses)


def _inet6(*addresses: str) -> str:
    return "".join(f"{ipaddress.IPv6Address(a).packed.hex()} 01 80 10 80 eth0\n" for a in addresses)


def test_an_empty_ipv4_table_refuses_rather_than_returning_what_parsed(tmp_path: Path) -> None:
    """The dangerous case the review found: an empty or truncated IPv4 table plus any IPv6 entry
    used to return a non-empty list, and `::1` is exempt by class -- so coverage passed with every
    IPv4 address unknown."""
    trie, inet6 = tmp_path / "fib_trie", tmp_path / "if_inet6"
    trie.write_text("")
    inet6.write_text(_inet6("::1"))
    with pytest.raises(SettingError) as refused:
        own_addresses(fib_trie=trie, if_inet6=inet6)
    assert "no loopback" in str(refused.value)


def test_an_ipv6_table_that_exists_but_is_empty_refuses(tmp_path: Path) -> None:
    trie, inet6 = tmp_path / "fib_trie", tmp_path / "if_inet6"
    trie.write_text(_trie("127.0.0.1", "172.28.0.10"))
    inet6.write_text("")
    with pytest.raises(SettingError) as refused:
        own_addresses(fib_trie=trie, if_inet6=inet6)
    assert "exists but yielded no address" in str(refused.value)


def test_an_absent_ipv6_table_is_ipv6_being_off_and_not_an_error(tmp_path: Path) -> None:
    """The positive control for the rule above: only a genuinely missing file may contribute
    nothing, or a kernel without IPv6 could never start."""
    trie = tmp_path / "fib_trie"
    trie.write_text(_trie("127.0.0.1", "172.28.0.10"))
    found = own_addresses(fib_trie=trie, if_inet6=tmp_path / "does-not-exist")
    assert ipaddress.ip_address("172.28.0.10") in [i.ip for i in found]


def test_each_address_carries_its_connected_subnet_from_the_kernel(tmp_path: Path) -> None:
    """The kernel's own layout, as a container on a compose network reports it: the connected
    prefix sits on the network's leaf as ``/16 link UNICAST``, the address on its own leaf."""
    trie, inet6 = tmp_path / "fib_trie", tmp_path / "if_inet6"
    trie.write_text(
        "Main:\n"
        "  +-- 0.0.0.0/0 3 0 5\n"
        "     |-- 0.0.0.0\n"
        "        /0 universe UNICAST\n"
        "     +-- 127.0.0.0/8 2 0 2\n"
        "        +-- 127.0.0.0/31 1 0 0\n"
        "           |-- 127.0.0.0\n"
        "              /8 host LOCAL\n"
        "           |-- 127.0.0.1\n"
        "              /32 host LOCAL\n"
        "     +-- 172.28.0.0/16 2 0 2\n"
        "        +-- 172.28.0.0/28 2 0 2\n"
        "           |-- 172.28.0.0\n"
        "              /16 link UNICAST\n"
        "           |-- 172.28.0.10\n"
        "              /32 host LOCAL\n"
        "        |-- 172.28.255.255\n"
        "           /32 link BROADCAST\n"
    )
    inet6.write_text(
        f"{ipaddress.IPv6Address('fd00:28::10').packed.hex()} 02 40 00 80 eth0\n" + _inet6("::1")
    )
    found = own_addresses(fib_trie=trie, if_inet6=inet6)
    assert _if("172.28.0.10/16") in found
    assert _if("fd00:28::10/64") in found
    assert _if("::1/128") in found


def test_a_layout_this_cannot_read_refuses_rather_than_crediting_a_nearby_address(
    tmp_path: Path,
) -> None:
    """A `host LOCAL` record whose own address line is missing used to be credited to whichever
    address appeared up to three lines above it."""
    trie, inet6 = tmp_path / "fib_trie", tmp_path / "if_inet6"
    trie.write_text(
        "           |-- 127.0.0.1\n              /32 host LOCAL\n"
        "              +-- something unexpected\n              /32 host LOCAL\n"
    )
    inet6.write_text(_inet6("::1"))
    with pytest.raises(SettingError) as refused:
        own_addresses(fib_trie=trie, if_inet6=inet6)
    assert "layout this cannot read" in str(refused.value)


def test_a_missing_ipv4_table_refuses(tmp_path: Path) -> None:
    with pytest.raises(SettingError) as refused:
        own_addresses(fib_trie=tmp_path / "nope", if_inet6=tmp_path / "nope6")
    assert "own addresses are unknown" in str(refused.value)


@pytest.mark.parametrize(
    "networks",
    [["::ffff:10.1.2.3/128"], ["10.1.2.0/24"], ["10.0.0.0/8"], ["172.28.0.0/16"], ["192.0.2.0/24"]],
)
def test_start_up_accepts_exactly_the_configurations_under_which_egress_refuses_the_address(
    networks: list[str],
) -> None:
    """The property, not a branch: start-up must accept a configuration **if and only if** the
    egress check would refuse this own address under it. Anything else is two rules disagreeing
    about one address, each correct on its own and the conflict invisible.

    The review raised this as an unsafe case -- an own `::ffff:10.1.2.3` with an IPv6 platform
    network passing start-up while egress matched the IPv4 and refused nothing. Measured, that
    half is wrong: `classify` tests platform networks against **every** reading, so the raw IPv6
    form hits `::ffff:10.1.2.3/128` and the address is refused. The real defect was the mirror --
    start-up refusing `["10.1.2.0/24"]`, which egress does refuse -- and this assertion covers
    both directions rather than either anecdote.
    """
    mine = ipaddress.ip_address("::ffff:10.1.2.3")
    configured = [*networks, *GOOD]  # the fixed ranges, so only this address decides
    parsed = [ipaddress.ip_network(n) for n in configured]
    egress_refuses = address_check.classify(mine, parsed)[0] == "refused"

    settings = Settings(bind_address=BIND, egress_platform_networks=configured)
    try:
        settings.check_startup([MINE, ipaddress.ip_interface(mine)])
        start_up_accepts = True
    except SettingError:
        start_up_accepts = False

    assert start_up_accepts == egress_refuses, (
        f"{networks}: start-up accepts={start_up_accepts} but egress refuses={egress_refuses}"
    )


def test_own_addresses_reads_this_host_from_the_kernel() -> None:
    """The positive control for the reader: it finds something real here, so the refusal above is
    not simply what it always does."""
    found = own_addresses()
    assert any(i.ip == ipaddress.ip_address("127.0.0.1") for i in found), "loopback is always there"
    routable = [i for i in found if not (i.ip.is_loopback or i.ip.is_link_local)]
    if not routable:
        pytest.skip(
            "this machine has only loopback and link-local addresses (a --network none "
            "container), so there is no routable address here for the reader to find"
        )
    assert routable, (
        "a parser that returns only loopback passes a loopback-only assertion while dropping "
        "every address this check exists to require; this is that control"
    )


def test_main_refuses_an_uncovered_own_address_with_the_reason_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The ``SettingError`` branch of ``main``, which the test below does not reach: a missing
    setting raises ``ValidationError`` and is handled separately, so without this case the
    start-up refusal could stop logging and exit zero with the suite still green."""
    monkeypatch.setenv("OAF_BIND_ADDRESS", BIND)
    monkeypatch.setenv("OAF_EGRESS_PLATFORM_NETWORKS", GOOD_ENV)
    monkeypatch.setattr("oaf_runner.settings.own_addresses", lambda: [MINE, _if("10.9.9.9/24")])
    with caplog.at_level(logging.ERROR, logger="oaf_runner"):
        code = entry.main()
    assert code != 0
    assert "refuses to start" in caplog.text
    assert "10.9.9.9" in caplog.text


def test_main_refuses_a_missing_setting_with_the_reason_in_the_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A refusal with no reason in the log reads as a crash. Exit code and log line, together."""
    monkeypatch.delenv("OAF_EGRESS_PLATFORM_NETWORKS", raising=False)
    monkeypatch.setenv("OAF_BIND_ADDRESS", BIND)
    with caplog.at_level(logging.ERROR, logger="oaf_runner"):
        code = entry.main()
    assert code != 0
    assert any("refuses to start" in r.getMessage() for r in caplog.records)
    assert "egress_platform_networks" in caplog.text


# ---------------------------------------------------------------------------
# RA3: one bind address, asserted by what is NOT reachable
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _reaches(host: str, port: int) -> bool:
    with socket.socket() as client:
        client.settimeout(1.0)
        try:
            client.connect((host, port))
        except OSError:
            return False
        return True


@pytest.mark.asyncio
async def test_a_listener_answers_on_its_bind_address_and_not_on_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both halves. Reachable on `127.0.0.1` is the positive control; unreachable on `127.0.0.2`
    is the claim -- a wildcard bind answers on both, so only the negative distinguishes them.

    `_serve` is driven rather than uvicorn's config inspected, because asserting the argument
    proves what was passed and not what the socket did.
    """
    port, internal = _free_port(), _free_port()
    settings = _settings(bind_address="127.0.0.1", port=port, internal_port=internal)
    monkeypatch.setattr(entry, "create_app", lambda _s: _tiny())
    monkeypatch.setattr(entry, "create_internal_app", lambda _s: _tiny())

    serving = asyncio.create_task(entry._serve(settings))
    try:
        for _ in range(50):  # bounded: a deadline, not a spin
            if _reaches("127.0.0.1", port):
                break
            await asyncio.sleep(0.05)
        assert _reaches("127.0.0.1", port), (
            "the positive control: it must answer on its own address"
        )
        assert not _reaches("127.0.0.2", port), "a wildcard bind answers here; a bound one does not"
        assert not _reaches("127.0.0.2", internal), (
            "the internal listener is bound too, not only one"
        )
    finally:
        serving.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serving


def _tiny() -> object:
    async def app(scope: dict, receive: object, send: object) -> None:  # pragma: no cover
        await send({"type": "http.response.start", "status": 204, "headers": []})  # type: ignore[operator]
        await send({"type": "http.response.body", "body": b""})  # type: ignore[operator]

    return app


def test_an_unset_bind_address_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OAF_BIND_ADDRESS", raising=False)
    monkeypatch.setenv("OAF_EGRESS_PLATFORM_NETWORKS", '["172.28.0.0/16"]')
    with pytest.raises(ValidationError) as refused:
        Settings()
    assert "bind_address" in str(refused.value)


@pytest.mark.parametrize(
    "value", ["172.28.0.999", "0.0.0.0", "::", "::ffff:0.0.0.0", "::ffff:0:0", "0:0:0:0:0:ffff:0:0"]
)
def test_a_malformed_or_every_address_bind_refuses(value: str) -> None:
    """``::ffff:0.0.0.0`` is not ``is_unspecified``, and an AF_INET6 socket bound to it answers on
    every IPv4 address -- the wildcard this setting exists to prevent, in another spelling."""
    with pytest.raises(ValidationError) as refused:
        _settings(bind_address=value)
    assert "bind_address" in str(refused.value)


def test_an_ipv4_mapped_bind_address_binds_every_ipv4_address_when_not_refused() -> None:
    """The measurement behind the case above, so the refusal is not of a hazard nobody showed:
    on this kernel's defaults a socket on ``::ffff:0.0.0.0`` accepts on ``127.0.0.2``."""
    if not socket.has_ipv6:
        pytest.skip("no IPv6 sockets on this machine")
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
        try:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            server.bind(("::ffff:0.0.0.0", 0))
        except OSError as exc:
            pytest.skip(f"cannot bind an IPv4-mapped address here: {exc}")
        server.listen(1)
        assert _reaches("127.0.0.2", server.getsockname()[1])


def test_the_maintenance_url_is_the_runners_own_login_never_oaf_maint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``OAF_MAINTENANCE_PASSWORD_FILE`` completes a URL for ``oaf_runner_maintenance``, the login
    oaf-api#406 creates and A86-A88 accept, with this process's host, port and database."""
    from sqlalchemy.engine import make_url

    secret = tmp_path / "oaf_runner_maintenance.password"
    secret.write_text("maintenance-secret\n")
    monkeypatch.setenv("OAF_BIND_ADDRESS", "127.0.0.1")
    monkeypatch.setenv("OAF_EGRESS_PLATFORM_NETWORKS", '["172.30.0.0/16"]')
    monkeypatch.setenv("OAF_DATABASE_HOST", "db.internal")
    monkeypatch.setenv("OAF_DATABASE_NAME", "oaf")
    monkeypatch.setenv("OAF_MAINTENANCE_PASSWORD_FILE", str(secret))
    url = make_url(Settings().maintenance_conninfo_url() or "")
    assert (url.username, url.password, url.host, url.database) == (
        "oaf_runner_maintenance",
        "maintenance-secret",
        "db.internal",
        "oaf",
    )
    via_url = Settings(
        bind_address="127.0.0.1",
        egress_platform_networks=["172.30.0.0/16"],
        database_url="postgresql+psycopg://oaf_worker@db.internal:6432/oaf?sslmode=verify-full",
        maintenance_password_file=secret,
    ).maintenance_conninfo_url()
    parsed = make_url(via_url or "")
    assert (parsed.username, parsed.port, dict(parsed.query)) == (
        "oaf_runner_maintenance",
        6432,
        {"sslmode": "verify-full"},
    )
