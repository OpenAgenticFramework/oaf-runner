# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The egress allowlist's grants and definers, on a real database (M10 sections 1, 2 and 7; RA1).

``0002_allowlist_grant_oaf_worker`` moves the table from ``oaf_app`` to ``oaf_worker``, narrows
``oaf_worker`` to the address check's four columns, and makes A143 ``replace_egress_allowlist``
the only write and A144 ``egress_allowlist_entries`` the only whole read, both owned by the
``NOLOGIN`` role ``oaf_egress_writer``. These tests log in as ``oaf_worker`` (and ``oaf_app`` where
the point is that it holds nothing) and scope each transaction the way ``scope_transaction`` does,
so each definer sees exactly the credential a runner would forward.

Every refusal is paired with the list it must leave in place, and every refusing family with a
positive control that the same call succeeds for an operator: a refusal that also refuses the
operator proves nothing.
"""

import json
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, get_args

import psycopg
import pytest
from oaf_kernel.contracts.m10_runner import RouteKind
from oaf_kernel.ids import to_uuid
from psycopg import errors
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_runner.egress.allowlist import STORED_ROUTE_KINDS

from .conftest import SEEDED_PLATFORM_NETWORKS, Credential, Rows, _require_database

# A platform range the migration does not seed, for the control that the table is read at all.
EXTRA_PLATFORM = "10.50.0.0/16"
VALID: dict[str, Any] = {
    "target": "10.20.30.40",
    "port": 11434,
    "tenants": "all",
    "route_kinds": ["key_test"],
    "reason": "on-premises Ollama",
}

Connect = Callable[..., Any]


def _login(role: str) -> str:
    url, secrets_dir = _require_database()
    password = (Path(secrets_dir) / f"{role}.password").read_text().strip()
    return psycopg.conninfo.make_conninfo(url, user=role, password=password)


@pytest.fixture
def as_role() -> Connect:
    """Opens a transaction as ``role``, scoped to ``credential`` when one is given."""

    @contextmanager
    def connect(role: str, credential: Credential | None = None) -> Iterator[psycopg.Connection]:
        with psycopg.connect(_login(role)) as conn:
            if credential is not None:
                conn.execute(
                    "SELECT set_config('app.credential_hash', %s, true), "
                    "set_config('app.tenant_id', %s, true)",
                    (credential.hash, str(to_uuid(credential.tenant_id, "ten"))),
                )
            yield conn

    return connect


def _replace(as_role: Connect, credential: Credential | None, entries: Any) -> Any:
    with as_role("oaf_worker", credential) as conn:
        value = None if entries is None else json.dumps(entries)
        found = conn.execute(
            "SELECT m10_runner.replace_egress_allowlist(CAST(%s AS jsonb))", (value,)
        ).fetchone()
        conn.commit()
        return found[0] if found else None


def _listed(rows: Rows) -> list[tuple[Any, ...]]:
    return rows.su.execute(
        "SELECT position, target, port, all_tenants, tenants, route_kinds, reason, created_by "
        "FROM m10_runner.egress_allowlist ORDER BY position"
    ).fetchall()


def _seed(rows: Rows, as_role: Connect) -> list[tuple[Any, ...]]:
    """A one-entry list written by an operator, so an unchanged list is not an empty one."""
    _replace(as_role, rows.operator(), [VALID])
    seeded = _listed(rows)
    assert [r[1] for r in seeded] == [VALID["target"]]
    return seeded


def _non_operators(rows: Rows) -> dict[str, Credential | None]:
    return {
        "non-operator session": rows.credential("session", subject=rows.user(operator=False)),
        "api_key": rows.credential("api_key"),
        "job": rows.credential("job"),
        "run": rows.credential("run"),
        "revoked operator session": _revoked(rows),
        "no credential": None,
    }


def _revoked(rows: Rows) -> Credential:
    credential = rows.operator()
    rows.revoke(credential)
    return credential


def test_replace_egress_allowlist_refused_for_non_operator_session_job_run_and_no_credential(
    rows: Rows, as_role: Connect
) -> None:
    seeded = _seed(rows, as_role)
    for name, credential in _non_operators(rows).items():
        with pytest.raises(errors.InsufficientPrivilege):
            _replace(as_role, credential, [{**VALID, "target": "10.9.9.9"}])
        assert _listed(rows) == seeded, name
    # Positive control: the same call, as an operator, replaces the list.
    operator = rows.operator()
    _replace(as_role, operator, [{**VALID, "target": "10.9.9.9"}])
    after = _listed(rows)
    assert [r[1] for r in after] == ["10.9.9.9"]
    # created_by is the session's subject, from the database, never from the argument.
    assert after[0][7] == str(rows.users[-1])


def test_replace_egress_allowlist_refuses_entry_overlapping_platform_network_or_metadata_address_and_writes_nothing(  # noqa: E501 (the contract names it)
    rows: Rows, as_role: Connect
) -> None:
    operator = rows.operator()
    inside = {**VALID, "target": "10.50.5.0/24"}
    # Control for the table being read at all: before the row exists, the same target is admitted.
    _replace(as_role, operator, [VALID, inside])
    assert [r[1] for r in _listed(rows)] == [VALID["target"], inside["target"]]

    seeded = _seed(rows, as_role)
    rows.su.execute(
        "INSERT INTO m10_runner.egress_platform_networks (cidr) VALUES (%s)", (EXTRA_PLATFORM,)
    )
    for target in (
        "10.50.5.0/24",  # inside the added platform network
        "10.50.0.10",  # one address in it
        "10.0.0.0/8",  # wide enough to contain it
        "172.28.5.0/24",  # inside a seeded platform network
        "172.30.0.10",  # one address in the other
        "172.16.0.0/12",  # wide enough to contain both
        "100.100.100.200",  # metadata, inside the admitted carrier-grade NAT range
        "100.64.0.0/10",  # a range containing that metadata address
        "fd00:ec2::254",  # metadata, inside unique-local
        "fd00::/8",  # a range containing it
        "169.254.169.254",  # metadata, outside every admitted range anyway
        "::ffff:a9fe:a9fe",  # its IPv4-mapped form, written without a dot
        "::ffff:6464:64c8",  # 100.100.100.200, mapped, written without a dot
    ):
        with pytest.raises(errors.InvalidParameterValue):
            # Each beside a valid entry: one bad entry refuses the whole list.
            _replace(as_role, operator, [VALID, {**VALID, "target": target}])
        assert _listed(rows) == seeded, target
    # Positive control: a private range clear of both is still admitted.
    _replace(as_role, operator, [VALID, {**VALID, "target": "172.29.0.0/16"}])
    assert [r[1] for r in _listed(rows)] == [VALID["target"], "172.29.0.0/16"]


def test_a_fresh_database_refuses_ra2s_ranges_with_no_other_step(
    rows: Rows, as_role: Connect
) -> None:
    """The migration seeds RA2's two fixed ranges, so A143's platform refusal works on a database
    nobody has written platform rows to. An empty table would make that refusal pass everything."""
    found = rows.su.execute(
        "SELECT cidr::text FROM m10_runner.egress_platform_networks ORDER BY cidr"
    ).fetchall()
    assert found == [(c,) for c in SEEDED_PLATFORM_NETWORKS]
    operator = rows.operator()
    for target in SEEDED_PLATFORM_NETWORKS:
        with pytest.raises(errors.InvalidParameterValue) as refused:
            _replace(as_role, operator, [{**VALID, "target": target}])
        assert refused.value.sqlstate == "22023", target
        assert _listed(rows) == [], target
    # Positive control: a private range clear of both is admitted on the same database.
    _replace(as_role, operator, [{**VALID, "target": "172.29.0.0/16"}])
    assert [r[1] for r in _listed(rows)] == ["172.29.0.0/16"]


def _bad_lists() -> dict[str, Any]:
    def with_(**kw: Any) -> list[dict[str, Any]]:
        return [VALID, {**VALID, **kw}]

    missing = dict(VALID)
    del missing["reason"]
    return {
        "null": None,
        "an object": VALID,
        "an array of strings": ["10.0.0.1"],
        "a key missing": [VALID, missing],
        "an extra key": [VALID, {**VALID, "all_tenants": True}],
        "port 0": with_(port=0),
        "port 65536": with_(port=65536),
        "port fractional": with_(port=80.5),
        "port as a string": with_(port="80"),
        "port huge": with_(port=10**12),
        "tenants empty": with_(tenants=[]),
        "tenants a word": with_(tenants="some"),
        "tenants not uuids": with_(tenants=["ten_nope"]),
        "tenants repeated": with_(
            tenants=["0b5c8e8e-0000-4000-8000-000000000001"] * 2,
        ),
        "route_kinds empty": with_(route_kinds=[]),
        "route_kinds unknown": with_(route_kinds=["teleport"]),
        "route_kinds repeated": with_(route_kinds=["key_test", "key_test"]),
        "reason empty": with_(reason=""),
        "reason too long": with_(reason="x" * 201),
        "a public address": with_(target="93.184.215.14"),
        "a public range": with_(target="8.8.8.0/24"),
        "a range straddling a private one": with_(target="10.0.0.0/7"),
        "loopback": with_(target="127.0.0.1"),
        "IPv4-mapped IPv6": with_(target="::ffff:10.0.0.1"),
        "NAT64 well-known prefix in dotted form": with_(target="64:ff9b::10.0.0.1"),
        "IPv4-compatible IPv6 in dotted form": with_(target="::10.0.0.1"),
        # Numeric spellings the resolver reads as IPv4 literals: none of them is a host name.
        "integer, 100.100.100.200": with_(target="1684301000"),
        "hex, 100.100.100.200": with_(target="0x646464c8"),
        "folded octets, 100.100.100.200": with_(target="100.100.25800"),
        "integer, 169.254.169.254": with_(target="2852039166"),
        "octal loopback": with_(target="0177.0.0.1"),
        "octal 8.0.0.1, read as 10.0.0.1 by inet": with_(target="010.0.0.1"),
        "a numeric last label": with_(target="ollama.10"),
        "a hex last label": with_(target="ollama.0xa"),
        "host bits set": with_(target="10.0.0.1/8"),
        "upper-case host": with_(target="Ollama.LAN"),
        "trailing dot": with_(target="ollama.lan."),
        "a wildcard not leading": with_(target="a.*.lan"),
        "target empty": with_(target=""),
        "target not a string": with_(target=10),
    }


def test_replace_egress_allowlist_refuses_bad_shape_port_public_range_and_embedded_ipv4_and_writes_nothing(  # noqa: E501 (the contract names it)
    rows: Rows, as_role: Connect
) -> None:
    seeded = _seed(rows, as_role)
    operator = rows.operator()
    for name, entries in _bad_lists().items():
        with pytest.raises(errors.InvalidParameterValue):
            _replace(as_role, operator, entries)
        assert _listed(rows) == seeded, name
    # Positive controls: each family's valid neighbour is admitted, in one list.
    good = [
        VALID,
        {**VALID, "port": 1},
        {**VALID, "port": 65535, "target": "fd12:3456::/32"},
        {**VALID, "tenants": ["0b5c8e8e-0000-4000-8000-000000000001"], "target": "10.0.0.0/8"},
        {**VALID, "route_kinds": ["provider", "watcher"], "target": "*.corp.lan"},
        {**VALID, "reason": "x" * 200, "target": "ollama.lan"},
    ]
    _replace(as_role, operator, good)
    listed = _listed(rows)
    assert [r[1] for r in listed] == [e["target"] for e in good]
    assert [r[0] for r in listed] == list(range(len(good)))
    # all_tenants comes from "all", never from the JSON, and an empty tenants means all.
    assert [r[3] for r in listed] == [True, True, True, False, True, True]
    # An empty list is a valid list: it removes every entry.
    _replace(as_role, operator, [])
    assert _listed(rows) == []


#: Section 1's route kinds as of 0006 (oaf-runner#83): the broker's three and proxy_fetch's six.
ROUTE_KINDS = (
    "provider",
    "connection",
    "credential_free",
    "key_test",
    "watcher",
    "mcp",
    "oauth",
    "webhook_delivery",
    "chat_delivery",
)


def test_replace_egress_allowlist_takes_chat_delivery_and_the_table_holds_only_the_nine(
    rows: Rows, as_role: Connect
) -> None:
    """0006: A143 writes an entry for each of the nine kinds, ``chat_delivery`` among them, and
    still refuses a tenth; the table's own CHECK refuses a tenth written past A143."""
    # The database's list is the contract's, less ``mail`` (OpenAgenticFramework#382, #668): the
    # broker's mail kind joins the table with its own migration and the paired oaf-api guard pin,
    # and until then ``validate_entries`` refuses an entry naming it before the database. Any
    # other kind added to one and not the other still fails here.
    assert set(ROUTE_KINDS) == set(get_args(RouteKind)) - {"mail"} == STORED_ROUTE_KINDS
    seeded = _seed(rows, as_role)
    operator = rows.operator()
    for refused in (["teleport"], ["chat_delivery", "teleport"], ["chat"]):
        with pytest.raises(errors.InvalidParameterValue):
            _replace(as_role, operator, [{**VALID, "route_kinds": refused}])
        assert _listed(rows) == seeded, refused
    good = [{**VALID, "route_kinds": [kind]} for kind in ROUTE_KINDS]
    good.append({**VALID, "route_kinds": list(ROUTE_KINDS)})
    _replace(as_role, operator, good)
    assert [list(r[5]) for r in _listed(rows)] == [e["route_kinds"] for e in good]
    with pytest.raises(errors.CheckViolation):
        with rows.su.transaction():
            rows.su.execute(
                "UPDATE m10_runner.egress_allowlist SET route_kinds = ARRAY['teleport'] "
                "WHERE position = 0"
            )
    assert [list(r[5]) for r in _listed(rows)] == [e["route_kinds"] for e in good]


def test_egress_allowlist_entries_refused_for_non_operator(rows: Rows, as_role: Connect) -> None:
    _seed(rows, as_role)
    for credential in _non_operators(rows).values():
        with as_role("oaf_worker", credential) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute("SELECT * FROM m10_runner.egress_allowlist_entries()")
    # Positive control: an operator reads the whole list, reason included, in position order.
    with as_role("oaf_worker", rows.operator()) as conn:
        found = conn.execute("SELECT * FROM m10_runner.egress_allowlist_entries()").fetchall()
    assert found == [(0, VALID["target"], VALID["port"], [], VALID["route_kinds"], VALID["reason"])]


def test_worker_selects_only_target_port_tenants_route_kinds_and_writes_nothing(
    rows: Rows, as_role: Connect
) -> None:
    _seed(rows, as_role)
    operator = rows.operator()  # even under an operator's scope: a grant is not a scope
    with as_role("oaf_worker", operator) as conn:
        found = conn.execute(
            "SELECT target, port, tenants, route_kinds FROM m10_runner.egress_allowlist"
        ).fetchall()
        assert found == [(VALID["target"], VALID["port"], [], VALID["route_kinds"])]
        assert conn.execute(
            "SELECT cidr::text FROM m10_runner.egress_platform_networks ORDER BY cidr"
        ).fetchall() == [(c,) for c in SEEDED_PLATFORM_NETWORKS]
    refused = (
        "SELECT reason FROM m10_runner.egress_allowlist",
        "SELECT created_by FROM m10_runner.egress_allowlist",
        "SELECT created_at FROM m10_runner.egress_allowlist",
        "SELECT position FROM m10_runner.egress_allowlist",
        "SELECT all_tenants FROM m10_runner.egress_allowlist",
        "SELECT * FROM m10_runner.egress_allowlist",
        "INSERT INTO m10_runner.egress_allowlist (position, target, port, all_tenants, tenants, "
        "route_kinds, reason, created_by, created_at) VALUES (9, '10.1.1.1', 1, true, '{}', "
        "'{key_test}', 'r', 'me', now())",
        "UPDATE m10_runner.egress_allowlist SET port = 1",
        "DELETE FROM m10_runner.egress_allowlist",
        "TRUNCATE m10_runner.egress_allowlist",
        "INSERT INTO m10_runner.egress_platform_networks (cidr) VALUES ('10.0.0.0/8')",
        "DELETE FROM m10_runner.egress_platform_networks",
    )
    for statement in refused:
        with as_role("oaf_worker", operator) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(statement)
    # oaf_app holds nothing on the schema at all: not the table, not either definer.
    for statement in (
        "SELECT target FROM m10_runner.egress_allowlist",
        "SELECT * FROM m10_runner.egress_allowlist_entries()",
        "SELECT m10_runner.replace_egress_allowlist('[]')",
    ):
        with as_role("oaf_app", operator) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(statement)
    assert [r[1] for r in _listed(rows)] == [VALID["target"]]
    # The operator check trusts the hash a session sets for itself, so it means something only if
    # this login cannot read the hashes it would set.
    for column in ("hash", "subject_id", "kind"):
        assert rows.su.execute(
            "SELECT has_column_privilege('oaf_worker', 'oaf.credentials', %s, 'SELECT')", (column,)
        ).fetchone() == (False,), column


def _one(rows: Rows, sql: str, *args: Any) -> Any:
    return rows.su.execute(sql, args).fetchall()


def test_egress_writer_is_nologin_nobypassrls_owns_only_a143_a144_and_holds_only_its_grants(
    rows: Rows,
) -> None:
    writer = "oaf_egress_writer"
    assert _one(
        rows, "SELECT rolcanlogin, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = %s", writer
    ) == [(False, False, False)]

    # Owns exactly A143 and A144, and no relation, type or schema.
    assert sorted(
        r[0]
        for r in _one(
            rows, "SELECT oid::regprocedure::text FROM pg_proc WHERE proowner = %s::regrole", writer
        )
    ) == [
        "m10_runner.egress_allowlist_entries()",
        "m10_runner.replace_egress_allowlist(jsonb)",
    ]
    assert _one(rows, "SELECT relname FROM pg_class WHERE relowner = %s::regrole", writer) == []
    assert _one(rows, "SELECT nspname FROM pg_namespace WHERE nspowner = %s::regrole", writer) == []

    # Its privileges, all of them: the two tables' columns, INSERT and DELETE, nothing else.
    table = sorted(
        _one(
            rows,
            "SELECT table_schema || '.' || table_name, privilege_type "
            "FROM information_schema.table_privileges WHERE grantee = %s",
            writer,
        )
    )
    assert table == [
        ("m10_runner.egress_allowlist", "DELETE"),
        ("m10_runner.egress_allowlist", "INSERT"),
    ]
    columns = sorted(
        _one(
            rows,
            "SELECT table_name, column_name, privilege_type "
            "FROM information_schema.column_privileges WHERE grantee = %s "
            "AND privilege_type <> 'INSERT'",
            writer,
        )
    )
    assert columns == sorted(
        [
            ("egress_allowlist", c, "SELECT")
            for c in ("position", "target", "port", "tenants", "route_kinds", "reason")
        ]
        + [("egress_platform_networks", "cidr", "SELECT")]
    )
    # USAGE on m10_runner, and no CREATE left from the ownership hand-over.
    assert _one(
        rows,
        "SELECT has_schema_privilege(%s, 'm10_runner', 'USAGE'), "
        "has_schema_privilege(%s, 'm10_runner', 'CREATE')",
        writer,
        writer,
    ) == [(True, False)]
    # The two oaf helpers its bodies call.
    for function in ("oaf.current_credential_is_operator()", "oaf.current_subject()"):
        assert _one(rows, "SELECT has_function_privilege(%s, %s, 'EXECUTE')", writer, function) == [
            (True,)
        ], function

    # No login is a member of it, and the momentary SET grant to oaf_owner was taken back.
    members = _one(
        rows,
        "SELECT m.member::regrole::text, r.rolcanlogin, m.inherit_option, m.set_option "
        "FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member "
        "WHERE m.roleid = %s::regrole",
        writer,
    )
    for member, can_login, inherit, can_set in members:
        if member == "oaf_maint":
            # oaf-api#134: the restore login is a member of every object-owning role, with INHERIT
            # and SET, so pg_restore can recreate each object with its owner. It is the one login
            # allowed here, and only in that shape.
            assert (inherit, can_set) == (True, True), member
            continue
        assert (inherit, can_set) == (False, False), member
        assert member == "oaf_owner" or not can_login, member

    # Each definer: SECURITY DEFINER, search_path pinned, EXECUTE to oaf_worker alone (and the
    # owner), not PUBLIC; A143 volatile and A144 stable.
    for signature, volatility in (
        ("m10_runner.replace_egress_allowlist(jsonb)", "v"),
        ("m10_runner.egress_allowlist_entries()", "s"),
    ):
        [(secdef, config, vol)] = _one(
            rows,
            "SELECT prosecdef, proconfig, provolatile FROM pg_proc WHERE oid = %s::regprocedure",
            signature,
        )
        assert (secdef, config, vol) == (True, ["search_path=pg_catalog"], volatility), signature
        grantees = {
            r[0]
            for r in _one(
                rows,
                "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END "
                "FROM pg_proc p, aclexplode(p.proacl) a "
                "WHERE p.oid = %s::regprocedure AND a.privilege_type = 'EXECUTE'",
                signature,
            )
        }
        assert grantees == {"oaf_worker", writer}, signature


# --- capacity's allowlist count (oaf_runner.health), under the runner's login --------------------


async def test_capacity_counts_only_installation_wide_allowlist_entries(
    rows: Rows, engine: AsyncEngine
) -> None:
    """Under the runner's own login, with no credential: an entry for named tenants is not
    installation-wide and is not counted; two ``all`` entries are."""
    from oaf_runner.health import egress_entry_counter

    count = egress_entry_counter(engine)
    assert await count() == 0  # cleaned by the fixture
    insert = (
        "INSERT INTO m10_runner.egress_allowlist (position, target, port, all_tenants, tenants, "
        "route_kinds, reason, created_by, created_at) "
        "VALUES (%s, %s, 443, %s, %s::uuid[], ARRAY['provider'], 'test', 'test', now())"
    )
    rows.su.execute(insert, (0, "10.0.0.1", True, []))
    rows.su.execute(insert, (1, "10.0.0.2", False, [str(uuid.uuid4())]))
    rows.su.execute(insert, (2, "10.0.0.3", True, []))

    assert await count() == 2
