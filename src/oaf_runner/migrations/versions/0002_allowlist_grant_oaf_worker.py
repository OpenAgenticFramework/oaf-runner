# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The egress allowlist's grants move to ``oaf_worker``, and its only write and whole read become
definers owned by ``oaf_egress_writer`` (M10 sections 1 and 2; RA1, RA2; A143, A144).

``0001`` granted the schema and ``SELECT, INSERT, DELETE`` on ``egress_allowlist`` to ``oaf_app``,
and its docstring called ``oaf_app`` "the login oaf-runner uses". **Both were wrong.**
``docs/architecture/rules.md`` makes ``oaf_worker`` the login of oaf-orchestrator, oaf-triggers and
oaf-runner, the compose generator emits ``oaf_worker`` for ``runner``, and the 2026-11-03 ruling is
that it stays ``oaf_worker`` and must never be given ``oaf_app``, which carries every grant the API
holds. ``0001`` has shipped and is not edited; this revision moves the grants and narrows them.

After this revision:

* ``oaf_app`` holds **nothing** on ``m10_runner`` -- not the schema, not the table.
* ``oaf_worker`` holds schema ``USAGE`` and ``SELECT (target, port, tenants, route_kinds)`` on
  ``egress_allowlist`` -- the address check's four columns and no more. Not ``reason``, not
  ``created_by``, not ``created_at``, and no write: the list is replaced only through A143.
* ``oaf_egress_writer`` (``NOLOGIN``, **not** ``BYPASSRLS``; created by the bootstrap roster, not
  here, because this revision hands it two functions and a role must exist to receive them) owns
  A143 and A144 and holds exactly what their bodies need.

``egress_platform_networks`` is created here because A143 refuses an entry overlapping it, and that
refusal has to happen inside the database -- a check only the application made would be a check a
caller could skip. **This revision seeds it with RA2's two fixed ranges, ``172.28.0.0/16`` (the
compose networks) and ``172.30.0.0/16`` (the per-run pool)**, so A143 refuses them on a fresh
database with no other step: an empty table would make the refusal pass for everything. A later
migrate step may add an installation's own ranges. Rows are written by migrations alone, as the
owner; no application role writes it.

**The definer bodies below are plain string literals and must stay that way.** The digest that
anchors an external module's definer in oaf-api's guard is computed by reading this file's string
constants; an f-string is a different syntax node, so interpolating the schema name into a body
makes it unreadable to that parser. The ``GRANT`` and ``OWNER`` statements are f-strings because
nothing reads those back.

Until that digest is published the guard **warns** rather than fails -- it logs every unanchored
body through ``unanchored_pins`` and raises only on ``check`` findings -- so this revision lands
with the pins satisfied and the bodies not yet compared. Publishing the chain is oaf-runner#22.
"""

from alembic import op

revision = "0002_allowlist_grant_oaf_worker"
down_revision = "0001_egress_allowlist"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"
WRITER = "oaf_egress_writer"

# M10 section 1: the platform's own ranges, so A143 can refuse an overlapping entry in the database.
PLATFORM_NETWORKS_TABLE = (
    f"""
    CREATE TABLE {SCHEMA}.egress_platform_networks (
        cidr cidr PRIMARY KEY
    )
    """,
    f"REVOKE ALL ON {SCHEMA}.egress_platform_networks FROM PUBLIC",
    # RA2's fixed ranges: present from the moment the table exists, not when some later step runs.
    f"INSERT INTO {SCHEMA}.egress_platform_networks (cidr) VALUES "
    "('172.28.0.0/16'), ('172.30.0.0/16')",
)

# A143. Plain literal: see the module docstring.
REPLACE_EGRESS_ALLOWLIST = """
CREATE FUNCTION m10_runner.replace_egress_allowlist(p_entries jsonb) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $replace_allowlist$
DECLARE
    v_entry    jsonb;
    v_target   text;
    v_port     integer;
    v_reason   text;
    v_kinds    text[];
    v_tenants  uuid[];
    v_all      boolean;
    v_inet     inet;
BEGIN
    -- The caller check comes first, before the lock and before any read of the argument: a
    -- refused caller must not even learn whether its entries would have validated.
    IF session_user <> 'oaf_worker' OR NOT oaf.current_credential_is_operator() THEN
        RAISE EXCEPTION 'egress allowlist: operator credential required'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Concurrent replacements serialise, so the DELETE and INSERT below are never interleaved
    -- with another caller's. AllowlistStore takes the same lock first, so the list it reads as
    -- "before" is the list this call replaces.
    PERFORM pg_advisory_xact_lock(4, 0);

    -- NULL is tested on its own: jsonb_typeof(NULL) is NULL, and an IF on NULL is false, so a
    -- NULL argument would otherwise pass this check and empty the list.
    IF p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' THEN
        RAISE EXCEPTION 'egress allowlist: entries must be a JSON array'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Every entry is validated before any row is written, so a bad entry late in the array leaves
    -- the old list in place rather than a half-replaced one.
    FOR v_entry IN SELECT value FROM jsonb_array_elements(p_entries) AS t(value) LOOP
        IF jsonb_typeof(v_entry) <> 'object' THEN
            RAISE EXCEPTION 'egress allowlist: each entry must be a JSON object'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        IF (
            SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(v_entry) AS t(k)
        ) IS DISTINCT FROM ARRAY['port', 'reason', 'route_kinds', 'target', 'tenants']::text[] THEN
            RAISE EXCEPTION 'egress allowlist: an entry has unexpected keys'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        IF jsonb_typeof(v_entry -> 'target') <> 'string' THEN
            RAISE EXCEPTION 'egress allowlist: target must be a string'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        v_target := v_entry ->> 'target';

        IF jsonb_typeof(v_entry -> 'port') <> 'number' THEN
            RAISE EXCEPTION 'egress allowlist: port must be a number'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        -- Digits only, before the cast: 80.5, 1e3 or a value past integer range would otherwise
        -- raise a cast error with a different code from every other refusal here.
        IF (v_entry ->> 'port') !~ '^[0-9]{1,5}$' THEN
            RAISE EXCEPTION 'egress allowlist: port is outside 1-65535'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        v_port := (v_entry ->> 'port')::integer;
        IF v_port < 1 OR v_port > 65535 THEN
            RAISE EXCEPTION 'egress allowlist: port is outside 1-65535'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        IF jsonb_typeof(v_entry -> 'reason') <> 'string' THEN
            RAISE EXCEPTION 'egress allowlist: reason must be a string'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        v_reason := v_entry ->> 'reason';
        IF char_length(v_reason) < 1 OR char_length(v_reason) > 200 THEN
            RAISE EXCEPTION 'egress allowlist: reason is outside 1-200 characters'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        IF jsonb_typeof(v_entry -> 'route_kinds') <> 'array' THEN
            RAISE EXCEPTION 'egress allowlist: route_kinds must be an array'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        SELECT array_agg(value) INTO v_kinds
        FROM jsonb_array_elements_text(v_entry -> 'route_kinds') AS t(value);
        IF v_kinds IS NULL OR cardinality(v_kinds) = 0 THEN
            RAISE EXCEPTION 'egress allowlist: route_kinds is empty'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        IF cardinality(v_kinds) <> (SELECT count(DISTINCT k) FROM unnest(v_kinds) AS t(k)) THEN
            RAISE EXCEPTION 'egress allowlist: route_kinds repeats a kind'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
        IF NOT (v_kinds <@ ARRAY['provider', 'connection', 'credential_free', 'key_test',
                                 'watcher', 'mcp', 'oauth', 'webhook_delivery']::text[]) THEN
            RAISE EXCEPTION 'egress allowlist: route_kinds names a kind outside the eight'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        -- tenants is "all", or a non-empty array of distinct tenant uuids. all_tenants is derived
        -- from it and never taken from the JSON.
        IF jsonb_typeof(v_entry -> 'tenants') = 'string' THEN
            IF (v_entry ->> 'tenants') <> 'all' THEN
                RAISE EXCEPTION 'egress allowlist: tenants as a string must be "all"'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
            v_tenants := ARRAY[]::uuid[];
            v_all := true;
        ELSIF jsonb_typeof(v_entry -> 'tenants') = 'array' THEN
            BEGIN
                SELECT array_agg(value::uuid) INTO v_tenants
                FROM jsonb_array_elements_text(v_entry -> 'tenants') AS t(value);
            EXCEPTION WHEN invalid_text_representation THEN
                RAISE EXCEPTION 'egress allowlist: tenants holds a value that is not a uuid'
                    USING ERRCODE = 'invalid_parameter_value';
            END;
            IF v_tenants IS NULL OR cardinality(v_tenants) = 0 THEN
                RAISE EXCEPTION 'egress allowlist: tenants is an empty array; use "all"'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
            IF cardinality(v_tenants)
                <> (SELECT count(DISTINCT t) FROM unnest(v_tenants) AS u(t)) THEN
                RAISE EXCEPTION 'egress allowlist: tenants repeats a tenant'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
            v_all := false;
        ELSE
            RAISE EXCEPTION 'egress allowlist: tenants must be "all" or an array of tenant uuids'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        -- The target rule, inline rather than in a helper function: a second function here
        -- would be an object oaf-api's guard does not pin, and an unpinned object in a pinned
        -- schema is a question nobody wants to answer at review.
        IF char_length(v_target) < 1 OR char_length(v_target) > 253 THEN
            RAISE EXCEPTION 'egress allowlist: target is outside 1-253 characters'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        -- An IPv6 form embedding IPv4 is refused before any range test: the two readings of such
        -- an address need not agree, and an address whose meaning depends on who parses it is not
        -- one an allowlist should carry.
        IF v_target LIKE '%:%' AND v_target LIKE '%.%' THEN
            RAISE EXCEPTION 'egress allowlist: target is an IPv6 form embedding an IPv4 address'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;

        BEGIN
            v_inet := v_target::inet;
        EXCEPTION WHEN invalid_text_representation OR invalid_parameter_value THEN
            v_inet := NULL;
        END;

        IF v_inet IS NOT NULL THEN
            -- An IPv4 target is written canonically: four decimal octets, no leading zeros, and a
            -- prefix only if it has one. The inet input reads 010.0.0.1 as 10.0.0.1, while the
            -- system resolver reads it as octal 8.0.0.1, so a non-canonical spelling is a target
            -- whose meaning depends on who parses it.
            IF family(v_inet) = 4
                AND v_target <> host(v_inet)
                AND v_target <> host(v_inet) || '/' || masklen(v_inet)
            THEN
                RAISE EXCEPTION 'egress allowlist: an IPv4 target is not in canonical form'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;

            -- A range is written as its network: 10.0.0.1/8 is refused, not read as 10.0.0.0/8.
            -- The runner parses a target strictly, so a range with host bits set would reach it
            -- as a host name that matches nothing, which is a list saying one thing and doing
            -- another.
            IF host(v_inet) <> host(network(v_inet)) THEN
                RAISE EXCEPTION 'egress allowlist: a range target has host bits set'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;

            -- Wholly inside one private range. A target straddling one is refused, not clipped.
            IF NOT (
                v_inet <<= '10.0.0.0/8'::inet
                OR v_inet <<= '172.16.0.0/12'::inet
                OR v_inet <<= '192.168.0.0/16'::inet
                OR v_inet <<= '100.64.0.0/10'::inet
                OR v_inet <<= 'fc00::/7'::inet
            ) THEN
                RAISE EXCEPTION 'egress allowlist: target is not wholly inside a private range'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;

            -- The cloud-metadata addresses, by name. Two of the three sit inside ranges the test
            -- above admits -- 100.100.100.200 in carrier-grade NAT and fd00:ec2::254 in
            -- unique-local -- so without this they would pass as ordinary private targets, and
            -- each is a credential endpoint. 169.254.169.254 is already outside every admitted
            -- range; it is named anyway because the contract names it and because the admitted
            -- set is a list somebody will one day add to.
            -- Their IPv4-mapped IPv6 forms are named too, so this refusal holds without the
            -- embedding and private-range tests around it.
            IF v_inet >>= '169.254.169.254'::inet
                OR v_inet >>= '100.100.100.200'::inet
                OR v_inet >>= 'fd00:ec2::254'::inet
                OR v_inet >>= '::ffff:169.254.169.254'::inet
                OR v_inet >>= '::ffff:100.100.100.200'::inet
            THEN
                RAISE EXCEPTION 'egress allowlist: target covers a cloud-metadata address'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;

            -- And nothing may reach the installation's own networks, in either direction: an
            -- entry inside one, or a range wide enough to contain one.
            IF EXISTS (
                SELECT 1 FROM m10_runner.egress_platform_networks n
                WHERE v_inet <<= n.cidr::inet OR v_inet >>= n.cidr::inet
            ) THEN
                RAISE EXCEPTION 'egress allowlist: target overlaps a platform network'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
        ELSE
            -- A host name: lower-case A-label form, no trailing dot, optional leading wildcard.
            IF v_target !~
                '^([*][.])?([a-z0-9]([a-z0-9-]*[a-z0-9])?[.])*[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
            THEN
                RAISE EXCEPTION 'egress allowlist: target is not a lower-case host or range'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
            -- A host name has a letter in its last label, and that label is not a 0x number.
            -- Otherwise the resolver reads it as an IPv4 literal: 1684301000 and 0x646464c8 are
            -- 100.100.100.200, 100.100.25800 is the same address, 2852039166 is 169.254.169.254
            -- -- each a metadata address that the tests above refuse only by its usual spelling.
            IF substring(v_target from '[^.]*$') !~ '[a-z]'
                OR substring(v_target from '[^.]*$') ~ '^0x[0-9a-f]*$'
            THEN
                RAISE EXCEPTION 'egress allowlist: target is a numeric address, not a host name'
                    USING ERRCODE = 'invalid_parameter_value';
            END IF;
        END IF;
    END LOOP;

    -- Only now is anything written. created_by and created_at come from the session and the clock,
    -- never from the argument, so a caller cannot forge either.
    DELETE FROM m10_runner.egress_allowlist;
    INSERT INTO m10_runner.egress_allowlist
        (position, target, port, all_tenants, tenants, route_kinds, reason, created_by, created_at)
    SELECT
        (t.ordinality - 1)::integer,
        t.value ->> 'target',
        (t.value ->> 'port')::integer,
        jsonb_typeof(t.value -> 'tenants') = 'string',
        CASE
            WHEN jsonb_typeof(t.value -> 'tenants') = 'string' THEN ARRAY[]::uuid[]
            ELSE (
                SELECT array_agg(k::uuid)
                FROM jsonb_array_elements_text(t.value -> 'tenants') AS e(k)
            )
        END,
        (
            SELECT array_agg(k)
            FROM jsonb_array_elements_text(t.value -> 'route_kinds') AS e(k)
        ),
        t.value ->> 'reason',
        oaf.current_subject(),
        now()
    FROM jsonb_array_elements(p_entries) WITH ORDINALITY AS t(value, ordinality);
END
$replace_allowlist$
"""

# A144. Plain literal: see the module docstring.
EGRESS_ALLOWLIST_ENTRIES = """
CREATE FUNCTION m10_runner.egress_allowlist_entries() RETURNS TABLE(
    -- "position" is quoted because it is reserved in a RETURNS TABLE clause, where the name is
    -- parsed as a parameter: unquoted it is a syntax error. The contract names this column
    -- ``position``, so it is quoted rather than renamed.
    "position" integer,
    target text,
    port integer,
    tenants uuid[],
    route_kinds text[],
    reason text
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $read_allowlist$
BEGIN
    IF session_user <> 'oaf_worker' OR NOT oaf.current_credential_is_operator() THEN
        RAISE EXCEPTION 'egress allowlist: operator credential required'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        SELECT a.position, a.target, a.port, a.tenants, a.route_kinds, a.reason
        FROM m10_runner.egress_allowlist a
        ORDER BY a.position;
END
$read_allowlist$
"""

# The grant move. ``oaf_app`` is left with nothing on this schema.
GRANTS = (
    f"REVOKE SELECT, INSERT, DELETE ON {SCHEMA}.egress_allowlist FROM oaf_app",
    f"REVOKE USAGE ON SCHEMA {SCHEMA} FROM oaf_app",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_worker, {WRITER}",
    # The address check's four columns only: not reason, created_by or created_at, and no write.
    f"GRANT SELECT (target, port, tenants, route_kinds) ON {SCHEMA}.egress_allowlist TO oaf_worker",
    f"GRANT SELECT (cidr) ON {SCHEMA}.egress_platform_networks TO oaf_worker",
    # The owner holds what A143 and A144 need and nothing else. INSERT and DELETE are table-wide by
    # design: A143 writes every column of each new row and replaces the whole list.
    f"GRANT SELECT (position, target, port, tenants, route_kinds, reason), INSERT, DELETE "
    f"ON {SCHEMA}.egress_allowlist TO {WRITER}",
    f"GRANT SELECT (cidr) ON {SCHEMA}.egress_platform_networks TO {WRITER}",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.replace_egress_allowlist(jsonb) FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.egress_allowlist_entries() FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.replace_egress_allowlist(jsonb) TO oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.egress_allowlist_entries() TO oaf_worker",
)

# The momentary grant: oaf_owner holds ADMIN OPTION on the owner role, takes SET for the ownership
# change alone and gives it back, with CREATE on the schema for the same moment. Postgres 16 lets a
# non-superuser hand an object only to a role it can SET ROLE to.
OWNERS = (
    f"GRANT {WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {WRITER}",
    f"ALTER FUNCTION {SCHEMA}.replace_egress_allowlist(jsonb) OWNER TO {WRITER}",
    f"ALTER FUNCTION {SCHEMA}.egress_allowlist_entries() OWNER TO {WRITER}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {WRITER}",
    f"REVOKE {WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        *PLATFORM_NETWORKS_TABLE,
        REPLACE_EGRESS_ALLOWLIST,
        EGRESS_ALLOWLIST_ENTRIES,
        *GRANTS,
        *OWNERS,
    ):
        op.execute(statement)


def downgrade() -> None:
    """Back to ``0001``'s state: ``oaf_app`` holds the schema and the three table privileges again,
    and nothing of this revision remains.

    The two functions belong to ``oaf_egress_writer`` after ``upgrade``, and ``oaf_owner`` gave its
    ``SET`` back, so the drops are bracketed by the same momentary grant the hand-over used:
    without it ``DROP FUNCTION`` fails with "must be owner"."""
    for statement in (
        f"GRANT {WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
        f"SET ROLE {WRITER}",
        f"DROP FUNCTION {SCHEMA}.egress_allowlist_entries()",
        f"DROP FUNCTION {SCHEMA}.replace_egress_allowlist(jsonb)",
        "RESET ROLE",
        f"REVOKE {WRITER} FROM oaf_owner",
        f"DROP TABLE {SCHEMA}.egress_platform_networks",
        f"REVOKE SELECT (target, port, tenants, route_kinds) ON {SCHEMA}.egress_allowlist "
        f"FROM oaf_worker",
        f"REVOKE SELECT (position, target, port, tenants, route_kinds, reason), INSERT, DELETE "
        f"ON {SCHEMA}.egress_allowlist FROM {WRITER}",
        f"REVOKE USAGE ON SCHEMA {SCHEMA} FROM oaf_worker, {WRITER}",
        f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
        f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.egress_allowlist TO oaf_app",
    ):
        op.execute(statement)
