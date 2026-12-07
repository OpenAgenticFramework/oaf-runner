# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The egress allowlist takes route kind ``chat_delivery`` (oaf-runner#83, after oaf-kernel#231).

Contract M10 as amended 2026-11-19 (OpenAgenticFramework/OpenAgenticFramework#363) adds a ninth
route kind: M13's delivery of a pending action to a chat channel, sent through ``proxy_fetch`` from
service ``api`` under the ``run`` credential that owns the action, with the allowlist tenant taken
from that credential (R30). An operator admits a private chat server for it with an allowlist entry
naming ``chat_delivery``, so the list must be able to hold one. Until this revision both places
that enumerate the kinds knew eight:

* the ``route_kinds`` CHECK on ``egress_allowlist`` (0001), dropped and added again with the nine;
* A143, ``replace_egress_allowlist(jsonb)`` (0002), replaced in place as its owner. The body is
  0002's character for character except the kind list and its refusal message.

Owner, grants, configuration and volatility are unchanged: ``CREATE OR REPLACE`` keeps them, so
``oaf_worker`` still holds ``EXECUTE`` and nothing else does. A144 reads ``route_kinds`` as stored
and needs no change.

The body is a plain string literal, as in 0002: oaf-api's guard anchors it by a digest read from
this file's string constants, and the pin for A143 moves to this revision in the paired oaf-api
change.
"""

from alembic import op

revision = "0006_chat_delivery_route_kind"
down_revision = "0005_no_file_link_walls"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"
WRITER = "oaf_egress_writer"

#: The column CHECK 0001 declared inline, under the name Postgres gave it.
ROUTE_KINDS_CHECK = "egress_allowlist_route_kinds_check"

# A143, 0002's body with the ninth kind. Plain literal: see the module docstring.
REPLACE_EGRESS_ALLOWLIST = """
CREATE OR REPLACE FUNCTION m10_runner.replace_egress_allowlist(p_entries jsonb) RETURNS void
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
                                 'watcher', 'mcp', 'oauth', 'webhook_delivery',
                                 'chat_delivery']::text[]) THEN
            RAISE EXCEPTION 'egress allowlist: route_kinds names a kind outside the nine'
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

STATEMENTS = (
    f"ALTER TABLE {SCHEMA}.egress_allowlist DROP CONSTRAINT {ROUTE_KINDS_CHECK}",
    f"ALTER TABLE {SCHEMA}.egress_allowlist ADD CONSTRAINT {ROUTE_KINDS_CHECK} CHECK ("
    "cardinality(route_kinds) >= 1 "
    "AND route_kinds <@ ARRAY['provider', 'connection', 'credential_free', 'key_test', "
    "'watcher', 'mcp', 'oauth', 'webhook_delivery', 'chat_delivery']::text[])",
    # Replaced as its owner, as 0004 replaces M10's maintenance definers: oaf_owner takes the
    # writer role for this change alone, with CREATE on the schema for the same moment.
    f"GRANT {WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {WRITER}",
    f"SET ROLE {WRITER}",
    REPLACE_EGRESS_ALLOWLIST,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {WRITER}",
    f"REVOKE {WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
