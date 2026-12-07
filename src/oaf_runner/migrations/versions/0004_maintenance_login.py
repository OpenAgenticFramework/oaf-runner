# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The maintenance jobs log in as their own login, ``oaf_runner_maintenance`` (oaf-api#406).

Until this revision A86, A87, A88 and the live-row check (``claim_box_check``) were executable by
``oaf_maint`` alone, and the runner's sweeper row pass and tenancy consumer logged in as it. Its
password is printed once by bootstrap and stored nowhere (ADR 0010 point 7a), so no deployment
could hand it to the runner without a file an operator edits in. The ruling on
OpenAgenticFramework/OpenAgenticFramework#71 gives each maintenance service a login of its own,
with a password file bootstrap writes, holding only the grants its code calls. oaf-api#406 creates
``oaf_runner_maintenance`` (phase 2, ``LOGIN``, member of nothing, owns nothing) and
``oaf_files_maintenance``; this revision grants them what they call in this schema:

* ``oaf_runner_maintenance``: ``USAGE`` on the schema and ``EXECUTE`` on A86, A87, A88 and
  ``claim_box_check``, each granted by its owner. Each of the four is replaced in place, as its
  owner, with ``session_user <> 'oaf_runner_maintenance'`` in place of ``'oaf_maint'``; the bodies
  are otherwise 0003's, character for character.
* ``oaf_files_maintenance`` (oaf-api's grace-end purge): ``USAGE`` on the schema and ``EXECUTE`` on
  ``purge_tenant_rows(uuid)``, granted by the purge owner.

**``oaf_maint`` keeps its 0003 grants** (oaf-api#406 ruling 2): it is the operator's login and a
member of every object-owning role, so revoking its ``EXECUTE`` would change nothing; the four
bodies now refuse it. It may still call the purge, which checks M2's claim and not the caller.

The bodies are plain string literals, as in 0003: oaf-api's guard anchors each by a digest read
from this file's string constants.
"""

from alembic import op

revision = "0004_maintenance_login"
down_revision = "0003_boxes"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"
DEFINER = "m10_runner_definer"
PURGE = "oaf_purge"
MAINTENANCE = "oaf_runner_maintenance"
FILES_MAINTENANCE = "oaf_files_maintenance"

# A86, 0003's body with the one login changed. Plain literal: see the module docstring.
ON_TENANT_LIFECYCLE = """
CREATE OR REPLACE FUNCTION m10_runner.on_tenant_lifecycle(p_event uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $on_tenant_lifecycle$
DECLARE
    v_tenant uuid;
    v_type   text;
    v_state  text;
BEGIN
    IF session_user <> 'oaf_runner_maintenance' THEN
        RAISE EXCEPTION 'on_tenant_lifecycle: installation maintenance only'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The tenant and the short type come from M2's own row, through M2's own reader, which
    -- refuses (22023) an id with no row and any event that is not a lifecycle event.
    SELECT e.tenant_id, e.event_type INTO v_tenant, v_type
      FROM m02_tenancy.tenant_lifecycle_event(p_event) AS e;
    -- A suspension applies only while the tenant is still suspended: one processed late, after
    -- the tenant was reactivated, would stop boxes started since. Deletion is final.
    SELECT l.state INTO v_state FROM oaf.tenant_links AS l WHERE l.tenant_id = v_tenant;
    IF v_type = 'suspended' AND v_state IS DISTINCT FROM 'suspended' THEN
        RETURN;
    END IF;
    IF v_type IN ('suspended', 'deleted') THEN
        UPDATE m10_runner.boxes AS b
           SET status = 'stopping',
               exit_reason = 'tenant_' || v_type,
               updated_at = now(),
               sweep_claimed_at = NULL
         WHERE b.tenant_id = v_tenant
           AND b.status IN ('creating', 'running');
    END IF;
END
$on_tenant_lifecycle$
"""

# A87, likewise.
CLAIM_BOX_SWEEP = """
CREATE OR REPLACE FUNCTION m10_runner.claim_box_sweep(p_max integer)
RETURNS TABLE(box_id uuid, backend_ref text, reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $claim_box_sweep$
#variable_conflict use_column
BEGIN
    IF session_user <> 'oaf_runner_maintenance' THEN
        RAISE EXCEPTION 'claim_box_sweep: installation maintenance only'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        WITH picked AS (
            SELECT b.id
              FROM m10_runner.boxes AS b
             WHERE b.status = 'stopping'
               AND (b.sweep_claimed_at IS NULL
                    OR b.sweep_claimed_at < now() - interval '60 seconds')
             ORDER BY b.updated_at, b.id
             LIMIT LEAST(GREATEST(COALESCE(p_max, 100), 1), 1000)
             FOR UPDATE SKIP LOCKED
        ), leased AS (
            UPDATE m10_runner.boxes AS b
               SET sweep_claimed_at = now()
              FROM picked
             WHERE b.id = picked.id
         RETURNING b.id, b.backend_ref, COALESCE(b.exit_reason, 'stopping') AS why
        )
        SELECT leased.id, leased.backend_ref, leased.why FROM leased;
END
$claim_box_sweep$
"""

# A88, likewise.
COMPLETE_BOX_SWEEP = """
CREATE OR REPLACE FUNCTION m10_runner.complete_box_sweep(p_box uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $complete_box_sweep$
BEGIN
    IF session_user <> 'oaf_runner_maintenance' THEN
        RAISE EXCEPTION 'complete_box_sweep: installation maintenance only'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE m10_runner.boxes AS b
       SET status = 'gone',
           exit_reason = COALESCE(b.exit_reason, 'swept'),
           updated_at = now(),
           sweep_claimed_at = NULL
     WHERE b.id = p_box
       AND b.status <> 'gone';
END
$complete_box_sweep$
"""

# The live-row check, likewise.
CLAIM_BOX_CHECK = """
CREATE OR REPLACE FUNCTION m10_runner.claim_box_check(p_max integer)
RETURNS TABLE(box_id uuid, backend_ref text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $claim_box_check$
#variable_conflict use_column
BEGIN
    IF session_user <> 'oaf_runner_maintenance' THEN
        RAISE EXCEPTION 'claim_box_check: installation maintenance only'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        WITH picked AS (
            SELECT b.id
              FROM m10_runner.boxes AS b
             WHERE b.status IN ('creating', 'running')
               AND (b.sweep_claimed_at IS NULL
                    OR b.sweep_claimed_at < now() - interval '60 seconds')
             ORDER BY b.sweep_claimed_at NULLS FIRST, b.id
             LIMIT LEAST(GREATEST(COALESCE(p_max, 100), 1), 1000)
             FOR UPDATE SKIP LOCKED
        ), leased AS (
            UPDATE m10_runner.boxes AS b
               SET sweep_claimed_at = now()
              FROM picked
             WHERE b.id = picked.id
         RETURNING b.id, b.backend_ref
        )
        SELECT leased.id, leased.backend_ref FROM leased;
END
$claim_box_check$
"""

MAINTENANCE_SIGNATURES = (
    f"{SCHEMA}.on_tenant_lifecycle(uuid)",
    f"{SCHEMA}.claim_box_sweep(integer)",
    f"{SCHEMA}.complete_box_sweep(uuid)",
    f"{SCHEMA}.claim_box_check(integer)",
)

STATEMENTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {MAINTENANCE}, {FILES_MAINTENANCE}",
    f"GRANT {DEFINER}, {PURGE} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    ON_TENANT_LIFECYCLE,
    CLAIM_BOX_SWEEP,
    COMPLETE_BOX_SWEEP,
    CLAIM_BOX_CHECK,
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO {MAINTENANCE}" for sig in MAINTENANCE_SIGNATURES),
    "RESET ROLE",
    f"SET ROLE {PURGE}",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_tenant_rows(uuid) TO {FILES_MAINTENANCE}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}",
    f"REVOKE {DEFINER}, {PURGE} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
