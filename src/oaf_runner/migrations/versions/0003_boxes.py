# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10's phase 2 landing: the ``boxes`` table, its teardown definers and its purge (M10 sections 1
and 2; A86, A87, A88; ADR 0006 A3).

This is the revision ``oaf-api``'s guard names as ``m10_runner``'s phase 2 landing
(``PHASE_HEADS["m10_runner"][2]``). Before it runs every phase 2 pin of this module is refused if
present; after it, each is owed once the revision its pin names has run. It creates:

* ``boxes`` -- one row per box a runner started: run, the **fencing generation** of the claim that
  started it, backend, image, limits, status (``creating``, ``running``, ``stopping``, ``gone``),
  the backend object, the per-run network and the box address, the exit reason, times. A tenant
  table: RLS ``ENABLE`` and ``FORCE`` with exactly one policy, ``tenant_wall`` (ADR 0014).
* A86 ``on_tenant_lifecycle(uuid)`` -- a suspended or deleted tenant's live boxes become
  ``stopping``. The tenant is taken from M2's outbox row through M2's own reader A78
  (``m02_tenancy.tenant_lifecycle_event``), never from the caller.
* A87 ``claim_box_sweep(integer)`` -- leases up to ``max`` ``stopping`` rows for the sweeper and
  returns ``(box_id, backend_ref, reason)`` only: no tenant, no run, no address.
* A88 ``complete_box_sweep(uuid)`` -- the sweeper destroyed the backend object: the row is ``gone``.
* ``claim_box_check(integer)`` -- leases up to ``max`` rows still ``creating`` or ``running`` (60 s,
  rotating) and returns ``(box_id, backend_ref)``, so the sweeper can complete (A88) a row whose
  container the daemon no longer holds: the case where a box was removed and A88 could not be told.
* ``purge_tenant_rows(uuid)`` -- the grace-end purge of this module's tenant rows (ruling R16),
  refused unless M2 has claimed the tenant's purge; owned by the purge owner like every module's.

**Who may call what.** A86, A87, A88 and the purge are installation maintenance (ruling R6): each
is executable by ``oaf_maint`` alone and refuses any other session user in its first statement.
``oaf_worker`` (the runner's login) holds ``SELECT`` and ``INSERT`` on ``boxes`` and ``UPDATE`` of
three columns, all under the tenant wall, so a run credential reaches its own tenant's rows only;
the runner narrows that to the credential's own run in code (``BoxService``). ``oaf_app`` holds
nothing here. **No M10 table admits the ``job`` credential** -- the wall admits every kind of the
tenant, and the runner refuses every kind but ``run`` for a box operation before it reads a row.

**A87 does not ask ``oaf.claim_is_current``.** The contract has it lease rows whose claim is no
longer current, but A20 is M9's definer, created by oaf-orchestrator's chain and executable by
``oaf_app`` and ``oaf_worker`` only; an EXECUTE for this module's owner would be a grant in another
repository's chain, and this chain must migrate on a database where that chain has not run (this
repository's own database tests). The stale-claim question stays where it already is, the
sweeper's call to M9's ``claim_is_current``; a stale box it removes is marked ``gone`` through A88.
A87 leases what is already marked ``stopping``: by A86, and by ``attach_box`` for a superseded or
dead box. A later revision may replace A87 in place once A20 is granted to its owner.

**A86 skips a suspension the tenant is no longer under.** It reads the tenant's current state from
``oaf.tenant_links`` (the authority copy M2 keeps in step; oaf-api grants its owner
``SELECT (tenant_id, state)``): a suspension processed after the tenant was reactivated would stop
boxes started since. A deletion is final and always applies.

**A87's lease is 60 seconds.** A sweeper that leased a row and died is followed by one that leases
it again a minute later, never by a row stuck ``stopping``. A86 clears the lease, so a row it marks
again is offered at once.

**The definer bodies are plain string literals** (see ``0002``): oaf-api's guard anchors each by a
digest read from this file's string constants, and an f-string is a different syntax node.

**The owner, ``m10_runner_definer``, bypasses the tenant wall.** A87 reads every tenant's
``stopping`` rows with no tenant credential, as ``oaf.claim_run()`` reads every tenant's queued runs
(oaf-api#294); under ``FORCE`` row-level security a non-bypassing owner would claim nothing and
report success. Its grants bound it: ``SELECT`` and ``UPDATE`` of four columns on ``boxes``, and
EXECUTE on A78 and ``SELECT (tenant_id, state)`` on ``oaf.tenant_links``, which oaf-api's chain
grants (both are M2's and the authority schema's to give).
"""

from alembic import op

revision = "0003_boxes"
down_revision = "0002_allowlist_grant_oaf_worker"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"
DEFINER = "m10_runner_definer"
PURGE = "oaf_purge"
# The tenant wall exactly as oaf-api's guard pins it (``TENANT_WALL_CLAUSE``).
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"

TABLES = (
    f"""
    CREATE TABLE {SCHEMA}.boxes (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        run_id uuid NOT NULL,
        fencing bigint NOT NULL CHECK (fencing >= 1),
        backend text NOT NULL CHECK (backend IN ('docker', 'kubernetes', 'remote', 'fake')),
        runner_id text CHECK (runner_id IS NULL OR char_length(runner_id) BETWEEN 1 AND 200),
        image text NOT NULL CHECK (char_length(image) BETWEEN 1 AND 500),
        limits jsonb NOT NULL CHECK (jsonb_typeof(limits) = 'object'),
        status text NOT NULL CHECK (status IN ('creating', 'running', 'stopping', 'gone')),
        backend_ref text NOT NULL CHECK (char_length(backend_ref) BETWEEN 1 AND 200),
        network_id text CHECK (network_id IS NULL OR char_length(network_id) BETWEEN 1 AND 200),
        address inet,
        exit_reason text CHECK (exit_reason IS NULL OR char_length(exit_reason) BETWEEN 1 AND 64),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        sweep_claimed_at timestamptz
    )
    """,
    f"CREATE INDEX boxes_run ON {SCHEMA}.boxes (tenant_id, run_id)",
    f"CREATE INDEX boxes_stopping ON {SCHEMA}.boxes (updated_at) WHERE status = 'stopping'",
    f"REVOKE ALL ON {SCHEMA}.boxes FROM PUBLIC",
    f"ALTER TABLE {SCHEMA}.boxes ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.boxes FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.boxes USING ({TENANT_WALL}) WITH CHECK ({TENANT_WALL})",
)

# A86. Plain literal: see the module docstring.
ON_TENANT_LIFECYCLE = """
CREATE FUNCTION m10_runner.on_tenant_lifecycle(p_event uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $on_tenant_lifecycle$
DECLARE
    v_tenant uuid;
    v_type   text;
    v_state  text;
BEGIN
    IF session_user <> 'oaf_maint' THEN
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

# A87. Plain literal: see the module docstring.
CLAIM_BOX_SWEEP = """
CREATE FUNCTION m10_runner.claim_box_sweep(p_max integer)
RETURNS TABLE(box_id uuid, backend_ref text, reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $claim_box_sweep$
#variable_conflict use_column
BEGIN
    IF session_user <> 'oaf_maint' THEN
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

# A88. Plain literal: see the module docstring.
COMPLETE_BOX_SWEEP = """
CREATE FUNCTION m10_runner.complete_box_sweep(p_box uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $complete_box_sweep$
BEGIN
    IF session_user <> 'oaf_maint' THEN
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

# The sweeper's reconciliation of rows the record still calls live (A87's companion; same owner
# and caller). Plain literal: see the module docstring.
CLAIM_BOX_CHECK = """
CREATE FUNCTION m10_runner.claim_box_check(p_max integer)
RETURNS TABLE(box_id uuid, backend_ref text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $claim_box_check$
#variable_conflict use_column
BEGIN
    IF session_user <> 'oaf_maint' THEN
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

# The grace-end purge (ruling R16). Plain literal: see the module docstring.
PURGE_TENANT_ROWS = """
CREATE FUNCTION m10_runner.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $purge_tenant_rows$
BEGIN
    IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
        RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
    END IF;
    DELETE FROM m10_runner.boxes AS b WHERE b.tenant_id = p_tenant;
END
$purge_tenant_rows$
"""

SIGNATURES = (
    f"{SCHEMA}.on_tenant_lifecycle(uuid)",
    f"{SCHEMA}.claim_box_sweep(integer)",
    f"{SCHEMA}.complete_box_sweep(uuid)",
    f"{SCHEMA}.claim_box_check(integer)",
    f"{SCHEMA}.purge_tenant_rows(uuid)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The runner's login, under the tenant wall: it records the boxes it starts and moves their
    # status. No DELETE: a row leaves only with its tenant's purge.
    f"GRANT SELECT, INSERT ON {SCHEMA}.boxes TO oaf_worker",
    f"GRANT UPDATE (status, exit_reason, updated_at) ON {SCHEMA}.boxes TO oaf_worker",
    # A86-A88's owner: what their bodies read and write, and nothing else.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"GRANT SELECT ON {SCHEMA}.boxes TO {DEFINER}",
    f"GRANT UPDATE (status, exit_reason, updated_at, sweep_claimed_at) ON {SCHEMA}.boxes "
    f"TO {DEFINER}",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {PURGE}",
    f"GRANT SELECT, DELETE ON {SCHEMA}.boxes TO {PURGE}",
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_maint" for sig in SIGNATURES),
)

# The momentary grant (oaf-api#21; see ``0002``): oaf_owner holds ADMIN OPTION on both owner roles.
OWNERS = (
    f"GRANT {DEFINER}, {PURGE} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}, {PURGE}",
    f"ALTER FUNCTION {SCHEMA}.on_tenant_lifecycle(uuid) OWNER TO {DEFINER}",
    f"ALTER FUNCTION {SCHEMA}.claim_box_sweep(integer) OWNER TO {DEFINER}",
    f"ALTER FUNCTION {SCHEMA}.complete_box_sweep(uuid) OWNER TO {DEFINER}",
    f"ALTER FUNCTION {SCHEMA}.claim_box_check(integer) OWNER TO {DEFINER}",
    f"ALTER FUNCTION {SCHEMA}.purge_tenant_rows(uuid) OWNER TO {PURGE}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}, {PURGE}",
    f"REVOKE {DEFINER}, {PURGE} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        *TABLES,
        ON_TENANT_LIFECYCLE,
        CLAIM_BOX_SWEEP,
        COMPLETE_BOX_SWEEP,
        CLAIM_BOX_CHECK,
        PURGE_TENANT_ROWS,
        *GRANTS,
        *OWNERS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
