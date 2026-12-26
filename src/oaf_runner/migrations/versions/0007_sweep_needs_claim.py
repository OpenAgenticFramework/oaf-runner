# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``complete_box_sweep`` (A88) completes only a row under a live lease (oaf-runner#31).

Until this revision A88 marked any box ``gone`` by id, so a ``creating`` or ``running`` row nobody
had looked at could be called gone while its container was up. It now asks for the lease that
``claim_box_sweep`` (A87) or ``claim_box_check`` writes in ``sweep_claimed_at``, for the same 60
seconds those two hold a row:

* a row that is ``gone``, or no row at all: nothing to do, as before (the call stays idempotent);
* a row with no lease, or a lapsed one: refused with ``55000``, and nothing is written;
* a row another transaction holds locked: refused with ``55P03`` at once. The sweeper completes
  rows whose stop may not have committed, and must not wait on a stop whose client has died.

A refused row is not lost. The live-row check offers every ``creating`` or ``running`` row and A87
every ``stopping`` one once its lease has lapsed, and either gives it the lease A88 asks for. That
also covers a runner of the release before, still sweeping while this revision runs: its call for
a row it never leased is refused, it logs that, and a later pass of either runner completes it.

The signature, owner, grants, volatility and configuration are 0004's. The body is a plain string
literal, as there: oaf-api's guard anchors it by a digest read from this file's string constants.
"""

from alembic import op

revision = "0007_sweep_needs_claim"
down_revision = "0006_chat_delivery_route_kind"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"
DEFINER = "m10_runner_definer"

COMPLETE_BOX_SWEEP = """
CREATE OR REPLACE FUNCTION m10_runner.complete_box_sweep(p_box uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $complete_box_sweep$
DECLARE
    v_status  text;
    v_claimed timestamptz;
BEGIN
    IF session_user <> 'oaf_runner_maintenance' THEN
        RAISE EXCEPTION 'complete_box_sweep: installation maintenance only'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT b.status, b.sweep_claimed_at INTO v_status, v_claimed
      FROM m10_runner.boxes AS b
     WHERE b.id = p_box
       FOR UPDATE NOWAIT;
    IF NOT FOUND OR v_status = 'gone' THEN
        RETURN;
    END IF;
    -- The lease of claim_box_sweep or claim_box_check, live for as long as they hold it.
    IF v_claimed IS NULL OR v_claimed < now() - interval '60 seconds' THEN
        RAISE EXCEPTION 'complete_box_sweep: the box is not under a live sweep claim'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    UPDATE m10_runner.boxes AS b
       SET status = 'gone',
           exit_reason = COALESCE(b.exit_reason, 'swept'),
           updated_at = now(),
           sweep_claimed_at = NULL
     WHERE b.id = p_box;
END
$complete_box_sweep$
"""

STATEMENTS = (
    f"GRANT {DEFINER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {DEFINER}",
    f"SET ROLE {DEFINER}",
    COMPLETE_BOX_SWEEP,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {DEFINER}",
    f"REVOKE {DEFINER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
