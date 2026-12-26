# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10: the roles that bypass the tenant wall read the columns their bodies name
(OpenAgenticFramework#229).

``oaf_purge`` and ``m10_runner_definer`` held ``SELECT`` on the whole of ``boxes``. The purge runs
``DELETE ... WHERE tenant_id = ...``, which needs ``tenant_id`` alone. The definer owner keeps what
its four bodies name at this revision: A86's condition, and the conditions, orderings, results and
right-hand sides of the two claims and A88.

Only grants change: no body, no table and no row. ``REVOKE SELECT`` on a table takes any column
grant with it, so each narrow grant follows its revoke, in the migration's one transaction.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0008_narrow_bypass_reads"
down_revision = "0007_sweep_needs_claim"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"

# (role, table, the columns it may read)
READS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("oaf_purge", "boxes", ("tenant_id",)),
    (
        SCHEMA + "_definer",
        "boxes",
        (
            "id",
            "tenant_id",
            "status",
            "backend_ref",
            "exit_reason",
            "updated_at",
            "sweep_claimed_at",
        ),
    ),
)


def upgrade() -> None:
    for role, table, columns in READS:
        op.execute(f"REVOKE SELECT ON {SCHEMA}.{table} FROM {role}")
        op.execute(f"GRANT SELECT ({', '.join(columns)}) ON {SCHEMA}.{table} TO {role}")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
