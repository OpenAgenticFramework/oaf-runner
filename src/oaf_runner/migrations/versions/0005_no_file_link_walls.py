# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10's tenant wall refuses a ``file_link`` credential (oaf-runner#55, after oaf-api#391).

A ``file_link`` credential reaches one file and one method (ruling R27). Contract M18 section 1 and
ADR 0014 amendment 1 admit it at the database on exactly two tables, M18's ``files`` (its one row)
and ``outbox`` (rows about that file), and say every other tenant table is invisible to it
"whatever the application does". ``boxes`` (0003) carries the plain tenant wall, which decides on
the tenant alone, so it showed a link its tenant's boxes.

The fix is oaf-api#404's, unchanged: **one clause on the wall**,
``(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'``, AND-ed on by
``ALTER POLICY``. The policy keeps its name, its roles and its tenant term, so no other kind gains
or loses anything. ``oaf.current_tenant()`` is left as it is, because M18's walls and M3's and
M13's link definers read the tenant through it under a link (contract M18 section 3).

**Who must be able to call the new function.** A policy runs as the role reading the table.
``oaf_worker``, the runner's login and the only one holding privileges on ``boxes``, already holds
``EXECUTE`` on ``oaf.current_credential_kind()``; ``m10_runner_definer`` (A86, A87, A88,
``claim_box_check``) and ``oaf_purge`` bypass row-level security. So no grant is owed. oaf-api's
guard derives that and would report any pair it misses.

The paired oaf-api change moves the ``boxes`` pin to the new wall with ``policy_before`` the plain
wall and ``policy_by`` this revision. The phase 2 tables that have not landed yet (``box_routes``,
``outbox``) owe the same clause in the migration that creates them.
"""

from alembic import op

revision = "0005_no_file_link_walls"
down_revision = "0004_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"

#: The refusal the wall gains, and the wall as it now reads.
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
TENANT_WALL_NO_LINK = f"tenant_id = (SELECT oaf.current_tenant()) AND {NO_FILE_LINK}"

#: (table, its wall policy's name).
WALLS: tuple[tuple[str, str], ...] = (("boxes", "tenant_wall"),)


def upgrade() -> None:
    for table, policy in WALLS:
        op.execute(
            f"ALTER POLICY {policy} ON {SCHEMA}.{table} "
            f"USING ({TENANT_WALL_NO_LINK}) WITH CHECK ({TENANT_WALL_NO_LINK})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
