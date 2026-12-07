# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M10 section 1's ``egress_allowlist``: the operator's on-premises egress targets (R18, R30).

Runs as ``oaf_owner``, which owns the table. It is **installation-scoped**: no ``tenant_id``, no
tenant wall, so the guard in ``oaf-api`` lists it among the global tables. The table names tenants
only inside ``tenants`` (the entry's admitted tenants, as UUIDs), never as a row's owner.

``oaf_app`` (the login ``oaf-runner`` uses) may read the list and replace it; ``oaf-runner`` serves
the replacement only to service ``api`` after the gateway's operator check (Ruling N2). No other
role holds a privilege on it. This file names only ``m10_runner`` and ``oaf``.
"""

# Correction, not an edit: the docstring above calls ``oaf_app`` "the login oaf-runner uses" and
# grants it the schema and the table. Both are wrong -- this service's login is ``oaf_worker`` --
# and this revision has shipped, so it is left exactly as it ran.
# ``0002_allowlist_grant_oaf_worker`` revokes those grants and makes the correct ones; read the
# two together.

from alembic import op

revision = "0001_egress_allowlist"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m10_runner"

STATEMENTS = (
    f"""
    CREATE TABLE {SCHEMA}.egress_allowlist (
        position integer PRIMARY KEY CHECK (position >= 0),
        target text NOT NULL CHECK (char_length(target) BETWEEN 1 AND 253),
        port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
        all_tenants boolean NOT NULL,
        tenants uuid[] NOT NULL DEFAULT '{{}}',
        route_kinds text[] NOT NULL CHECK (
            cardinality(route_kinds) >= 1
            AND route_kinds <@ ARRAY['provider', 'connection', 'credential_free', 'key_test',
                                     'watcher', 'mcp', 'oauth', 'webhook_delivery']::text[]
        ),
        reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 200),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL,
        CHECK (all_tenants = (cardinality(tenants) = 0))
    )
    """,
    f"REVOKE ALL ON {SCHEMA}.egress_allowlist FROM PUBLIC",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.egress_allowlist TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    op.execute(f"DROP TABLE {SCHEMA}.egress_allowlist")
    op.execute(f"REVOKE USAGE ON SCHEMA {SCHEMA} FROM oaf_app")
