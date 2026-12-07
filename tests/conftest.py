# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Database fixtures for the tests that need Postgres.

``OAF_TEST_DATABASE_URL`` names the superuser of a database prepared by ``scripts/db_setup.sh``
(bootstrapped and migrated by the pinned ``oaf-api`` image, then ``m10_runner``), and
``OAF_TEST_SECRETS_DIR`` the directory that bootstrap wrote the password files to. Without them
the database tests skip, and under ``CI=true`` they fail.

The superuser only writes the rows a test needs (service identities, credentials) and removes
them after; the code under test logs in as ``oaf_worker``, as ``oaf-runner`` does (RA1). ``oaf_app``
holds nothing on ``m10_runner`` once ``0002_allowlist_grant_oaf_worker`` has run.
"""

import hashlib
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.db import create_engine
from oaf_kernel.ids import from_uuid
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine

# What 0002_allowlist_grant_oaf_worker seeds egress_platform_networks with: RA2's fixed ranges.
SEEDED_PLATFORM_NETWORKS = ("172.28.0.0/16", "172.30.0.0/16")

DATABASE_URL = os.environ.get("OAF_TEST_DATABASE_URL")
SECRETS_DIR = os.environ.get("OAF_TEST_SECRETS_DIR")


def _require_database() -> tuple[str, Path]:
    if not DATABASE_URL or not SECRETS_DIR:
        message = "set OAF_TEST_DATABASE_URL and OAF_TEST_SECRETS_DIR (scripts/db_setup.sh)"
        if os.environ.get("CI") == "true":
            pytest.fail(message)
        pytest.skip(message)
    return DATABASE_URL, Path(SECRETS_DIR)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class Credential:
    hash: str
    tenant_id: str
    kind: str
    source: str

    def behalf(self) -> dict[str, str]:
        return {"OAF-On-Behalf-Of": f"{self.hash};{self.tenant_id}", "OAF-Source": self.source}


@dataclass
class Rows:
    """Rows a test wrote as the superuser, removed when it ends."""

    su: psycopg.Connection
    tokens: dict[str, str] = field(default_factory=dict)
    hashes: list[str] = field(default_factory=list)
    service_hashes: list[str] = field(default_factory=list)
    users: list[uuid.UUID] = field(default_factory=list)

    def service(self, name: str) -> str:
        """A registered service token for ``name`` (a bare service identity)."""
        if name not in self.tokens:
            token = secrets.token_hex(32)
            self.su.execute(
                "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
                (name, sha256(token)),
            )
            self.service_hashes.append(sha256(token))
            self.tokens[name] = token
        return self.tokens[name]

    def credential(
        self, kind: str, tenant: uuid.UUID | None = None, *, subject: uuid.UUID | None = None
    ) -> Credential:
        tenant = tenant or uuid.uuid4()
        value = secrets.token_hex(32)
        hashed = sha256(value)
        self.su.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
            "VALUES (%s, %s, %s, %s, now() + interval '1 hour')",
            (hashed, tenant, kind, subject or uuid.uuid4()),
        )
        self.hashes.append(hashed)
        source = {"session": "ui", "api_key": "api_key"}.get(kind, "system")
        return Credential(hashed, from_uuid(tenant, "ten"), kind, source)

    def user(self, *, operator: bool) -> uuid.UUID:
        """A user, and with ``operator`` a row in ``m01_identity.operators`` for them."""
        user = uuid.uuid4()
        self.su.execute(
            "INSERT INTO m01_identity.users (id, email, name) VALUES (%s, %s, 'test user')",
            (user, f"{user.hex}@example.test"),
        )
        self.users.append(user)
        if operator:
            self.su.execute("INSERT INTO m01_identity.operators (user_id) VALUES (%s)", (user,))
        return user

    def operator(self) -> Credential:
        """A live ``session`` of an installation operator: what the gateway forwards."""
        return self.credential("session", subject=self.user(operator=True))

    def revoke(self, credential: Credential) -> None:
        self.su.execute(
            "UPDATE oaf.credentials SET revoked = true WHERE hash = %s", (credential.hash,)
        )

    def cleanup(self) -> None:
        self.su.execute("DELETE FROM m10_runner.egress_allowlist")
        # The migration's own rows stay: they are what a fresh database holds, and a test that
        # needs another platform range adds it and has it removed here.
        self.su.execute(
            "DELETE FROM m10_runner.egress_platform_networks WHERE cidr <> ALL (%s::cidr[])",
            (list(SEEDED_PLATFORM_NETWORKS),),
        )
        if self.hashes:
            self.su.execute("DELETE FROM oaf.credentials WHERE hash = ANY(%s)", (self.hashes,))
        if self.service_hashes:
            self.su.execute(
                "DELETE FROM oaf.service_identities WHERE token_hash = ANY(%s)",
                (self.service_hashes,),
            )
        if self.users:
            # operators rows go with them (ON DELETE CASCADE).
            self.su.execute("DELETE FROM m01_identity.users WHERE id = ANY(%s)", (self.users,))


@pytest.fixture
def rows() -> Iterator[Rows]:
    url, _ = _require_database()
    with psycopg.connect(url, autocommit=True) as su:
        found = Rows(su)
        found.cleanup()
        try:
            yield found
        finally:
            found.cleanup()


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    url, secrets_dir = _require_database()
    password = (secrets_dir / "oaf_worker.password").read_text().strip()
    app_url = make_url(url).set(
        drivername="postgresql+psycopg", username="oaf_worker", password=password
    )
    built = create_engine(app_url.render_as_string(hide_password=False))
    try:
        yield built
    finally:
        await built.dispose()
