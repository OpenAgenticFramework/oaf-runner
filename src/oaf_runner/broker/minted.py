# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Minted credentials in a box (contract M10 section 2 *Credential order*; design 6.3 way 2).

A bound connection that cannot be brokered but can mint is named in ``BoxSpec.minted``. For each,
``start_box`` asks ``M03.mint_for_run`` under the run's own credential, **after every refusal that
needs nothing minted and before anything exists**, and:

* **refuses a token that lives longer than an hour** (or is already expired): the phase 3 limit is
  M10's to hold too, not only M3's (``test_minted_credential_expires_within_one_hour``);
* answers **M3's refusals unchanged** (``vault.not_bound_to_run``, ``vault.mint_not_supported`` --
  every OAuth connection in phase 3, oaf-api#40 --, ``vault.connection_needs_attention``); any
  other failure is ``box.start_failed``;
* **revokes exactly what that start minted** when the start then fails, anywhere: a later mint, the
  network, the box (``M03.revoke_minted``; oaf-kernel#168). Never another start's tokens, so a
  run's live box keeps its own. A token M3 answers with no ``mnt_`` id cannot be revoked by itself,
  so it fails the start (fail closed) after the others are revoked.

**Delivery** (worker ruling, PR body): the value goes to the box's ``/run/oaf`` tmpfs as
``minted.<connection_id>.json`` (``0400``, owned by the box user; ``{"value", "expires_at"}``), the
same channel as the run token and injected secrets, and the box's environment carries
``OAF_MINTED_<CONNECTION_ID>`` naming that file. The issue says "in the box environment"; a value
in ``Env`` is shown by ``docker inspect`` to anyone who can read the daemon, which M10 already
refuses for the run token and injected secrets, so the environment holds the file's path and never
the value. A tool renews through the public ``mintRunCredential`` and keeps the new value itself.

Nothing about a value is logged: only a code or an exception type.
"""

import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import MintedCredential
from oaf_kernel.contracts.m05_tools import MINT_MAX_TTL_S
from oaf_kernel.contracts.m10_runner import ERROR_CODES, ConnectionRef
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

__all__ = [
    "MINTED_ENV_PREFIX",
    "MINT_MAX_TTL",
    "Minted",
    "Minter",
    "mint_for_start",
    "minted_document",
    "minted_env",
    "minted_file",
    "revoke_minted_quietly",
]

logger = logging.getLogger("oaf_runner.boxes.minted")

#: The phase 3 bound on a minted token (Global Constraints): at most an hour.
MINT_MAX_TTL = timedelta(seconds=MINT_MAX_TTL_S)
MINTED_ENV_PREFIX = "OAF_MINTED_"
# A connection id as it may name a file and a setting: the kernel's ``<prefix>_<32 hex>``.
_CONNECTION_ID = re.compile(r"[a-z]{2,5}_[0-9a-f]{32}")


class Minter(Protocol):
    """M03's ``mint_for_run`` and ``revoke_minted`` (``RunCredentials``), the kernel fake's
    ``Minter`` port: ``start_box`` mints, and revokes exactly what that start minted."""

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential: ...

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None: ...


@dataclass(frozen=True)
class Minted:
    connection_id: str
    value: SecretStr = field(repr=False)
    expires_at: datetime
    minted_id: str | None


def valid_connection_id(connection_id: str) -> bool:
    return _CONNECTION_ID.fullmatch(connection_id) is not None


def minted_file(connection_id: str) -> str:
    """The base name of a minted connection's file in ``/run/oaf``."""
    if not valid_connection_id(connection_id):
        raise ValueError("a connection id is <prefix>_<32 hex>")
    return f"minted.{connection_id}.json"


def minted_env(connection_id: str) -> str:
    """``OAF_MINTED_<CONNECTION_ID>``: the setting naming the minted connection's file."""
    if not valid_connection_id(connection_id):
        raise ValueError("a connection id is <prefix>_<32 hex>")
    return MINTED_ENV_PREFIX + connection_id.upper()


def minted_document(minted: Minted) -> bytes:
    return json.dumps(
        {"value": minted.value.get_secret_value(), "expires_at": minted.expires_at.isoformat()}
    ).encode()


def _start_failed() -> ApiError:
    return ApiError("box.start_failed", status=ERROR_CODES["box.start_failed"])


async def revoke_minted_quietly(
    ctx: TenantContext, minter: Minter | None, minted: Sequence[Minted]
) -> None:
    """Revoke exactly these tokens; a failure is logged (type only) and not raised, because the
    start is already failing for its own reason and M9's run-end ``revoke_minted_for_run`` still
    revokes every token of the run."""
    ids = [m.minted_id for m in minted if m.minted_id is not None]
    if not ids or minter is None:
        return
    try:
        await minter.revoke_minted(ctx, ids)
    except Exception as exc:
        logger.warning("start_box minted revoke failed: cause=%s", type(exc).__name__)


async def mint_for_start(
    ctx: TenantContext, minter: Minter, refs: Sequence[ConnectionRef], clock: Callable[[], datetime]
) -> list[Minted]:
    """One token per minted connection, in order; each checked against the hour from the moment
    its answer arrived (``clock``). On any failure, every token this call minted is revoked before
    the error is raised."""
    minted: list[Minted] = []
    seen: set[str] = set()
    try:
        for ref in refs:
            if ref.connection_id in seen:
                continue
            seen.add(ref.connection_id)
            try:
                answer = await minter.mint_for_run(ctx, ref.connection_id)
            except ApiError as refused:
                logger.info("start_box mint refused: code=%s", refused.code)
                if refused.code.startswith("vault."):
                    raise ApiError(refused.code, status=refused.status) from None
                raise _start_failed() from None
            except Exception as exc:
                logger.info("start_box mint failed: cause=%s", type(exc).__name__)
                raise _start_failed() from None
            minted.append(Minted(ref.connection_id, answer.value, answer.expires_at, answer.id))
            now = clock()
            if answer.id is None or not now < answer.expires_at <= now + MINT_MAX_TTL:
                # Longer than the phase 3 hour, already expired, or not revocable by itself.
                logger.info("start_box mint refused: lifetime or record")
                raise _start_failed()
    except BaseException:
        await revoke_minted_quietly(ctx, minter, minted)
        raise
    return minted
