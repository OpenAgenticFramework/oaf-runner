# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The push ref check on ``git-receive-pack`` (contract M10 section 3 *Push limits*; S10-3).

``check_receive_pack`` reads the pkt-line command list at the head of a ``git-receive-pack``
request body, **and only that**, before anything is forwarded. It decides with the kernel's
``receive_pack_commands_allowed`` (one implementation of the rule for the platform, the fake broker
and this broker): every command must update ``refs/heads/`` + ``run_branch(run_id)``, none may
delete a ref (an all-zero new id), and a list that cannot be parsed is refused. ``run_id`` is the
one in the grant the broker token resolved to, never anything the request says.

On success it returns the whole body as a stream: the bytes it had to read to find the end of the
command list (which may include the start of the pack), then the rest **as it arrives**. Nothing
after the command list is buffered, so a pack of any size passes through in the chunks it came in.

How much it reads before deciding is bounded (``MAX_COMMAND_BYTES``): a command list for one branch
is a few hundred bytes, plus one ``shallow`` line per shallow boundary a shallow clone sends. A
body whose flush packet is not within the bound is refused, so a box cannot make the broker hold
an unbounded head.

One body is forwarded with no command in it: exactly ``0000`` and nothing else, the probe git
POSTs before a push larger than ``http.postBuffer`` (it updates nothing). An empty body, or a
flush followed by anything, is refused as before.

Fast-forwardness is not checked (section 3): the only ref a box can move is its own run branch.
"""

import re
from collections.abc import AsyncIterator

from oaf_kernel.contracts.m10_runner import receive_pack_commands_allowed

__all__ = ["MAX_COMMAND_BYTES", "RefRefused", "check_receive_pack", "is_receive_pack"]

#: The most the check reads looking for the flush packet that ends the command list.
MAX_COMMAND_BYTES = 256 * 1024
_RECEIVE_PACK = "/git-receive-pack"
_FLUSH = 0
_FLUSH_PKT = b"0000"
_HEX4 = re.compile(rb"[0-9a-fA-F]{4}")


class RefRefused(Exception):
    """The push is refused: 403 ``broker.git_ref_refused``. ``cause`` names a rule for the log
    line (never a ref name or a value)."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


def is_receive_pack(method: str, rest: str) -> bool:
    """Whether a request on a connection route is a push: ``POST …/git-receive-pack``. The exact
    allowlist has already admitted the path, so its last segment is enough."""
    return method == "POST" and rest.endswith(_RECEIVE_PACK)


def _command_list_end(head: bytes) -> int | None:
    """The offset just past the flush packet ending the command list, ``None`` when ``head`` does
    not hold it yet. ``RefRefused`` for a length that is not a pkt-line length."""
    position = 0
    while True:
        prefix = head[position : position + 4]
        if len(prefix) < 4:
            return None
        # Four hex digits exactly: int() alone would also take "0x1f", "+01f", " 1f" and "0_1f".
        if not _HEX4.fullmatch(prefix):
            raise RefRefused("pkt-length")
        length = int(prefix, 16)
        if length == _FLUSH:
            return position + 4
        if length < 5:
            raise RefRefused("pkt-length")  # 0001-0004 are not commands
        if position + length > len(head):
            return None
        position += length


async def check_receive_pack(
    body: AsyncIterator[bytes], run_id: str, *, max_command_bytes: int = MAX_COMMAND_BYTES
) -> AsyncIterator[bytes]:
    """Read the command list from ``body`` and refuse (``RefRefused``) unless it updates only the
    run's own branch and deletes nothing; then return the whole body, streamed.

    The returned iterator yields what was read to decide, then pulls the rest of ``body`` chunk by
    chunk; ``body`` is never read further than the decision needs before it returns."""
    head = bytearray()
    end: int | None = None
    async for chunk in body:
        head += chunk
        end = _command_list_end(bytes(head[:max_command_bytes]))
        if end is not None:
            break
        if len(head) >= max_command_bytes:
            raise RefRefused("command-list-size")
    if end is None:
        raise RefRefused("command-list-truncated")
    if end == len(_FLUSH_PKT) and bytes(head[:end]) == _FLUSH_PKT:
        # git's probe before a push larger than http.postBuffer: a body of exactly one flush
        # packet, no command, no pack. It updates nothing, so it is forwarded as is -- but only
        # when nothing at all follows it; a flush followed by anything is the empty command
        # list the kernel's rule refuses.
        rest = bytes(head[end:])
        async for chunk in body:
            rest += chunk
            if rest:
                break
        if not rest:
            return _once(_FLUSH_PKT)
        raise RefRefused("ref")
    try:
        allowed = receive_pack_commands_allowed(bytes(head[:end]), run_id)
    except ValueError:
        allowed = False  # a run id run_branch refuses names no branch a box may push
    if not allowed:
        raise RefRefused("ref")

    async def whole() -> AsyncIterator[bytes]:
        if head:
            yield bytes(head)
        async for chunk in body:
            yield chunk

    return whole()


async def _once(data: bytes) -> AsyncIterator[bytes]:
    yield data
