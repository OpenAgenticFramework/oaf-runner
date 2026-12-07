# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's mail routes: an HTTP face to the box, IMAP and SMTP upstream (contract M10 section 3
*Mail routes*, amended 2026-11-20, OpenAgenticFramework#382, ruling P4S-42; built for
OpenAgenticFramework#668).

The box sends one of four HTTP requests on ``/c/<connection_id>.mail_read`` or ``.mail_send``; the
broker is the only process that opens a mail connection or sees the mailbox password. Per request it
opens **one** session, verifies TLS against the runner's trust root for the host the connection
names, authenticates with the credential ``M03.credential_for_broker`` answered for this request,
issues exactly that request's commands, logs out and closes. Nothing is pooled and nothing stays
authenticated after the answer.

* **No command channel.** The box never sends IMAP or SMTP. The commands below are every command
  this module can issue; ``APPEND``, ``EXPUNGE``, ``COPY``, ``VRFY`` and the rest cannot be reached
  because no request builds them.
* **Literals, never quoted strings**, for the password, the user name, the mailbox and the search
  text: what goes on the wire is the raw bytes, so no escaped form of the secret exists and no
  text from the box can close a quote or start a second command.
* **TLS is never optional.** Implicit TLS on 993 and 465; on 587 the session is refused unless the
  server advertises ``STARTTLS`` and answers it ``220``, and the capabilities are read again over
  the encrypted channel. No credential is sent before the handshake completes, and a handshake or
  verification failure is never retried in plain text.
* **The fetched-message cap holds on bytes received.** A literal announced over the cap is refused
  before its first byte is read; the reader stops at the cap whatever was announced.
* **What is answered is the broker's own JSON** (or, for a fetch, the message's bytes), built from
  parsed values, never a server's text. Every answer has the mailbox password and its ``AUTH
  PLAIN`` form replaced by the kernel's ``REDACTED`` wherever they occur.

Answers, each JSON unless said otherwise:

* list -- 200 ``{"messages": [{uid, internal_date, size, flags, subject, from, to, cc, date,
  message_id, in_reply_to}]}``, newest first;
* fetch -- 200 ``message/rfc822``, the message's bytes; 404 ``{}`` when the mailbox has no such UID;
* seen -- 200 ``{"uid": n, "seen": true}``; 404 ``{}`` when there is no such UID;
* send -- 200 ``{"message_id": ..., "refused": [...]}``; 400 ``{"refused": [...]}`` when the
  server refused every recipient, 400 ``{}`` when it refused the message;
* a login the server refuses -- 401 ``{}`` (an ``api_key`` route's 401 is an ordinary answer;
  on SMTP only ``535``);
* an SMTP temporary failure (any 4xx: ``454`` at ``AUTH``, a recipient or ``DATA`` it cannot take
  now) -- 503 ``{}``, and a 4xx on any recipient sends nothing to anyone;
* a mailbox the server does not have -- 404 ``{}``.

A server that cannot be reached, fails TLS, drops the session, answers out of protocol or takes
longer than the session cap is ``MailUnreachable`` (502 ``broker.upstream_unreachable``).
"""

import asyncio
import base64
import collections
import heapq
import json
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from typing import Any

from oaf_kernel.contracts.m10_runner import (
    MAIL_IN_FLIGHT_PER_RUN,
    MAIL_MAX_FETCH_BYTES,
    MAIL_REQUESTS_PER_MINUTE,
    MailRoute,
)
from oaf_kernel.mail_routes import (
    MailListQuery,
    MailRequestInvalid,
    dot_stuff,
    imap_date,
    parse_list_query,
    parse_uid,
)
from oaf_kernel.redaction import REDACTED

__all__ = [
    "MailAnswer",
    "MailGate",
    "MailOpener",
    "MailPlan",
    "MailUnreachable",
    "plan_mail_request",
    "redact_answer",
    "run_imap",
    "run_smtp",
]

MailOpener = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]
#: The longest line of protocol the broker reads before a literal or the end of a response.
MAX_LINE_BYTES = 64 * 1024
#: The most a list answer's untagged responses may hold, literals included.
MAX_LIST_BYTES = 4 * 1024 * 1024
_LITERAL = re.compile(rb"\{(\d{1,10})\}\r\n$")
#: What a fetch's answer may hold beyond the message itself (its FETCH line, a status line).
FETCH_OVERHEAD_BYTES = 64 * 1024
#: The most untagged responses one command's answer may hold.
MAX_UNTAGGED = 10_000
#: The most digits a number from the server may have before it is a protocol error.
MAX_DIGITS = 12
_NOT_SEARCH = re.compile(rb"[^0-9 \r]")
#: The most a ``UID SEARCH`` answer may be: a million UIDs of up to 10 digits and a space each.
MAX_SEARCH_BYTES = 12 * 1024 * 1024
#: The deepest a parenthesised list from the server may nest (an envelope is three deep).
MAX_DEPTH = 16
_EHLO_NAME = b"oaf-broker"


class MailUnreachable(Exception):
    """502 ``broker.upstream_unreachable``; ``cause`` is a rule name, never a server's text."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


class MailTooLarge(Exception):
    """413 ``broker.mail_cap_exceeded``: the fetched message passed the cap."""


@dataclass(frozen=True)
class MailPlan:
    """Which of the four requests a box request is, with its values checked."""

    op: str  # "list" | "fetch" | "seen" | "send"
    mailbox: str | None = None
    uid: int | None = None
    query: MailListQuery | None = None


@dataclass(frozen=True)
class MailAnswer:
    status: int
    body: bytes
    content_type: str = "application/json"


def plan_mail_request(
    route: MailRoute, method: str, rest: str, pairs: list[tuple[str, str]]
) -> MailPlan:
    """The request's operation and values, for a request ``route.admits`` already admitted and
    whose mailbox is listed. ``MailRequestInvalid`` for a value outside its grammar."""
    segments = rest.split("/")
    if route.protocol == "smtp":
        return MailPlan(op="send")
    mailbox = segments[2]
    if len(segments) == 4:
        return MailPlan(op="list", mailbox=mailbox, query=parse_list_query(pairs))
    uid = parse_uid(segments[4])
    if pairs:
        raise MailRequestInvalid("no query on this request")
    return MailPlan(op="seen" if len(segments) == 6 else "fetch", mailbox=mailbox, uid=uid)


def _json(status: int, payload: dict[str, Any]) -> MailAnswer:
    return MailAnswer(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def redact_answer(answer: MailAnswer, forms: Sequence[str]) -> MailAnswer:
    """``answer`` with every form of the secret replaced by ``REDACTED``. A JSON answer is
    redacted in its decoded strings, so a form escaped by JSON (a quote, a backslash) is found as
    it was, not as its escape; a message is redacted in its bytes."""
    needles = sorted({f for f in forms if f}, key=len, reverse=True)
    if not needles:
        return answer
    if answer.content_type == "application/json":
        payload = json.loads(answer.body)
        return MailAnswer(
            answer.status,
            json.dumps(_redact_value(payload, needles), ensure_ascii=False).encode("utf-8"),
        )
    body = answer.body
    for needle in needles:
        body = body.replace(needle.encode("utf-8"), REDACTED.encode())
    return MailAnswer(answer.status, body, answer.content_type)


def _redact_value(value: Any, needles: list[str]) -> Any:
    if isinstance(value, str):
        for needle in needles:
            value = value.replace(needle, REDACTED)
        return value
    if isinstance(value, list):
        return [_redact_value(v, needles) for v in value]
    if isinstance(value, dict):
        return {k: _redact_value(v, needles) for k, v in value.items()}
    return value


class MailGate:
    """Section 3's two per-run limits on mail requests: at most ``MAIL_IN_FLIGHT_PER_RUN`` at once
    and ``MAIL_REQUESTS_PER_MINUTE`` in any 60 seconds; past either, 429 ``broker.rate_limited``.
    Kept per broker process, by (tenant, run)."""

    def __init__(
        self,
        in_flight: int = MAIL_IN_FLIGHT_PER_RUN,
        per_minute: int = MAIL_REQUESTS_PER_MINUTE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = in_flight
        self._per_minute = per_minute
        self._clock = clock
        self._busy: dict[tuple[str, str], int] = {}
        self._recent: dict[tuple[str, str], collections.deque[float]] = {}

    def enter(self, key: tuple[str, str]) -> bool:
        now = self._clock()
        recent = self._recent.setdefault(key, collections.deque())
        while recent and now - recent[0] >= 60.0:
            recent.popleft()
        if self._busy.get(key, 0) >= self._limit or len(recent) >= self._per_minute:
            return False
        recent.append(now)
        self._busy[key] = self._busy.get(key, 0) + 1
        return True

    def leave(self, key: tuple[str, str]) -> None:
        left = self._busy.get(key, 0) - 1
        if left > 0:
            self._busy[key] = left
        else:
            self._busy.pop(key, None)

    def forget(self, key: tuple[str, str]) -> None:
        self._busy.pop(key, None)
        self._recent.pop(key, None)


# ------------------------------------------------------------------ the session's stream


@dataclass
class _Stream:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    host: str
    context: ssl.SSLContext = field(repr=False)

    async def line(self) -> bytes:
        try:
            data = await self.reader.readuntil(b"\n")
        except asyncio.LimitOverrunError:
            raise MailUnreachable("line-too-long") from None
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
            raise MailUnreachable("dropped") from None
        if len(data) > MAX_LINE_BYTES:
            raise MailUnreachable("line-too-long")
        return data

    async def exactly(self, size: int) -> bytes:
        try:
            return await self.reader.readexactly(size)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError):
            raise MailUnreachable("dropped") from None

    async def send(self, data: bytes) -> None:
        try:
            self.writer.write(data)
            await self.writer.drain()
        except (ConnectionError, ssl.SSLError, OSError):
            raise MailUnreachable("dropped") from None

    async def some(self) -> bytes:
        """What has arrived, up to 64 KiB, however it is split into lines."""
        try:
            data = await self.reader.read(65536)
        except (ConnectionError, ssl.SSLError, OSError):
            raise MailUnreachable("dropped") from None
        if not data:
            raise MailUnreachable("dropped")
        return data

    def pending(self) -> bool:
        """Whether the reader holds bytes not yet consumed."""
        return bool(getattr(self.reader, "_buffer", b""))

    async def tls(self) -> None:
        """The TLS handshake on this connection, verified for ``host`` (the connection's name,
        never the resolved address). Nothing is sent before it completes."""
        try:
            await self.writer.start_tls(self.context, server_hostname=self.host)
        except (ssl.SSLError, ConnectionError, OSError):
            raise MailUnreachable("tls") from None

    async def close(self) -> None:
        self.writer.close()
        try:
            await asyncio.wait_for(self.writer.wait_closed(), timeout=2.0)
        except (TimeoutError, ConnectionError, ssl.SSLError, OSError):
            pass


async def _open(
    opener: MailOpener, addresses: Sequence[str], port: int, host: str, context: ssl.SSLContext
) -> _Stream:
    last = "connect"
    for address in addresses:
        try:
            reader, writer = await opener(address, port)
        except (ConnectionError, OSError):
            continue
        return _Stream(reader, writer, host, context)
    raise MailUnreachable(last)


# ------------------------------------------------------------------ IMAP


def _literal(data: bytes) -> bytes:
    return b"{%d}\r\n" % len(data)


class _Imap:
    """One IMAP session's tagged commands. Literals are synchronising: each waits for the
    server's ``+`` before its bytes are sent."""

    def __init__(self, stream: _Stream) -> None:
        self.s = stream
        self.n = 0

    async def greeting(self) -> None:
        line = await self.s.line()
        if not line.startswith(b"* OK"):
            raise MailUnreachable("greeting")

    async def command(
        self, parts: "Sequence[bytes | _Lit]", *, budget: int = MAX_LIST_BYTES, literal_cap: int = 0
    ) -> tuple[bytes, list[bytes]]:
        """Send ``parts`` (atoms as ``bytes``, literals as ``_Lit``) and read to the tagged
        answer: (status, untagged responses with their literals inline). ``literal_cap`` > 0
        caps any one literal the server sends."""
        tag, early = await self._send_command(parts)
        if early is not None:
            return early, []
        if literal_cap:
            # One message, and the few lines around it: the answer's whole size is bounded too,
            # so a server cannot send literal after literal each under the cap.
            budget = literal_cap + FETCH_OVERHEAD_BYTES
        untagged: list[bytes] = []
        used = 0

        def spend(size: int) -> None:
            nonlocal used
            used += size
            if used > budget:
                raise MailTooLarge if literal_cap else MailUnreachable("answer-too-large")

        while True:
            response = await self.s.line()
            if response.startswith(tag + b" "):
                status = response[len(tag) + 1 :].split(b" ", 1)[0].upper()
                return status, untagged
            if len(untagged) >= MAX_UNTAGGED:
                raise MailUnreachable("answer-too-long")
            spend(len(response))
            buffer = bytearray(response)
            tail = response  # only the line just read can announce a literal
            while (match := _LITERAL.search(tail)) is not None:
                size = int(match.group(1))
                if literal_cap and size > literal_cap:
                    raise MailTooLarge
                spend(size)
                buffer += await self.s.exactly(size)
                tail = await self.s.line()
                spend(len(tail))
                buffer += tail
            untagged.append(bytes(buffer))

    async def _send_command(self, parts: "Sequence[bytes | _Lit]") -> tuple[bytes, bytes | None]:
        """Send one tagged command; ``(tag, status)`` when the server answered it before taking a
        literal (a ``NO`` to a ``LOGIN`` it refuses outright: its answer, not a broken session),
        else ``(tag, None)``."""
        self.n += 1
        tag = b"A%d" % self.n
        line = tag
        for part in parts:
            if isinstance(part, _Lit):
                await self.s.send(line + b" " + _literal(part.data))
                cont = await self.s.line()
                if cont.startswith(tag + b" "):
                    return tag, cont[len(tag) + 1 :].split(b" ", 1)[0].upper()
                if not cont.startswith(b"+"):
                    raise MailUnreachable("literal-refused")
                line = part.data
            else:
                line += b" " + part
        await self.s.send(line + b"\r\n")
        return tag, None

    async def search(self, parts: "Sequence[bytes | _Lit]", keep: int) -> tuple[bytes, list[int]]:
        """``UID SEARCH``, read as a stream (#668 review round 2): a big mailbox answers one
        ``* SEARCH`` line of many megabytes, so it is never held as a line. Its UIDs are parsed
        as they arrive and only the newest ``keep`` are kept; the whole answer is bounded by
        ``MAX_SEARCH_BYTES``. Returns (status, the newest ``keep`` UIDs, newest first)."""
        tag, early = await self._send_command(parts)
        if early is not None:
            return early, []
        newest: list[int] = []  # a min-heap of the largest ``keep``
        seen = 0
        buffer = b""
        in_search = False
        digits = b""

        def take(number: bytes) -> None:
            if len(number) > MAX_DIGITS:
                raise MailUnreachable("search-number")
            uid = int(number)
            if len(newest) < keep:
                heapq.heappush(newest, uid)
            elif uid > newest[0]:
                heapq.heapreplace(newest, uid)

        while True:
            if not buffer:
                chunk = await self.s.some()
                seen += len(chunk)
                if seen > MAX_SEARCH_BYTES:
                    raise MailUnreachable("answer-too-large")
                buffer = chunk
            if in_search:
                end = buffer.find(b"\n")
                part, buffer = (buffer, b"") if end < 0 else (buffer[:end], buffer[end + 1 :])
                data = digits + part
                digits = b""
                if end < 0:
                    # The chunk may end inside a number: carry its digits to the next one.
                    cut = len(data.rstrip(b"0123456789"))
                    data, digits = data[:cut], data[cut:]
                    if len(digits) > MAX_DIGITS:
                        raise MailUnreachable("search-number")
                if _NOT_SEARCH.search(data):
                    raise MailUnreachable("search-answer")
                for number in data.split():
                    take(number)
                if end >= 0:
                    in_search = False
                continue
            end = buffer.find(b"\n")
            if end < 0:
                if len(buffer) >= 9 and buffer[:9].upper() == b"* SEARCH ":
                    in_search, buffer = True, buffer[9:]
                    continue
                if len(buffer) > MAX_LINE_BYTES:
                    raise MailUnreachable("line-too-long")
                chunk = await self.s.some()
                seen += len(chunk)
                if seen > MAX_SEARCH_BYTES:
                    raise MailUnreachable("answer-too-large")
                buffer += chunk
                continue
            line, buffer = buffer[: end + 1], buffer[end + 1 :]
            if line.startswith(tag + b" "):
                if buffer:
                    raise MailUnreachable("trailing-answer")
                return line[len(tag) + 1 :].split(b" ", 1)[0].upper(), sorted(newest, reverse=True)
            upper = line.upper()
            if upper.startswith(b"* SEARCH"):
                in_search, buffer = True, line[8:] + buffer
            elif _LITERAL.search(line):
                raise MailUnreachable("search-answer")
            # any other untagged answer (EXISTS, a flag update) says nothing about the search

    async def login(self, username: str, password: str) -> bool:
        status, _ = await self.command(
            [b"LOGIN", _lit(username.encode("utf-8")), _lit(password.encode("utf-8"))]
        )
        return status == b"OK"

    async def logout(self) -> None:
        try:
            await asyncio.wait_for(self.command([b"LOGOUT"]), timeout=2.0)
        except (MailUnreachable, TimeoutError):
            pass


@dataclass(frozen=True)
class _Lit:
    data: bytes


def _lit(data: bytes) -> "_Lit":
    return _Lit(data)


async def run_imap(
    plan: MailPlan,
    route: MailRoute,
    username: str,
    password: str,
    *,
    opener: MailOpener,
    addresses: Sequence[str],
    context: ssl.SSLContext,
    max_fetch_bytes: int = MAIL_MAX_FETCH_BYTES,
) -> MailAnswer:
    """One ``mail_read`` request, one session: ``LOGIN``, then the plan's commands, ``LOGOUT``."""
    stream = await _open(opener, addresses, route.port, route.host, context)
    try:
        await stream.tls()  # implicit TLS on 993: the only pair a mail_read route admits
        imap = _Imap(stream)
        await imap.greeting()
        if not await imap.login(username, password):
            return _json(401, {})
        try:
            assert plan.mailbox is not None
            mailbox = _lit(plan.mailbox.encode("ascii"))
            verb = b"SELECT" if plan.op == "seen" else b"EXAMINE"
            status, _ = await imap.command([verb, mailbox])
            if status != b"OK":
                return _json(404, {})
            if plan.op == "list":
                assert plan.query is not None
                return await _list(imap, plan.query)
            assert plan.uid is not None
            if plan.op == "seen":
                return await _seen(imap, plan.uid)
            return await _fetch(imap, plan.uid, max_fetch_bytes)
        finally:
            await imap.logout()
    finally:
        await stream.close()


async def _list(imap: _Imap, query: MailListQuery) -> MailAnswer:
    criteria: list[bytes | _Lit] = [b"UID", b"SEARCH"]
    text = query.query
    if text is not None and not text.isascii():
        criteria += [b"CHARSET", b"UTF-8"]
    if query.since is not None:
        criteria += [b"SINCE", imap_date(query.since).encode("ascii")]
    if query.unseen:
        criteria.append(b"UNSEEN")
    if query.message_id is not None:
        criteria += [b"HEADER", b"Message-ID", _lit(query.message_id.encode("ascii"))]
    if text is not None:
        encoded = text.encode("utf-8")
        criteria += [b"OR", b"SUBJECT", _lit(encoded), b"FROM", _lit(encoded)]
    if len(criteria) == 2:
        criteria.append(b"ALL")
    status, newest = await imap.search(criteria, query.limit)
    if status != b"OK":
        raise MailUnreachable("search")
    if not newest:
        return _json(200, {"messages": []})
    wanted = b",".join(b"%d" % u for u in newest)
    status, untagged = await imap.command(
        [b"UID", b"FETCH", wanted, b"(UID INTERNALDATE RFC822.SIZE ENVELOPE FLAGS)"]
    )
    if status != b"OK":
        raise MailUnreachable("fetch")
    found: dict[int, dict[str, Any]] = {}
    for response in untagged:
        summary = _summary(response)
        if summary is not None and summary["uid"] in newest:
            found[summary["uid"]] = summary
    return _json(200, {"messages": [found[u] for u in newest if u in found]})


async def _fetch(imap: _Imap, uid: int, cap: int) -> MailAnswer:
    status, untagged = await imap.command([b"UID", b"FETCH", b"%d" % uid, b"(RFC822.SIZE)"])
    if status != b"OK":
        raise MailUnreachable("fetch")
    size = None
    for response in untagged:
        items = _fetch_items(response)
        if items is not None and _number(items.get("UID")) == uid:
            size = _number(items.get("RFC822.SIZE"))
    if size is None:
        return _json(404, {})
    if size > cap:
        raise MailTooLarge  # refused here: no body is fetched
    status, untagged = await imap.command(
        [b"UID", b"FETCH", b"%d" % uid, b"(BODY.PEEK[])"], literal_cap=cap
    )
    if status != b"OK":
        raise MailUnreachable("fetch")
    for response in untagged:
        items = _fetch_items(response)
        if items is None or _number(items.get("UID")) != uid:
            continue
        body = items.get("BODY[]")
        if isinstance(body, bytes):
            return MailAnswer(200, body, "message/rfc822")
    return _json(404, {})


async def _seen(imap: _Imap, uid: int) -> MailAnswer:
    status, untagged = await imap.command([b"UID", b"STORE", b"%d" % uid, b"+FLAGS", b"(\\Seen)"])
    if status != b"OK":
        raise MailUnreachable("store")
    # Only a FETCH for this UID is the answer: a server may send unsolicited flag updates for
    # other messages in the same response, and none of them proves this one was stored.
    if not any(
        (items := _fetch_items(r)) is not None
        and _number(items.get("UID")) == uid
        and isinstance(items.get("FLAGS"), list)
        and any(isinstance(f, bytes) and f.lower() == b"\\seen" for f in items["FLAGS"])
        for r in untagged
    ):
        # Only this UID's FETCH showing ``\Seen`` is proof: an unsolicited update for another
        # message, or this one's flags without ``\Seen``, is not.
        return _json(404, {})
    return _json(200, {"uid": uid, "seen": True})


# --- parsing a FETCH response: atoms, quoted strings, literals, NIL and lists


def _number(value: Any) -> int | None:
    """A number the server sent, or ``None``: digits only, at most ``MAX_DIGITS`` of them."""
    if isinstance(value, bytes) and value.isdigit() and len(value) <= MAX_DIGITS:
        return int(value)
    return None


def _parse(buffer: bytes, position: int, depth: int = 0) -> tuple[Any, int]:
    """One value of an IMAP response at ``position``: ``bytes`` for an atom, string or literal,
    ``None`` for ``NIL``, a list for a parenthesised list (at most ``MAX_DEPTH`` deep)."""
    if depth > MAX_DEPTH:
        raise ValueError("nested too deep")
    while position < len(buffer) and buffer[position : position + 1] == b" ":
        position += 1
    head = buffer[position : position + 1]
    if head == b"(":
        items: list[Any] = []
        position += 1
        while True:
            while buffer[position : position + 1] == b" ":
                position += 1
            if buffer[position : position + 1] == b")":
                return items, position + 1
            if position >= len(buffer):
                raise ValueError("unterminated list")
            item, position = _parse(buffer, position, depth + 1)
            items.append(item)
    if head == b'"':
        out = bytearray()
        position += 1
        while position < len(buffer):
            char = buffer[position : position + 1]
            if char == b"\\":
                out += buffer[position + 1 : position + 2]
                position += 2
                continue
            if char == b'"':
                return bytes(out), position + 1
            out += char
            position += 1
        raise ValueError("unterminated string")
    if head == b"{":
        end = buffer.index(b"}", position)
        size = int(buffer[position + 1 : end])
        start = end + 3  # "}\r\n"
        return buffer[start : start + size], start + size
    end = position
    while end < len(buffer) and buffer[end : end + 1] not in (b" ", b")", b"(", b"\r", b"\n"):
        if buffer[end : end + 1] == b"[":  # BODY[] keeps its brackets in one atom
            end = buffer.index(b"]", end)
        end += 1
    atom = buffer[position:end]
    if not atom:
        raise ValueError("empty atom")
    return (None if atom.upper() == b"NIL" else atom), end


def _fetch_items(response: bytes) -> dict[str, Any] | None:
    """A ``* <n> FETCH (...)`` response's items by upper-case name; ``None`` for anything else."""
    match = re.match(rb"\* \d+ FETCH ", response, re.IGNORECASE)
    if match is None:
        return None
    try:
        values, _ = _parse(response, match.end())
    except (ValueError, IndexError, RecursionError):
        return None
    if not isinstance(values, list) or len(values) % 2:
        return None
    items: dict[str, Any] = {}
    for name, value in zip(values[0::2], values[1::2], strict=True):
        if isinstance(name, bytes):
            items[name.decode("ascii", "replace").upper()] = value
    return items


def _text(value: Any) -> str:
    if not isinstance(value, bytes):
        return ""
    raw = value.decode("utf-8", "replace")
    try:
        return str(make_header(decode_header(raw)))
    except Exception:  # a malformed encoded-word from anyone who can mail the account
        return raw


def _addresses(value: Any) -> list[str]:
    out: list[str] = []
    if not isinstance(value, list):
        return out
    for entry in value:
        if not isinstance(entry, list) or len(entry) != 4:
            continue
        name, _, mailbox, host = entry
        if not isinstance(mailbox, bytes) or not isinstance(host, bytes):
            continue
        address = f"{_text(mailbox)}@{_text(host)}"
        display = _text(name)
        out.append(f"{display} <{address}>" if display else address)
    return out


def _summary(response: bytes) -> dict[str, Any] | None:
    items = _fetch_items(response)
    if items is None:
        return None
    uid = _number(items.get("UID"))
    if uid is None:
        return None
    envelope = items.get("ENVELOPE")
    if not isinstance(envelope, list) or len(envelope) < 10:
        envelope = [None] * 10
    flags = items.get("FLAGS")
    return {
        "uid": uid,
        "internal_date": _text(items.get("INTERNALDATE")),
        "size": _number(items.get("RFC822.SIZE")),
        "flags": [_text(f) for f in flags] if isinstance(flags, list) else [],
        "date": _text(envelope[0]),
        "subject": _text(envelope[1]),
        "from": _addresses(envelope[2]),
        "to": _addresses(envelope[5]),
        "cc": _addresses(envelope[6]),
        "in_reply_to": _text(envelope[8]),
        "message_id": _text(envelope[9]),
    }


# ------------------------------------------------------------------ SMTP


class _Smtp:
    def __init__(self, stream: _Stream) -> None:
        self.s = stream

    async def reply(self) -> tuple[int, list[bytes]]:
        lines: list[bytes] = []
        while True:
            line = await self.s.line()
            if len(line) < 4 or not line[:3].isdigit():
                raise MailUnreachable("smtp-reply")
            lines.append(line[4:].rstrip(b"\r\n"))
            if line[3:4] != b"-":
                return int(line[:3]), lines
            if len(lines) > 100:
                raise MailUnreachable("smtp-reply")

    async def command(self, line: bytes) -> tuple[int, list[bytes]]:
        await self.s.send(line + b"\r\n")
        return await self.reply()

    async def ehlo(self) -> set[bytes]:
        code, lines = await self.command(b"EHLO " + _EHLO_NAME)
        if code != 250:
            raise MailUnreachable("ehlo")
        return {line.split(b" ", 1)[0].upper() for line in lines[1:]}


async def run_smtp(
    route: MailRoute,
    username: str,
    password: str,
    sender: str,
    recipients: Sequence[str],
    message: bytes,
    message_id: str,
    *,
    opener: MailOpener,
    addresses: Sequence[str],
    context: ssl.SSLContext,
) -> MailAnswer:
    """One ``mail_send`` request, one session: ``EHLO``, ``STARTTLS`` on 587, ``AUTH PLAIN``,
    ``MAIL FROM``, ``RCPT TO`` per recipient, ``DATA``, ``QUIT``."""
    stream = await _open(opener, addresses, route.port, route.host, context)
    try:
        if route.tls == "implicit":
            await stream.tls()
        smtp = _Smtp(stream)
        code, _ = await smtp.reply()
        if code != 220:
            raise MailUnreachable("greeting")
        capabilities = await smtp.ehlo()
        if route.tls == "starttls":
            if b"STARTTLS" not in capabilities:
                raise MailUnreachable("starttls-missing")
            code, _ = await smtp.command(b"STARTTLS")
            if code != 220:
                raise MailUnreachable("starttls-refused")
            if stream.pending():
                # Bytes after the 220, before the handshake: anything there came in plain text
                # and would be read as if it came over TLS. Refused, never carried across.
                raise MailUnreachable("starttls-pipelined")
            await stream.tls()
            capabilities = await smtp.ehlo()  # read again, over the encrypted channel
        plain = base64.b64encode(f"\0{username}\0{password}".encode()).decode("ascii")
        code, _ = await smtp.command(b"AUTH PLAIN " + plain.encode("ascii"))
        if code != 235:
            # Only a refused credential (535) is the login's answer; a temporary failure (454
            # and every 4xx) is the server's, and any other refusal is of the request.
            return _json(401 if code == 535 else _refused_status(code), {})
        code, _ = await smtp.command(b"MAIL FROM:<" + sender.encode("ascii") + b">")
        if code != 250:
            return _json(_refused_status(code), {})
        refused: list[str] = []
        for recipient in recipients:
            code, _ = await smtp.command(b"RCPT TO:<" + recipient.encode("ascii") + b">")
            if 400 <= code < 500:
                # A recipient the server cannot take now: nothing is sent to anyone, so a retry
                # of the whole send delivers once.
                return _json(TEMPORARY_STATUS, {})
            if code not in (250, 251):
                refused.append(recipient)
        if len(refused) == len(recipients):
            return _json(400, {"refused": refused})
        code, _ = await smtp.command(b"DATA")
        if code != 354:
            return _json(_refused_status(code), {})
        await stream.send(dot_stuff(message))
        code, _ = await smtp.reply()
        if code != 250:
            return _json(_refused_status(code), {})
        try:
            await asyncio.wait_for(smtp.command(b"QUIT"), timeout=2.0)
        except (MailUnreachable, TimeoutError):
            pass
        return _json(200, {"message_id": message_id, "refused": refused})
    finally:
        await stream.close()


#: What a mail server's temporary failure is answered with (an SMTP 4xx): the service is
#: unavailable for now, and the request may be tried again.
TEMPORARY_STATUS = 503


def _refused_status(code: int) -> int:
    """An SMTP reply that is not the expected one: 503 when temporary (4xx), else 400."""
    return TEMPORARY_STATUS if 400 <= code < 500 else 400


async def default_opener(
    address: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """A plain TCP connection to the checked address; TLS is started on it by the session."""
    return await asyncio.wait_for(
        asyncio.open_connection(address, port, limit=MAX_LINE_BYTES + 16), timeout=10.0
    )
