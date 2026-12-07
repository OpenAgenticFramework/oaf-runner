# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A real IMAP and SMTP server over TLS for the broker's mail-route tests (#668).

Three listeners on ``127.0.0.1``: IMAP with implicit TLS (stands in for 993), SMTP with implicit TLS
(465) and SMTP that starts plain and offers ``STARTTLS`` (587). Each serves the part of its protocol
the broker issues, parses synchronising literals the way RFC 3501 says, and keeps what it saw:

* ``logins`` -- (protocol, user name, password) as the server received them, so a test can prove the
  login happened at the server with the planted password;
* ``commands`` -- every command verb in order (the login's arguments are not kept there);
* ``plaintext`` -- every byte a STARTTLS listener read before its handshake, so a test can prove no
  credential crossed in the clear;
* ``delivered`` -- (MAIL FROM, RCPT TO list, DATA as received, dot-stuffing undone).

Knobs for the negative controls: ``offer_starttls`` false (a 587 server that never offers it),
``lie_size`` (report a small ``RFC822.SIZE`` and stream the real message anyway), and
``refuse_recipients``.
"""

import base64
import datetime
import re
import socket
import ssl
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

USERNAME = "agent@example.test"
#: A planted password with a quote and a backslash in it: never a credential.
PASSWORD = 'planted-"mail"\\pass-6f1c'


@dataclass
class Message:
    uid: int
    raw: bytes
    flags: set[str] = field(default_factory=set)
    internal_date: str = "02-Dec-2026 10:00:00 +0000"


@dataclass
class MailServer:
    mailboxes: dict[str, list[Message]] = field(default_factory=lambda: {"INBOX": [], "Sent": []})
    logins: list[tuple[str, str, str]] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    plaintext: bytearray = field(default_factory=bytearray)
    delivered: list[tuple[str, list[str], bytes]] = field(default_factory=list)
    refuse_recipients: set[str] = field(default_factory=set)
    offer_starttls: bool = True
    lie_size: int | None = None
    #: Answer a body fetch with this many literal-bearing FETCH responses instead of one.
    flood_literals: int = 0
    #: Refuse LOGIN with a tagged NO before taking its first literal.
    refuse_login_early: bool = False
    #: Answer a STORE with an unsolicited FETCH for another message only.
    unsolicited_store: bool = False
    #: Answer a STORE for the asked UID with its flags but without ``\Seen``.
    store_without_seen: bool = False
    #: SMTP replies to force: at ``AUTH``, at ``RCPT`` for these addresses, and after ``DATA``.
    auth_reply: bytes | None = None
    rcpt_reply: dict[str, bytes] = field(default_factory=dict)
    data_reply: bytes | None = None
    #: Send a forged reply right after STARTTLS's 220, in plain text.
    pipeline_after_starttls: bool = False
    ports: dict[str, int] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, mailbox: str, raw: bytes, flags: set[str] | None = None) -> int:
        box = self.mailboxes.setdefault(mailbox, [])
        uid = (box[-1].uid if box else 0) + 1
        box.append(Message(uid, raw, set(flags or ())))
        return uid

    def received(self) -> bytes:
        """Every byte each session read, decrypted: what reached the server side at all."""
        return bytes(self.raw_in)

    raw_in: bytearray = field(default_factory=bytearray)


class _IO:
    def __init__(self, server: MailServer, conn: socket.socket) -> None:
        self.server = server
        self.conn = conn
        self.buffer = b""
        self.tls = isinstance(conn, ssl.SSLSocket)

    def _more(self) -> bool:
        chunk = self.conn.recv(65536)
        if not chunk:
            return False
        with self.server.lock:
            self.server.raw_in += chunk
            if not self.tls:
                self.server.plaintext += chunk
        self.buffer += chunk
        return True

    def line(self) -> bytes | None:
        while b"\r\n" not in self.buffer:
            if not self._more():
                return None
        line, _, self.buffer = self.buffer.partition(b"\r\n")
        return line

    def exactly(self, size: int) -> bytes | None:
        while len(self.buffer) < size:
            if not self._more():
                return None
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def send(self, data: bytes) -> None:
        self.conn.sendall(data)


# ------------------------------------------------------------------ IMAP


def _imap_command(
    io: _IO, server: "MailServer | None" = None
) -> list[bytes | tuple[str, bytes]] | None:
    """One command as tokens: atoms and quoted strings as ``bytes``, literals as ``("lit", data)``,
    a parenthesised group as one atom."""
    tokens: list[bytes | tuple[str, bytes]] = []
    while True:
        line = io.line()
        if line is None:
            return None
        literal = re.search(rb"\{(\d+)\}$", line)
        head = line[: literal.start()] if literal else line
        for match in re.finditer(rb'"((?:[^"\\]|\\.)*)"|(\([^)]*\))|(\S+)', head):
            tokens.append(match.group(1) or match.group(2) or match.group(3) or b"")
        if not literal:
            return tokens
        if server is not None and server.refuse_login_early and len(tokens) >= 2:
            if _value(tokens[1]).upper() == b"LOGIN":
                io.send(_value(tokens[0]) + b" NO [AUTHENTICATIONFAILED] refused\r\n")
                with server.lock:
                    server.commands.append("LOGIN")
                return []
        io.send(b"+ go ahead\r\n")
        data = io.exactly(int(literal.group(1)))
        if data is None:
            return None
        tokens.append(("lit", data))


def _value(token: bytes | tuple[str, bytes]) -> bytes:
    return token[1] if isinstance(token, tuple) else token


def _quote(value: bytes) -> bytes:
    return b'"' + value.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'


def _header(raw: bytes, name: str) -> bytes:
    head = raw.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n"):
        key, _, value = line.partition(b":")
        if key.strip().lower() == name.lower().encode():
            return value.strip()
    return b""


def _address_list(value: bytes) -> bytes:
    if not value:
        return b"NIL"
    out = []
    for address in value.split(b","):
        address = address.strip().strip(b"<>")
        local, _, host = address.partition(b"@")
        out.append(b"(NIL NIL " + _quote(local) + b" " + _quote(host) + b")")
    return b"(" + b"".join(out) + b")"


def _envelope(raw: bytes) -> bytes:
    def nstring(name: str) -> bytes:
        value = _header(raw, name)
        return _quote(value) if value else b"NIL"

    return b"(%s)" % b" ".join(
        [
            nstring("Date"),
            nstring("Subject"),
            _address_list(_header(raw, "From")),
            _address_list(_header(raw, "From")),
            _address_list(_header(raw, "From")),
            _address_list(_header(raw, "To")),
            _address_list(_header(raw, "Cc")),
            b"NIL",
            nstring("In-Reply-To"),
            nstring("Message-ID"),
        ]
    )


def _imap_session(server: MailServer, io: _IO) -> None:
    io.send(b"* OK fake IMAP ready\r\n")
    authed = False
    selected: str | None = None
    read_only = True
    while (tokens := _imap_command(io, server)) is not None:
        if len(tokens) < 2:
            continue
        tag, verb = _value(tokens[0]), _value(tokens[1]).upper().decode()
        args = tokens[2:]
        with server.lock:
            server.commands.append(verb if verb != "UID" else "UID " + _value(args[0]).decode())
        if verb == "LOGIN":
            user, password = (_value(a).decode() for a in args[:2])
            with server.lock:
                server.logins.append(("imap", user, password))
            if (user, password) == (USERNAME, PASSWORD):
                authed = True
                io.send(tag + b" OK logged in\r\n")
            else:
                io.send(tag + b" NO [AUTHENTICATIONFAILED] " + user.encode() + b" refused\r\n")
        elif verb == "LOGOUT":
            io.send(b"* BYE\r\n" + tag + b" OK bye\r\n")
            return
        elif not authed:
            io.send(tag + b" NO log in first\r\n")
        elif verb in ("SELECT", "EXAMINE"):
            name = _value(args[0]).decode()
            if name not in server.mailboxes:
                io.send(tag + b" NO no such mailbox\r\n")
                continue
            selected, read_only = name, verb == "EXAMINE"
            io.send(b"* %d EXISTS\r\n" % len(server.mailboxes[name]) + tag + b" OK selected\r\n")
        elif verb == "UID" and selected is not None:
            _uid(server, io, tag, server.mailboxes[selected], args, read_only)
        else:
            io.send(tag + b" BAD unknown command\r\n")


def _uid(
    server: MailServer,
    io: _IO,
    tag: bytes,
    box: list[Message],
    args: list[bytes | tuple[str, bytes]],
    read_only: bool,
) -> None:
    verb = _value(args[0]).upper()
    rest = args[1:]
    if verb == b"SEARCH":
        values = [_value(a) for a in rest]
        found = list(box)
        if values[:2] == [b"CHARSET", b"UTF-8"]:
            values = values[2:]
        if values[:1] == [b"SINCE"]:
            values = values[2:]
        if values[:1] == [b"UNSEEN"]:
            found = [m for m in found if "\\Seen" not in m.flags]
            values = values[1:]
        if values[:2] == [b"HEADER", b"Message-ID"]:
            found = [m for m in found if _header(m.raw, "Message-ID") == values[2]]
            values = values[3:]
        if values[:2] == [b"OR", b"SUBJECT"]:
            text = values[2].decode("utf-8")
            found = [
                m
                for m in found
                if text in _header(m.raw, "Subject").decode("utf-8", "replace")
                or text in _header(m.raw, "From").decode("utf-8", "replace")
            ]
        io.send(b"* SEARCH " + b" ".join(b"%d" % m.uid for m in found) + b"\r\n")
        io.send(tag + b" OK done\r\n")
    elif verb == b"FETCH":
        wanted = {int(u) for u in _value(rest[0]).split(b",")}
        items = _value(rest[1]).upper()
        for n, message in enumerate(box, start=1):
            if message.uid not in wanted:
                continue
            if b"BODY.PEEK[]" in items and server.flood_literals:
                chunk = b"x" * 1000
                for _ in range(server.flood_literals):
                    io.send(b"* %d FETCH (UID %d BODY[] {%d}\r\n" % (n, message.uid, len(chunk)))
                    io.send(chunk + b")\r\n")
            elif b"BODY.PEEK[]" in items:
                raw = message.raw
                io.send(b"* %d FETCH (UID %d BODY[] {%d}\r\n" % (n, message.uid, len(raw)))
                io.send(raw + b")\r\n")
            elif items == b"(RFC822.SIZE)":
                size = server.lie_size if server.lie_size is not None else len(message.raw)
                io.send(b"* %d FETCH (UID %d RFC822.SIZE %d)\r\n" % (n, message.uid, size))
            else:
                flags = b" ".join(f.encode() for f in sorted(message.flags))
                io.send(
                    b"* %d FETCH (UID %d INTERNALDATE %s RFC822.SIZE %d ENVELOPE %s FLAGS (%s))\r\n"
                    % (
                        n,
                        message.uid,
                        _quote(message.internal_date.encode()),
                        len(message.raw),
                        _envelope(message.raw),
                        flags,
                    )
                )
        io.send(tag + b" OK fetched\r\n")
    elif verb == b"STORE":
        if read_only:
            io.send(tag + b" NO read-only\r\n")
            return
        uid = int(_value(rest[0]))
        for n, message in enumerate(box, start=1):
            if server.unsolicited_store and message.uid != uid:
                io.send(b"* %d FETCH (UID %d FLAGS (\\Flagged))\r\n" % (n, message.uid))
            elif message.uid == uid and server.store_without_seen:
                io.send(b"* %d FETCH (UID %d FLAGS (\\Flagged))\r\n" % (n, uid))
            elif (
                message.uid == uid and _value(rest[1]) == b"+FLAGS" and not server.unsolicited_store
            ):
                message.flags.add(_value(rest[2]).strip(b"()").decode())
                io.send(b"* %d FETCH (UID %d FLAGS (\\Seen))\r\n" % (n, uid))
        io.send(tag + b" OK stored\r\n")
    else:
        io.send(tag + b" BAD unknown UID command\r\n")


# ------------------------------------------------------------------ SMTP


def _smtp_session(server: MailServer, io: _IO, context: ssl.SSLContext | None) -> None:
    io.send(b"220 localhost fake ESMTP\r\n")
    authed = False
    sender = ""
    recipients: list[str] = []
    while (line := io.line()) is not None:
        verb = line.split(b" ", 1)[0].upper()
        with server.lock:
            server.commands.append(verb.decode())
        if verb == b"EHLO":
            offers = b"250-STARTTLS\r\n" if context is not None and server.offer_starttls else b""
            io.send(b"250-localhost\r\n" + offers + b"250-AUTH PLAIN\r\n250 8BITMIME\r\n")
        elif verb == b"STARTTLS" and context is not None:
            io.send(
                b"220 go ahead\r\n"
                + (b"250 forged\r\n235 forged\r\n" if server.pipeline_after_starttls else b"")
            )
            io.conn = context.wrap_socket(io.conn, server_side=True)
            io.tls = True
            io.buffer = b""
            context = None
        elif verb == b"AUTH":
            raw = base64.b64decode(line.split()[2])
            _, user, password = raw.split(b"\x00")
            with server.lock:
                server.logins.append(("smtp", user.decode(), password.decode()))
            authed = (user.decode(), password.decode()) == (USERNAME, PASSWORD)
            if server.auth_reply is not None:
                authed = False
                io.send(server.auth_reply + b"\r\n")
            else:
                io.send(b"235 ok\r\n" if authed else b"535 5.7.8 bad credentials\r\n")
        elif verb == b"MAIL":
            sender = line.decode().split(":", 1)[1].strip().strip("<>")
            io.send(b"250 ok\r\n" if authed else b"530 auth first\r\n")
        elif verb == b"RCPT":
            to = line.decode().split(":", 1)[1].strip().strip("<>")
            if to in server.rcpt_reply:
                io.send(server.rcpt_reply[to] + b"\r\n")
            elif to in server.refuse_recipients:
                io.send(b"550 no such user\r\n")
            else:
                recipients.append(to)
                io.send(b"250 ok\r\n")
        elif verb == b"DATA":
            io.send(b"354 go\r\n")
            data = b""
            while (part := io.line()) is not None and part != b".":
                data += (part[1:] if part.startswith(b".") else part) + b"\r\n"
            if server.data_reply is not None:
                recipients = []
                io.send(server.data_reply + b"\r\n")
                continue
            with server.lock:
                server.delivered.append((sender, list(recipients), data))
            recipients = []
            io.send(b"250 queued\r\n")
        elif verb == b"QUIT":
            io.send(b"221 bye\r\n")
            return
        else:
            io.send(b"502 not implemented\r\n")


# ------------------------------------------------------------------ serving


def _serve(listener: socket.socket, run: Callable[[socket.socket], None]) -> None:
    while True:
        try:
            raw, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=run, args=(raw,), daemon=True).start()


@contextmanager
def serving(context: ssl.SSLContext) -> Iterator[MailServer]:
    """The three listeners; ``ports`` maps ``imap``, ``smtps`` and ``submission`` to each."""
    server = MailServer()

    def implicit(handle: Callable[[MailServer, _IO], None]) -> Callable[[socket.socket], None]:
        def run(raw: socket.socket) -> None:
            try:
                with context.wrap_socket(raw, server_side=True) as conn:
                    conn.settimeout(10)
                    handle(server, _IO(server, conn))
            except (OSError, ssl.SSLError):
                pass

        return run

    def submission(raw: socket.socket) -> None:
        io = _IO(server, raw)
        try:
            raw.settimeout(10)
            _smtp_session(server, io, context)
        except (OSError, ssl.SSLError):
            pass
        finally:
            io.conn.close()  # the TLS socket once STARTTLS wrapped it
            raw.close()

    listeners = []
    for name, run in (
        ("imap", implicit(_imap_session)),
        ("smtps", implicit(lambda s, io: _smtp_session(s, io, None))),
        ("submission", submission),
    ):
        listener = socket.create_server(("127.0.0.1", 0))
        server.ports[name] = listener.getsockname()[1]
        listeners.append(listener)
        threading.Thread(target=_serve, args=(listener, run), daemon=True).start()
    try:
        yield server
    finally:
        for listener in listeners:
            listener.close()


def message(subject: str, sender: str = "boss@example.test", body: str = "Hello") -> bytes:
    date = datetime.datetime(2026, 12, 2, 10, 0, tzinfo=datetime.UTC).strftime(
        "%a, %d %b %Y %H:%M:%S +0000"
    )
    return (
        f"From: {sender}\r\nTo: {USERNAME}\r\nSubject: {subject}\r\nDate: {date}\r\n"
        f"Message-ID: <{abs(hash(subject))}@example.test>\r\n\r\n{body}\r\n"
    ).encode()
