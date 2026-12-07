# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's mail routes against a real IMAP and SMTP server over TLS (contract M10 section 3
*Mail routes*, section 7's eight ``test_mail_route_`` names; OpenAgenticFramework#668).

What is real: the broker's request path, the address check, the TLS handshake verified against a
test authority for the connection's host name, and an IMAP and an SMTP server speaking their
protocols on ``127.0.0.1`` (``mail_server``). The only seams are the DNS answer and the opener
that turns the checked public address into the local listener's port, so no check is bypassed.

The box side of every exchange is the ``BoxRequest`` the test builds, carrying the broker token
and nothing else; ``assert_secret_absent`` scans it and every answer for the planted password in
each form it could take on its way out (raw, JSON-escaped, ``AUTH PLAIN``'s ``base64``).
"""

import asyncio
import base64
import json
import logging
import ssl
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import (
    ConnectionInfo,
    RouteSpec,
    RouteSpecs,
    RouteSpecsRequest,
    mail_route_specs,
)
from oaf_kernel.contracts.m10_runner import RouteBinding
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

import oaf_runner.broker.core as broker_core
from oaf_runner.broker.core import BoxRequest, Broker
from oaf_runner.broker.mail import MailAnswer
from oaf_runner.broker.rules import hash_token
from oaf_runner.broker.tokens import TokenCache
from oaf_runner.clients import RemoteConnectionRoutes

from ..support import make_ca
from .mail_server import PASSWORD, USERNAME, MailServer, message, serving

TOKEN = "brk-PLANTED-mail-token-77d0e1"
BOX = "172.30.0.2"
CONNECTION = "con_mail"
IMAP_HOST, SMTP_HOST = "imap.example.test", "smtp.example.test"
ADDRESSES = {IMAP_HOST: "151.101.20.1", SMTP_HOST: "151.101.20.2", "lan.example.test": "10.0.0.5"}
PORT_TO_LISTENER = {993: "imap", 465: "smtps", 587: "submission"}
AUTH_PLAIN = base64.b64encode(f"\0{USERNAME}\0{PASSWORD}".encode()).decode()
#: Every form the password could take in something the box receives or sends.
SECRET_FORMS = (PASSWORD, json.dumps(PASSWORD)[1:-1], AUTH_PLAIN)


class Identity:
    def __init__(self, tenant: str, run: str) -> None:
        self.grant = BrokerGrant(
            tenant_id=tenant,
            run_id=run,
            version_ref="agv_mail",
            bound_connection_ids=frozenset({CONNECTION}),
            providers=frozenset(),
            run_credential_hash=SecretStr("planted-run-hash"),
        )

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        if token_hash != hash_token(TOKEN) or source.box_address != BOX:
            raise ApiError("auth.broker_token_invalid", status=401)
        return self.grant

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        return True


@dataclass
class Vault:
    """M03's ``credential_for_broker``: the connection's ``username_password`` value, per call."""

    username: str | None = USERNAME
    calls: int = 0

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        self.calls += 1
        if connection_id != CONNECTION:
            raise ApiError("connection.not_found", status=404)
        fields = {"password": SecretStr(PASSWORD)}
        if self.username is not None:
            fields["username"] = SecretStr(self.username)
        return SecretValue(kind="username_password", fields=fields)

    async def credential_for_broker_provider(self, *args: object) -> SecretValue:
        raise AssertionError("no provider route here")


class NoProviders:
    async def get_provider_route(self, *args: object) -> object:
        raise AssertionError("no provider route here")


@dataclass
class Tools:
    """M05's ``route_specs`` over the listener, through the runner's real client."""

    specs: list[RouteSpec] = field(default_factory=list)

    async def route_specs(self, request: RouteSpecsRequest) -> RouteSpecs:
        return RouteSpecs(
            routes=[s for s in self.specs if s.connection_id in request.connection_ids]
        )


@dataclass
class Usage:
    calls: list[object] = field(default_factory=list)

    async def record_usage(self, *args: object) -> object:
        self.calls.append(args)
        raise AssertionError("a mail request is not a model call")


@dataclass
class World:
    server: MailServer
    broker: Broker
    tools: Tools
    vault: Vault
    usage: Usage
    opened: list[tuple[str, int]]
    tenant: str
    run: str
    sent: list[BoxRequest] = field(default_factory=list)
    answers: list[tuple[int, dict[str, str], bytes]] = field(default_factory=list)

    def specs(self, **kwargs: Any) -> None:
        info = ConnectionInfo(
            connection_id=CONNECTION,
            name="Office mail",
            kind="imap_smtp",
            status="ok",
            secret_hosts=kwargs.pop("secret_hosts", (IMAP_HOST, SMTP_HOST, "lan.example.test")),
            secret_id="sec_mail",
        )
        kwargs.setdefault("imap_host", IMAP_HOST)
        kwargs.setdefault("smtp_host", SMTP_HOST)
        self.tools.specs = list(mail_route_specs(info, **kwargs))

    async def call(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes = b"",
        content_type: str | None = None,
    ) -> tuple[int, bytes, str | None]:
        headers = [("Authorization", f"Bearer {TOKEN}")]
        if body:
            headers += [("Content-Length", str(len(body)))]
        if content_type is not None:
            headers += [("Content-Type", content_type)]

        async def read() -> bytes:
            return body

        target = f"/c/{CONNECTION}.{path}" + (f"?{query}" if query else "")
        request = BoxRequest(
            method=method, target=target, source=BOX, headers=headers, read_body=read
        )
        self.sent.append(request)
        response = await self.broker.handle(request)
        data = b"".join([chunk async for chunk in response.body])
        await response.aclose()
        answered = {n.lower(): v for n, v in response.headers}
        self.answers.append((response.status, answered, data))
        return response.status, data, response.code

    def assert_secret_absent(self) -> None:
        """No form of the password in anything the box sent or received."""
        for request in self.sent:
            box_side = request.target + repr(request.headers)
            for form in SECRET_FORMS:
                assert form not in box_side
        for status, headers, body in self.answers:
            for form in SECRET_FORMS:
                assert form not in repr(headers), status
                assert form.encode() not in body, status


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    authority = make_ca(tmp_path, [IMAP_HOST, SMTP_HOST, "lan.example.test"])
    with serving(authority.server) as server:
        loop_world = _world(server, authority.client)
        yield loop_world


def _world(server: MailServer, client: ssl.SSLContext, **broker: Any) -> World:
    opened: list[tuple[str, int]] = []

    async def resolve(host: str) -> list[Any]:
        import ipaddress

        if host not in ADDRESSES:
            raise OSError("no such name")
        return [ipaddress.ip_address(ADDRESSES[host])]

    async def opener(address: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        opened.append((address, port))
        return await asyncio.open_connection("127.0.0.1", server.ports[PORT_TO_LISTENER[port]])

    tenant, run = new_id("ten"), new_id("run")
    identity, vault, tools, usage = Identity(tenant, run), Vault(), Tools(), Usage()
    built = Broker(
        identity=identity,
        vault=vault,  # type: ignore[arg-type]
        providers=NoProviders(),  # type: ignore[arg-type]
        connections=RemoteConnectionRoutes(tools),  # type: ignore[arg-type]
        resolve=resolve,
        ssl_context=client,
        token_cache=TokenCache(),
        usage=usage,  # type: ignore[arg-type]
        mail_opener=opener,
        **broker,
    )
    built.token_cache.mark_fresh(built.token_cache.now())
    built.open_run(
        tenant,
        run,
        routes=[
            RouteBinding(route=f"{CONNECTION}.mail_read", connection_id=CONNECTION),
            RouteBinding(route=f"{CONNECTION}.mail_send", connection_id=CONNECTION),
        ],
    )
    made = World(server, built, tools, vault, usage, opened, tenant, run)
    made.specs()
    return made


def _send_body(**fields: Any) -> bytes:
    body: dict[str, Any] = {"to": ["ana@example.test"], "subject": "Report", "text": "Done.\n.\nok"}
    body.update(fields)
    return json.dumps(body).encode()


# ------------------------------------------------------------------ section 7


async def test_mail_route_reads_and_sends_through_the_broker_against_a_stub(world: World) -> None:
    first = world.server.add("INBOX", message("Invoice 12"))
    second = world.server.add("INBOX", message("Lunch?", sender="bo@example.test"))

    status, body, _ = await world.call("GET", "mail_read/mailboxes/INBOX/messages", query="limit=5")
    assert status == 200
    listed = json.loads(body)["messages"]
    assert [m["uid"] for m in listed] == [second, first]  # newest first
    assert listed[1] | {"message_id": None, "size": None} == {
        "uid": first,
        "internal_date": "02-Dec-2026 10:00:00 +0000",
        "size": None,
        "flags": [],
        "date": "Wed, 02 Dec 2026 10:00:00 +0000",
        "subject": "Invoice 12",
        "from": ["boss@example.test"],
        "to": [USERNAME],
        "cc": [],
        "in_reply_to": "",
        "message_id": None,
    }
    status, body, _ = await world.call(
        "GET", "mail_read/mailboxes/INBOX/messages", query="query=Lunch"
    )
    assert [m["subject"] for m in json.loads(body)["messages"]] == ["Lunch?"]

    status, body, _ = await world.call("GET", f"mail_read/mailboxes/INBOX/messages/{first}")
    assert (status, body) == (200, message("Invoice 12"))
    assert world.answers[-1][1]["content-type"] == "message/rfc822"

    status, body, _ = await world.call("POST", f"mail_read/mailboxes/INBOX/messages/{first}/seen")
    assert (status, json.loads(body)) == (200, {"uid": first, "seen": True})
    assert world.server.mailboxes["INBOX"][0].flags == {"\\Seen"}

    status, body, _ = await world.call(
        "POST",
        "mail_send/messages",
        body=_send_body(cc=["bo@example.test"], headers={"Message-ID": "<oaf-1@oaf.invalid>"}),
        content_type="application/json",
    )
    assert (status, json.loads(body)) == (200, {"message_id": "<oaf-1@oaf.invalid>", "refused": []})
    ((sender, recipients, data),) = world.server.delivered
    assert (sender, recipients) == (USERNAME, ["ana@example.test", "bo@example.test"])
    assert b"From: agent@example.test\r\n" in data and b"Subject: Report\r\n" in data
    assert b"Message-ID: <oaf-1@oaf.invalid>\r\n" in data
    # Login happened at the server, with the planted password, once per request: four reads, one
    # send, each its own session.
    assert world.server.logins == [("imap", USERNAME, PASSWORD)] * 4 + [
        ("smtp", USERNAME, PASSWORD)
    ]
    assert world.vault.calls == 5


async def test_mail_route_password_never_reaches_the_box_or_a_response(world: World) -> None:
    # A message that itself carries the password (a phishing mail, a pasted secret) is answered
    # with it redacted, in the list and in the fetched bytes.
    leaky = world.server.add("INBOX", message(f"pw {PASSWORD}", body=f"it is {PASSWORD}"))
    await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    await world.call("GET", f"mail_read/mailboxes/INBOX/messages/{leaky}")
    await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    world.specs(smtp_port=587)
    status, _, _ = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert status == 200
    world.assert_secret_absent()
    assert "pw [secret]" == json.loads(world.answers[0][2])["messages"][0]["subject"]
    # On 587 nothing secret crossed before the handshake.
    plaintext = bytes(world.server.plaintext)
    assert b"STARTTLS" in plaintext
    assert PASSWORD.encode() not in plaintext and AUTH_PLAIN.encode() not in plaintext
    assert b"AUTH" not in plaintext
    # And the server did see it, as a literal and as AUTH PLAIN: the scan above is not passing
    # because nothing was ever sent.
    assert PASSWORD.encode() in world.server.received()
    assert AUTH_PLAIN.encode() in world.server.received()


async def test_password_scan_fails_a_broker_that_leaks_the_password(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Negative control for the test above: a broker that skips the redaction (a deliberately
    wrong build) must fail ``assert_secret_absent``."""
    monkeypatch.setattr(broker_core, "redact_answer", lambda answer, forms: answer)
    world.server.add("INBOX", message(f"pw {PASSWORD}"))
    await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    with pytest.raises(AssertionError):
        world.assert_secret_absent()


async def test_password_scan_fails_a_broker_that_answers_with_the_credential(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Second negative control: a broker that hands the credential to the box (the injected-file
    shape this replaces) must fail the scan."""
    real = broker_core.redact_answer

    def leak(answer: MailAnswer, forms: Any) -> MailAnswer:
        body = json.dumps({"password": PASSWORD}).encode()
        return MailAnswer(200, body)

    monkeypatch.setattr(broker_core, "redact_answer", leak)
    await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    with pytest.raises(AssertionError):
        world.assert_secret_absent()
    assert real is not leak


async def test_mail_route_refuses_a_host_outside_secret_hosts_or_the_address_check(
    world: World,
) -> None:
    # A listed host resolving to a private address with no allowlist entry: upstream_refused,
    # before the secret is read or anything opened.
    world.specs(imap_host="lan.example.test")
    status, body, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (403, "broker.upstream_refused")
    # A host the connection does not list: M05 names no route for it (R29), so the broker has no
    # route to resolve. Refused before any name is resolved, and nothing opened.
    world.specs(secret_hosts=(SMTP_HOST,))
    status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (403, "broker.destination_not_bound")
    assert world.opened == [] and world.vault.calls == 0 and world.server.logins == []


@pytest.mark.parametrize(
    ("template", "spec"),
    [
        ("mail_read", {"imap_port": 143}),
        ("mail_send", {"smtp_port": 25}),
        ("mail_read", {"imap_port": 465}),
    ],
)
async def test_mail_route_refuses_a_port_or_tls_pair_it_does_not_admit_and_never_falls_back_to_plaintext(  # noqa: E501
    world: World, template: str, spec: dict[str, int]
) -> None:
    world.specs(**spec)
    if template == "mail_read":
        status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    else:
        status, _, code = await world.call(
            "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
        )
    assert (status, code) == (403, "broker.upstream_refused")
    assert world.opened == [] and world.vault.calls == 0


async def test_starttls_on_993_and_587_without_starttls_are_refused(world: World) -> None:
    # starttls on 993: a pair the route cannot name.
    (read, send) = world.tools.specs
    assert read.mail is not None
    world.tools.specs = [
        read.model_copy(update={"mail": read.mail.model_copy(update={"tls": "starttls"})}),
        send,
    ]
    status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (403, "broker.upstream_refused")
    # 587 whose server never offers STARTTLS: the session is refused, never continued in plain.
    world.server.offer_starttls = False
    world.specs(smtp_port=587)
    status, _, code = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert (status, code) == (502, "broker.upstream_unreachable")
    assert "AUTH" not in world.server.commands and world.server.logins == []
    assert PASSWORD.encode() not in bytes(world.server.plaintext)


async def test_a_certificate_for_another_name_is_refused_before_any_credential(
    tmp_path: Path,
) -> None:
    """The broker trusts the authority, and the authority signed the server's certificate, but
    for another name: refused for the name alone, so the check is on ``route.host``."""
    authority = make_ca(tmp_path, ["elsewhere.test"])
    with serving(authority.server) as server:
        made = _world(server, authority.client)
        status, _, code = await made.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (502, "broker.upstream_unreachable")
    assert server.logins == [] and PASSWORD.encode() not in server.received()
    assert made.broker._mail_gate._busy == {}  # the in-flight slot is given back on a failure


async def test_forged_plaintext_after_starttls_is_refused_before_any_credential(
    world: World,
) -> None:
    world.server.pipeline_after_starttls = True
    world.specs(smtp_port=587)
    status, _, code = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert (status, code) == (502, "broker.upstream_unreachable")
    assert world.server.logins == [] and world.server.delivered == []


async def test_a_server_that_floods_literals_is_cut_at_the_cap(tmp_path: Path) -> None:
    """Literal after literal, each under the cap: the answer's whole size is bounded too."""
    authority = make_ca(tmp_path, [IMAP_HOST, SMTP_HOST])
    with serving(authority.server) as server:
        made = _world(server, authority.client, mail_max_fetch_bytes=4096)
        uid = server.add("INBOX", message("small"))
        server.flood_literals = 200  # 200 KB of literals, each 1000 bytes
        status, _, code = await made.call("GET", f"mail_read/mailboxes/INBOX/messages/{uid}")
    assert (status, code) == (413, "broker.mail_cap_exceeded")
    assert made.broker._mail_gate._busy == {}


async def test_a_malformed_encoded_word_from_anyone_does_not_break_the_list(world: World) -> None:
    world.server.add("INBOX", message("=?utf-8?b?A?="))
    world.server.add("INBOX", message("fine"))
    status, body, _ = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert status == 200
    assert [m["subject"] for m in json.loads(body)["messages"]] == ["fine", "=?utf-8?b?A?="]


async def test_mail_route_refuses_a_mailbox_the_route_does_not_list(world: World) -> None:
    world.server.mailboxes["Trash"] = []
    for path in ("mail_read/mailboxes/Trash/messages", "mail_read/mailboxes/inbox/messages/1"):
        status, _, code = await world.call("GET", path)
        assert (status, code) == (403, "broker.path_refused")
    assert world.vault.calls == 0 and world.opened == []


@pytest.mark.parametrize(
    ("method", "path", "query", "body"),
    [
        ("POST", "mail_send/messages", "", _send_body(**{"from": "boss@example.test"})),
        ("POST", "mail_send/messages", "", _send_body(headers={"Bcc": "spy@example.test"})),
        ("POST", "mail_send/messages", "", _send_body(to=[f"r{i}@x.test" for i in range(21)])),
        ("POST", "mail_send/messages", "", _send_body(subject="Hi\r\nBcc: spy@example.test")),
        ("GET", "mail_read/mailboxes/INBOX/messages", "query=" + "x" * 201, b""),
        ("GET", "mail_read/mailboxes/INBOX/messages", "limit=101", b""),
        ("GET", "mail_read/mailboxes/INBOX/messages", "since=yesterday", b""),
        ("GET", "mail_read/mailboxes/INBOX/messages/9999999999", "", b""),  # over 2**32 - 1
    ],
)
async def test_mail_route_refuses_a_value_or_send_body_outside_the_grammar_and_a_message_over_the_cap(  # noqa: E501
    world: World, method: str, path: str, query: str, body: bytes
) -> None:
    status, _, code = await world.call(
        method, path, query=query, body=body, content_type="application/json" if body else None
    )
    assert (status, code) == (403, "broker.mail_request_invalid")
    assert world.opened == [] and world.server.logins == []
    # A ``from`` can only be compared once the sender is known, and a route from this kind takes
    # its sender from the secret: that one refusal comes after M03 is asked, still before any
    # connection. Every other refusal comes before the secret.
    assert world.vault.calls == (1 if b'"from"' in body else 0)


async def test_an_unknown_query_key_or_method_is_path_refused(world: World) -> None:
    for method, path, query in (
        ("GET", "mail_read/mailboxes/INBOX/messages", "raw=ALL"),
        ("DELETE", "mail_read/mailboxes/INBOX/messages/1", ""),
        ("POST", "mail_read/mailboxes/INBOX/messages/1/expunge", ""),
        ("GET", "mail_send/messages", ""),
    ):
        status, _, code = await world.call(method, path, query=query)
        assert (status, code) == (403, "broker.path_refused"), (method, path)


async def test_a_message_over_the_cap_is_refused_each_way(tmp_path: Path) -> None:
    authority = make_ca(tmp_path, [IMAP_HOST, SMTP_HOST])
    with serving(authority.server) as server:
        made = _world(server, authority.client, mail_max_fetch_bytes=1024)
        big = server.add("INBOX", message("big", body="x" * 4096))
        status, _, code = await made.call("GET", f"mail_read/mailboxes/INBOX/messages/{big}")
        assert (status, code) == (413, "broker.mail_cap_exceeded")
        assert "UID FETCH" in server.commands  # the size was asked ...
        fetches = server.commands.count("UID FETCH")
        assert fetches == 1  # ... and no body was fetched
        # A server reporting a small size and streaming past the cap: cut at the literal.
        server.lie_size = 10
        status, body, code = await made.call("GET", f"mail_read/mailboxes/INBOX/messages/{big}")
        assert (status, code) == (413, "broker.mail_cap_exceeded")
        assert b"xxxx" not in body
        # Send: over 10 MiB after encoding.
        attachment = base64.b64encode(b"\0" * (8 * 1024 * 1024)).decode()
        payload = _send_body(
            attachments=[
                {
                    "filename": "a.bin",
                    "content_type": "application/octet-stream",
                    "content_base64": attachment,
                }
            ]
        )
        status, _, code = await made.call(
            "POST", "mail_send/messages", body=payload, content_type="application/json"
        )
        assert (status, code) == (413, "broker.mail_cap_exceeded")
        assert server.delivered == []


async def test_mail_route_read_uses_peek_and_only_the_seen_request_sets_a_flag(
    world: World,
) -> None:
    uid = world.server.add("INBOX", message("unread"))
    await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    await world.call("GET", f"mail_read/mailboxes/INBOX/messages/{uid}")
    assert world.server.mailboxes["INBOX"][0].flags == set()
    assert "SELECT" not in world.server.commands  # list and fetch open the mailbox read-only
    assert world.server.commands.count("EXAMINE") == 2
    await world.call("POST", f"mail_read/mailboxes/INBOX/messages/{uid}/seen")
    assert world.server.mailboxes["INBOX"][0].flags == {"\\Seen"}
    assert world.server.commands.count("SELECT") == 1
    # Every command the broker issued is one of the four requests' own.
    assert set(world.server.commands) <= {
        "LOGIN",
        "EXAMINE",
        "SELECT",
        "UID SEARCH",
        "UID FETCH",
        "UID STORE",
        "LOGOUT",
    }


async def test_mail_route_takes_no_step_no_spend_and_logs_no_mailbox_or_subject(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    world.server.add("INBOX", message("Quarterly secrets"))
    await world.call("GET", "mail_read/mailboxes/INBOX/messages", query="query=Quarterly")
    await world.call("GET", "mail_read/mailboxes/Trash/messages")  # a refusal
    await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert world.usage.calls == []
    logged = caplog.text
    for value in ("INBOX", "Trash", "Quarterly", "ana@example.test", USERNAME, PASSWORD, "Report"):
        assert value not in logged, value
    assert "route_kind=mail" in logged


# ------------------------------------------------------------------ beyond section 7


async def test_a_login_the_server_refuses_is_a_401_answer_with_nothing_of_the_server(
    world: World,
) -> None:
    world.vault.username = "someone@example.test"
    status, body, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, body, code) == (401, b"{}", None)
    assert world.server.logins == [("imap", "someone@example.test", PASSWORD)]


async def test_a_secret_with_no_username_is_destination_not_bound(world: World) -> None:
    world.vault.username = None
    status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (403, "broker.destination_not_bound")
    assert world.opened == []


async def test_a_route_with_its_own_username_and_sender_uses_them(world: World) -> None:
    world.vault.username = "ignored@example.test"
    world.specs(username=USERNAME, sender="office@example.test")
    status, _, _ = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert status == 200
    assert world.server.logins == [("smtp", USERNAME, PASSWORD)]
    assert world.server.delivered[0][0] == "office@example.test"


async def test_a_mailbox_or_uid_the_server_does_not_have_is_404(world: World) -> None:
    status, body, _ = await world.call("GET", "mail_read/mailboxes/INBOX/messages/9")
    assert (status, body) == (404, b"{}")
    world.specs(mailboxes=("INBOX", "Archive"))
    status, body, _ = await world.call("GET", "mail_read/mailboxes/Archive/messages")
    assert (status, body) == (404, b"{}")


async def test_every_recipient_refused_is_400_and_a_partial_refusal_is_named(world: World) -> None:
    world.server.refuse_recipients = {"ana@example.test"}
    status, body, _ = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="application/json"
    )
    assert (status, json.loads(body)) == (400, {"refused": ["ana@example.test"]})
    status, body, _ = await world.call(
        "POST",
        "mail_send/messages",
        body=_send_body(cc=["bo@example.test"], headers={"Message-ID": "<m@x>"}),
        content_type="application/json",
    )
    assert (status, json.loads(body)) == (
        200,
        {"message_id": "<m@x>", "refused": ["ana@example.test"]},
    )


async def test_a_send_body_that_is_not_json_content_is_refused(world: World) -> None:
    status, _, code = await world.call(
        "POST", "mail_send/messages", body=_send_body(), content_type="text/plain"
    )
    assert (status, code) == (403, "broker.mail_request_invalid")


async def test_mail_requests_per_run_per_minute_are_capped(world: World) -> None:
    for _ in range(60):
        status, _, _ = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
        assert status == 200
    status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (429, "broker.rate_limited")


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


def test_redaction_finds_a_form_json_would_escape() -> None:
    from oaf_runner.broker.mail import redact_answer

    answer = MailAnswer(200, json.dumps({"subject": f"x{PASSWORD}y"}).encode())
    redacted = redact_answer(answer, (PASSWORD, AUTH_PLAIN))
    assert json.loads(redacted.body) == {"subject": "x[secret]y"}
    assert quote(PASSWORD) != PASSWORD  # the password is one a naive byte scan of JSON would miss
    assert PASSWORD.encode() not in answer.body  # ... because JSON escaped it


# ------------------------------------------------------------------ coordinator review round 1


async def test_unseen_and_message_id_are_searched_by_the_server(world: World) -> None:
    """``unseen`` and ``message_id`` (amended 2026-12-02, #668 round 1) are search terms the broker
    builds: the newest unread across the mailbox, and a message found by its ``Message-ID``
    however many came after it."""
    old = world.server.add("INBOX", message("old unread"))
    world.server.add("INBOX", message("read one"), flags={"\\Seen"})
    for n in range(5):
        world.server.add("INBOX", message(f"newer read {n}"), flags={"\\Seen"})
    status, body, _ = await world.call(
        "GET", "mail_read/mailboxes/INBOX/messages", query="unseen=true&limit=1"
    )
    assert status == 200
    assert [m["uid"] for m in json.loads(body)["messages"]] == [old]
    wanted = world.server.mailboxes["INBOX"][0].raw.split(b"Message-ID: ")[1].split(b"\r\n")[0]
    status, body, _ = await world.call(
        "GET",
        "mail_read/mailboxes/INBOX/messages",
        query="limit=1&message_id=" + quote(wanted.decode()),
    )
    assert [m["uid"] for m in json.loads(body)["messages"]] == [old]
    searches = [c for c in world.server.commands if c == "UID SEARCH"]
    assert len(searches) == 2


async def test_seen_needs_a_fetch_for_its_own_uid(world: World) -> None:
    """An unsolicited flag update for another message is no proof the asked one was stored."""
    world.server.add("INBOX", message("a"))
    asked = world.server.add("INBOX", message("b"))
    world.server.unsolicited_store = True
    status, body, _ = await world.call("POST", f"mail_read/mailboxes/INBOX/messages/{asked}/seen")
    assert (status, body) == (404, b"{}")
    assert world.server.mailboxes["INBOX"][1].flags == set()


async def test_a_login_refused_before_its_literal_is_401(world: World) -> None:
    world.server.refuse_login_early = True
    status, body, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, body, code) == (401, b"{}", None)
    # The refusal came before the literal: the password never left the broker.
    assert PASSWORD.encode() not in world.server.received()


# ------------------------------------------------------------------ coordinator review round 2


async def test_a_search_answer_far_over_a_line_is_streamed_and_keeps_the_newest(
    world: World,
) -> None:
    """Gmail answers ``UID SEARCH ALL`` on a big mailbox with one line of many kilobytes: 20,000
    UIDs here, about 120 KB, nearly twice the 64 KiB line cap. It is parsed as it arrives."""
    from tests.broker.mail_server import Message

    raw = message("bulk")
    world.server.mailboxes["INBOX"] = [Message(uid, raw) for uid in range(1, 20_001)]
    status, body, code = await world.call(
        "GET", "mail_read/mailboxes/INBOX/messages", query="limit=3"
    )
    assert (status, code) == (200, None)
    assert [m["uid"] for m in json.loads(body)["messages"]] == [20_000, 19_999, 19_998]


async def test_a_search_answer_over_its_bound_is_refused(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    import oaf_runner.broker.mail as mail_module
    from tests.broker.mail_server import Message

    monkeypatch.setattr(mail_module, "MAX_SEARCH_BYTES", 50_000)
    world.server.mailboxes["INBOX"] = [Message(uid, b"x") for uid in range(1, 20_001)]
    status, _, code = await world.call("GET", "mail_read/mailboxes/INBOX/messages")
    assert (status, code) == (502, "broker.upstream_unreachable")
    assert world.broker._mail_gate._busy == {}


async def test_seen_needs_its_uid_to_show_the_seen_flag(world: World) -> None:
    asked = world.server.add("INBOX", message("b"))
    world.server.store_without_seen = True
    status, body, _ = await world.call("POST", f"mail_read/mailboxes/INBOX/messages/{asked}/seen")
    assert (status, body) == (404, b"{}")


@pytest.mark.parametrize(
    ("knob", "value", "status"),
    [
        ("auth_reply", b"454 4.7.0 temporary authentication failure", 503),
        ("auth_reply", b"535 5.7.8 bad credentials", 401),
        ("auth_reply", b"534 5.7.9 mechanism too weak", 400),
        ("rcpt_reply", {"ana@example.test": b"450 4.2.1 mailbox busy"}, 503),
        ("data_reply", b"451 4.3.0 try again later", 503),
        ("data_reply", b"554 5.6.0 rejected", 400),
    ],
)
async def test_smtp_temporary_failures_are_503_and_only_535_is_401(
    world: World, knob: str, value: object, status: int
) -> None:
    setattr(world.server, knob, value)
    answered, body, code = await world.call(
        "POST",
        "mail_send/messages",
        body=_send_body(cc=["bo@example.test"]),
        content_type="application/json",
    )
    assert (answered, body, code) == (status, b"{}", None)
    assert world.server.delivered == []
    if knob == "rcpt_reply":
        # A temporary refusal of one recipient sends nothing to anyone: no DATA at all.
        assert "DATA" not in world.server.commands
