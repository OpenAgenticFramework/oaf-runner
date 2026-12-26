# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker and the API relay (oaf-runner#29, thin slice S5; contract M10 section 3).

The tests the issue names, and the ones its *In the slice* list implies beyond them: the refusal
order, the M01 code mapping, the drain at ``stop_box``, and the listener on the wire. The suite run
is ``tests/contract/test_m10_broker_suite.py``. Every token and secret is planted.

Exit check E8 asks for the first test to be scanned **inside a real box**; that needs S4
(oaf-runner#28) and a Docker host. Here the box side is the real listener's socket.
"""

import asyncio
import ipaddress
import json
from collections.abc import AsyncIterator

import httpx
import pytest
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m04_providers import NoInjection, ProviderRoute, SigV4Injection
from oaf_kernel.contracts.m10_runner import AllowedRequest, RouteBinding
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m10_runner import RouteSpec
from pydantic import SecretStr

from oaf_runner.broker.core import BoxRequest, BoxResponse, refusal
from oaf_runner.broker.relay import ApiRelay
from oaf_runner.broker.rules import hash_token
from oaf_runner.broker.server import Listener, serve, serve_broker
from oaf_runner.egress.address_check import classify

from .broker_harness import (
    BOX_ADDRESS,
    GATEWAY_ADDRESS,
    GATEWAY_HOST,
    PROVIDER_SECRET,
    World,
    collect,
    world,
)
from .support import Reply

LLM = RouteSpec("llm", "provider", inject_header="x-api-key")
REFUSED = RouteSpec("refused", "provider", addresses=("10.0.0.5",))
BEARER = RouteSpec("bearer", "provider", inject_header="Authorization", inject_format="Bearer {}")
INJ = RouteSpec("inj", "provider", inject_header="x-provider-key")
OTHER = RouteSpec("other", "provider")
ROUTES = (LLM, BEARER, INJ, OTHER)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def _error(answer_body: bytes) -> dict[str, str]:
    error: dict[str, str] = json.loads(answer_body)["error"]
    return error


async def _listen(w: World, *, relay: bool = False) -> tuple[asyncio.Server, int]:
    handler = w.relay.handle if relay else w.broker.handle
    server = await serve(Listener(handler, max_body_bytes=1 << 20), "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _raw(port: int, data: bytes, *, wait: float = 2.0) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    out = b""
    try:
        async with asyncio.timeout(wait):
            while chunk := await reader.read(65536):
                out += chunk
    except TimeoutError:
        pass
    writer.close()
    return out


# --- the issue's named tests --------------------------------------------------------------------


async def test_brokered_call_reaches_service_with_secret_absent_from_box(w: World) -> None:
    """Through the real ``:8080`` listener: the provider key reaches the service, and nothing the
    box receives holds it, though the service echoes it into an allowed header and the body."""
    run = await w.broker_run(routes=ROUTES)
    w.tokens.bind(run.run_id, BrokerBinding(box_address="127.0.0.1"))  # the socket's own source
    # The planted run used BOX_ADDRESS; this test's box connects from loopback.
    for row in w.tokens.rows.values():
        if row["run_id"] == run.run_id:
            row["binding"] = BrokerBinding(box_address="127.0.0.1")
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "text/plain"), ("x-request-id", f"id-{PROVIDER_SECRET}")],
        body=b"answer carrying " + PROVIDER_SECRET.encode() + b" and more",
    )
    server, port = await _listen(w)
    async with server, httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as box:
        response = await box.post(
            "/c/llm/v1/messages", headers={"x-api-key": run.token}, content=b'{"model":"m"}'
        )

    assert response.status_code == 200
    assert response.content == b"answer carrying [redacted] and more"
    assert all(PROVIDER_SECRET not in v for v in response.headers.values())
    assert response.headers["x-request-id"] == "id-[redacted]"
    (sent,) = await w.forwarded("llm")
    assert sent.header_values("x-api-key") == [PROVIDER_SECRET]
    assert sent.path == "/v1/messages" and sent.body == b'{"model":"m"}'
    assert all(run.token not in v for _, v in sent.headers)
    logs = await w.broker_records()
    assert any("status=200" in line for line in logs)
    assert all(PROVIDER_SECRET not in line and run.token not in line for line in logs)


async def test_token_refused_until_binding_recorded(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, bind=False)

    refused = await w.broker_call(run)
    assert (refused.status, refused.code) == (401, "broker.token_invalid")
    # The same answer as a forged token: an unbound token is not confirmed to exist.
    forged = await w.broker_call(run, token="forged-" + "f" * 40)
    assert (forged.code, forged.body_read, forged.upstream_called) == (
        refused.code,
        False,
        False,
    )
    assert _error(refused.body)["message"].startswith("oaf-broker: ")
    assert await w.forwarded("llm") == []

    await w.bind_broker_token(run)
    accepted = await w.broker_call(run)
    assert (accepted.status, accepted.body) == (200, b'{"ok":true}')


async def test_broker_refuses_other_source_address(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    accepted = await w.broker_call(run, source=BOX_ADDRESS)
    assert (accepted.status, accepted.body) == (200, b'{"ok":true}')

    refused = await w.broker_call(run, source="172.30.0.99")

    assert (refused.status, refused.code) == (403, "broker.source_mismatch")
    assert (refused.body_read, refused.upstream_called) == (False, False)
    assert len(await w.forwarded("llm")) == 1


async def test_destination_not_bound_403(w: World) -> None:
    run = await w.broker_run(routes=ROUTES, bound=["llm"])
    assert (await w.broker_call(run)).status == 200

    # In the route table, not bound to this run.
    unbound = await w.broker_call(run, "/c/other/v1/x", method="GET")
    assert (unbound.status, unbound.code) == (403, "broker.destination_not_bound")
    assert (unbound.body_read, unbound.upstream_called) == (False, False)
    # Not in any table.
    unknown = await w.broker_call(run, "/c/nowhere/v1/x", method="GET")
    assert unknown.code == "broker.destination_not_bound"
    # Bound by start_box, but the provider is not in the grant M1 returned: refused before M4 or
    # M3 are asked (the run's scope is M1's, not the route table's).
    tenant_id = w.tenant("A")
    w.broker.open_run(
        tenant_id,
        run.run_id,
        [
            RouteBinding(route="llm", provider_id="prv_llm"),
            RouteBinding(route="other", provider_id="prv_other"),
        ],
    )
    asked = len(w.providers.calls)
    outside = await w.broker_call(run, "/c/other/v1/x", method="GET")
    assert outside.code == "broker.destination_not_bound"
    assert len(w.providers.calls) == asked
    assert await w.forwarded("other") == []


async def test_strip_then_inject_replaces_not_appends(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    planted = "box-planted-credential-7c1f"

    answer = await w.broker_call(
        run,
        "/c/inj/v1/messages",
        headers=[
            ("X-Provider-Key", f"{planted}-box-chose"),
            ("x-provider-key", planted),
            ("AUTHORIZATION", f"Bearer {run.token}"),
            ("Proxy-Authorization", f"Basic {planted}"),
            ("PROXY-AUTHORIZATION", f"Basic {planted}-2"),
            ("Cookie", f"a={planted}"),
            ("cookie", f"b={planted}"),
            ("OAF-On-Behalf-Of", f"{planted};ten_x"),
            ("oaf_service_token", planted),
            ("x-trace", f"carries {run.token} inside"),
            ("x-kept", "kept"),
        ],
    )

    assert (answer.status, answer.body) == (200, b'{"ok":true}')
    (sent,) = await w.forwarded("inj")
    secret = await w.route_secret("inj")
    assert sent.header_values("x-provider-key") == [secret]  # once, the route's own
    for name in ("authorization", "x-api-key", "proxy-authorization", "cookie"):
        assert sent.header_values(name) == [], name
    assert not [n for n, _ in sent.headers if n.lower().replace("_", "-").startswith("oaf-")]
    assert all(planted not in v and run.token not in v for _, v in sent.headers)
    assert sent.header_values("x-kept") == ["kept"]

    # A Bearer route: the box's own Authorization (the token) is replaced, not joined.
    bearer = await w.broker_call(
        run, "/c/bearer/v1/x", headers=[("Authorization", f"Bearer {run.token}")]
    )
    assert bearer.status == 200
    (to_bearer,) = await w.forwarded("bearer")
    assert to_bearer.header_values("authorization") == [f"Bearer {await w.route_secret('bearer')}"]


async def test_redirect_returned_not_followed(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    elsewhere = "http://other.upstream.planted.test/v1/x"
    await w.upstream_answers(
        "llm", status=307, headers=[("location", elsewhere), ("set-cookie", "s=1")]
    )

    answer = await w.broker_call(run)

    assert (answer.status, answer.code) == (307, None)
    assert answer.header_values("location") == [elsewhere]
    assert answer.header_values("set-cookie") == []
    assert len(await w.forwarded("llm")) == 1
    assert await w.forwarded("other") == []
    assert "other.upstream.planted.test" not in await w.upstreams_contacted()
    followed = await w.broker_call(run, elsewhere)
    assert followed.code == "broker.request_form_refused"


async def test_echoed_secret_redacted(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    # Echoed across chunk boundaries too: a redactor that scans each chunk alone misses these.
    secret = PROVIDER_SECRET.encode()
    token = run.token.encode()
    chunks = [b"data: " + secret[:5], secret[5:] + b"\n\n", b"t=" + token[:9], token[9:] + b"!"]
    w.sinks["llm"].reply = Reply(
        200, [("content-type", "text/event-stream"), ("etag", PROVIDER_SECRET)], chunks=chunks
    )

    answer = await w.broker_call(run)

    assert answer.status == 200
    assert answer.body == b"data: [redacted]\n\nt=[redacted]!"
    assert answer.header_values("etag") == ["[redacted]"]


async def test_echoed_secret_redacted_in_reversible_encodings(w: World) -> None:
    """An upstream echoing the key percent-encoded, JSON-escaped, hex or base64 (inside a longer
    encoded text, at an offset that is not a multiple of three) does not carry it to the box. Each
    encoding is computed here from the planted key by the standard library, not by the broker."""
    import base64
    from urllib.parse import quote

    run = await w.broker_run(routes=ROUTES)
    key = PROVIDER_SECRET
    encodings = {
        "percent": "".join(f"%{b:02x}" for b in key.encode()),
        "json": "".join(f"\\u{ord(c):04X}" for c in key),
        "hex": key.encode().hex(),
        "base64": base64.b64encode(b'{"k":"' + key.encode() + b'"}').decode(),
        "base64url": base64.urlsafe_b64encode(b"xy" + key.encode() + b"z").decode(),
    }
    body = b"|".join(v.encode() for v in encodings.values())
    location = "https://elsewhere.test/cb?k=" + quote(key, safe="") + "&h=" + encodings["percent"]
    w.sinks["llm"].reply = Reply(
        302,
        [("location", location), ("content-type", "text/plain")],
        chunks=[body[:17], body[17:61], body[61:]],
    )

    answer = await w.broker_call(run)

    assert answer.status == 302
    seen = answer.body.decode() + "\n" + "\n".join(answer.header_values("location"))
    for name, encoded in encodings.items():
        assert encoded not in seen, name
    for chunk in seen.replace("|", "\n").replace("?", "\n").replace("&", "\n").split("\n"):
        for candidate in (chunk, chunk.partition("=")[2]):
            for decode in (bytes.fromhex, base64.b64decode, base64.urlsafe_b64decode):
                try:
                    assert key.encode() not in decode(candidate + "==")  # type: ignore[operator]
                except ValueError:
                    pass
    assert key not in seen and quote(key, safe="") not in seen
    assert "[redacted]" in answer.body.decode()
    assert answer.header_values("location") == [
        "https://elsewhere.test/cb?k=[redacted]&h=[redacted]"
    ]


def _echoes(secret: str, injected: str) -> dict[str, str]:
    """Every form oaf-runner#63 names an echoing upstream could return the injected credential
    in, computed here by the standard library from the planted value, never by the broker."""
    import base64
    from urllib.parse import quote, quote_plus

    return {
        "plain": secret,
        "injected header": injected,
        "basic user:token": base64.b64encode(f"svc-user:{secret}".encode()).decode(),
        "basic x-access-token": base64.b64encode(f"x-access-token:{secret}".encode()).decode(),
        "url-encoded": quote(secret, safe=""),
        "url-encoded header": quote_plus(injected, safe=""),
        "upper-cased": secret.upper(),
        "lower-cased": secret.lower(),
        "mixed-case hex": "".join(
            f"{b:02x}" if i % 2 else f"{b:02X}" for i, b in enumerate(secret.encode())
        ),
    }


@pytest.mark.parametrize("route", ["llm", "bearer"])
async def test_upstream_echoing_injected_credential_never_reaches_box(w: World, route: str) -> None:
    """oaf-runner#63: an upstream that reflects the credential the broker injected, in a response
    header (value or name) and in the body, plain, base64 of ``user:token``, URL-encoded and in
    another letter case, returns to the box with none of those forms, and no log line holds it."""
    import base64

    run = await w.broker_run(routes=ROUTES)
    secret = await w.route_secret(route)
    injected = secret if route == "llm" else f"Bearer {secret}"
    echoes = _echoes(secret, injected)
    body = "\n".join(f"{name}={value}" for name, value in echoes.items()).encode()
    cut = len(body) // 3
    w.sinks[route].reply = Reply(
        200,
        [
            ("content-type", "text/plain"),
            ("x-request-id", injected),
            ("etag", echoes["basic user:token"]),
            ("location", "https://elsewhere.test/?k=" + echoes["url-encoded"]),
            ("cache-control", echoes["upper-cased"]),
            (f"x-ratelimit-{secret.lower()}", "1"),
        ],
        chunks=[body[:cut], body[cut : 2 * cut], body[2 * cut :]],
    )

    answer = await w.broker_call(run, f"/c/{route}/v1/messages")

    assert answer.status == 200
    (sent,) = await w.forwarded(route)
    assert sent.header_values(_inject_header(route)) == [injected]  # the upstream was given it
    seen = "\n".join([answer.body.decode(), *(f"{n}: {v}" for n, v in answer.headers)])
    folded = seen.lower()
    for name, echoed in echoes.items():
        assert echoed.lower() not in folded, name
    assert secret.lower() not in folded
    for piece in seen.replace("=", "\n").replace(": ", "\n").split("\n"):
        for candidate in (piece, piece.removeprefix("Basic ")):
            try:
                assert secret.encode() not in base64.b64decode(candidate + "==")
            except ValueError:
                pass
    assert not [n for n, _ in answer.headers if n.lower().startswith("x-ratelimit-")]
    assert answer.header_values("x-request-id") == ["[redacted]"]
    lines = "\n".join(await w.broker_records()).lower()
    assert secret.lower() not in lines


def _inject_header(route: str) -> str:
    return {"llm": "x-api-key", "bearer": "authorization"}[route]


async def test_basic_header_form_of_the_key_is_redacted_whole(w: World) -> None:
    """The kernel's injected forms apply on a provider route too: a ``Basic`` header built from
    the key is replaced whole, so the box cannot even read which user name it was encoded with."""
    import base64

    run = await w.broker_run(routes=ROUTES)
    encoded = base64.b64encode(f"x-access-token:{PROVIDER_SECRET}".encode()).decode()
    await w.upstream_answers("llm", headers=[("x-request-id", f"Basic {encoded}")], body=b"ok")

    answer = await w.broker_call(run)

    assert answer.header_values("x-request-id") == ["[redacted]"]


def test_redactor_matches_any_letter_case_across_chunks() -> None:
    from oaf_runner.broker.rules import Redactor

    secret = "sk-PLANTED-casefold-91aa"
    redactor = Redactor([secret])
    echoed = secret.upper().encode()
    out = redactor.feed(b"a " + echoed[:7]) + redactor.feed(echoed[7:] + b" b")
    out += redactor.finish()
    assert out == b"a [redacted] b"


def test_response_header_named_with_the_secret_is_dropped() -> None:
    from oaf_runner.broker.rules import response_headers

    secret = "sk-PLANTED-header-name-77"
    kept = response_headers(
        [(f"X-RateLimit-{secret}", "1"), ("x-ratelimit-remaining", "5")], [secret]
    )
    assert kept == [("x-ratelimit-remaining", "5")]


# --- oaf-runner#63 round 1: the marker, and the check after redaction --------------------------

KELVIN = "\u212a"  # KELVIN SIGN: case-folds to "k", which ``bytes.lower`` never sees


def test_a_credential_holding_the_old_markers_word_is_redacted_cleanly() -> None:
    """The marker carries no word a credential could hold: one equal to ``secret`` in another case
    is replaced, and the marker that replaces it does not match it again."""
    from oaf_runner.broker.rules import Redactor

    redactor = Redactor(["Secret"])
    out = redactor.feed(b"a SECRET b") + redactor.finish()
    assert out == b"a [redacted] b"


def test_a_form_that_survives_redaction_refuses_the_body() -> None:
    from oaf_runner.broker.rules import EchoSurvived, Redactor

    redactor = Redactor(["redacted"])  # the marker itself contains it
    with pytest.raises(EchoSurvived):
        redactor.feed(b"x redacted y")
        redactor.finish()


@pytest.mark.parametrize(
    ("secret", "echoed"),
    [
        ("sk-planted-kelvin-41", f"s{KELVIN}-PLANTED-{KELVIN}ELVIN-41"),
        ("pässwörd-planted-Ü1", "PÄSSWÖRD-PLANTED-Ü1"),
    ],
    ids=["kelvin-sign", "non-ascii-upper"],
)
def test_a_non_ascii_case_variant_refuses_the_body_across_chunks(secret: str, echoed: str) -> None:
    from oaf_runner.broker.rules import EchoSurvived, Redactor

    data = echoed.encode()
    redactor = Redactor([secret])
    with pytest.raises(EchoSurvived):
        redactor.feed(b"data: " + data[:9])
        redactor.feed(data[9:] + b"\n")
        redactor.finish()


@pytest.mark.parametrize("encoding", ["latin-1", "utf-8"])
def test_an_undeclared_charset_is_checked_as_utf8_and_latin1(encoding: str) -> None:
    """Round 2: a body that declares no charset is read both ways, so a credential echoed
    upper-cased in Latin-1 bytes (invalid UTF-8) is found as surely as one in UTF-8."""
    from oaf_runner.broker.rules import EchoSurvived, Redactor

    data = "PÄSSWÖRD-PLANTED-Ü1".encode(encoding)
    redactor = Redactor(["pässwörd-planted-Ü1"])  # no charset declared
    with pytest.raises(EchoSurvived):
        redactor.feed(b"e=" + data[:5])
        redactor.feed(data[5:])
        redactor.finish()


async def test_a_non_ascii_case_variant_in_a_header_refuses_the_answer(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    variant = PROVIDER_SECRET.replace("k", KELVIN).encode().decode("latin-1")
    await w.upstream_answers("llm", headers=[("x-request-id", variant)], body=b"ok")

    answer = await w.broker_call(run)

    assert answer.code == "broker.upstream_unreachable" and answer.status == 502
    assert PROVIDER_SECRET.encode() not in answer.body


async def test_a_non_ascii_case_variant_in_the_body_cuts_the_answer(w: World) -> None:
    from oaf_runner.broker.rules import EchoSurvived

    run = await w.broker_run(routes=ROUTES)
    variant = PROVIDER_SECRET.upper().replace("K", KELVIN).encode()
    await w.upstream_answers("llm", headers=[("content-type", "text/plain")], body=b"e=" + variant)

    with pytest.raises(EchoSurvived):
        await w.broker_call(run)


async def test_a_body_in_a_charset_the_redactor_cannot_match_in_is_refused(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "text/plain; charset=utf-16")],
        body=PROVIDER_SECRET.encode("utf-16"),
    )

    answer = await w.broker_call(run)

    assert answer.code == "broker.upstream_unreachable"
    assert PROVIDER_SECRET.encode("utf-16")[2:] not in answer.body


RUN_TOKEN = ("Authorization", "Bearer run-token-planted")


async def test_relay_forwards_only_v1_and_refuses_broker_token(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)  # open_run was given the token, as start_box does
    run_token = "run-token-planted-5d81e0"

    async def relay(target: str, *, method: str = "GET", headers: list[tuple[str, str]]) -> object:
        request = BoxRequest(method=method, target=target, source=BOX_ADDRESS, headers=headers)
        return await w.relay.handle(request)

    ok = await relay(
        "/v1/runs/run_1/events?after=3",
        headers=[
            ("Authorization", f"Bearer {run_token}"),
            ("Host", "attacker.example"),
            ("X-Forwarded-Host", "attacker.example"),
            ("OAF-On-Behalf-Of", "x;ten_y"),
            ("OAF_Service_Token", "planted"),
            ("Accept", "application/json"),
        ],
    )
    assert ok.status == 200 and ok.code is None  # type: ignore[attr-defined]
    assert await collect(ok) == b'{"ok":true}'  # type: ignore[arg-type]
    (seen,) = w.gateway.seen
    assert seen.target == "/v1/runs/run_1/events?after=3"
    assert seen.header("host") == GATEWAY_HOST
    assert seen.header("authorization") == f"Bearer {run_token}"  # the box's own, untouched
    assert seen.header("accept") == "application/json"
    assert not [n for n, _ in seen.headers if n.lower().replace("_", "-").startswith("oaf-")]
    assert seen.header("x-forwarded-host") is None

    for target, method in (
        ("/c/llm/v1/x", "GET"),
        ("/v1", "GET"),
        ("/V1/runs", "GET"),
        ("/v1/../internal", "GET"),
        ("/v1/%2e%2e/x", "GET"),
        ("http://api.planted.test/v1/runs", "GET"),
        ("api:443", "CONNECT"),
    ):
        refused = await relay(target, method=method, headers=[("Authorization", "Bearer r")])
        assert refused.code == "broker.request_form_refused", target  # type: ignore[attr-defined]
    for headers, target in (
        ([("Authorization", f"Bearer {run.token}")], "/v1/runs"),
        ([("x-api-key", run.token)], "/v1/runs"),
        ([("X-Anything", run.token.upper())], "/v1/runs"),
        ([("Authorization", "Bearer r")], f"/v1/runs?k={run.token}"),
        ([("Authorization", "Bearer r")], f"/v1/{run.token}/runs"),
    ):
        refused = await relay(target, headers=headers)
        assert refused.code == "broker.request_form_refused", headers  # type: ignore[attr-defined]
    assert len(w.gateway.seen) == 1
    assert w.sinks["llm"].seen == []  # every refusal above came before any use of /c/


# --- beyond the named list ----------------------------------------------------------------------


async def test_relay_refuses_a_broker_token_m01_knows_before_the_broker_saw_it(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    # A broker that holds no hash of the token: never used at /c/, and open_run not given it.
    w.broker.close_run(w.tenant("A"), run.run_id)
    w.broker.open_run(w.tenant("A"), run.run_id)
    assert w.broker.stored_token_material() == []
    request = BoxRequest(
        method="GET",
        target="/v1/runs",
        source=BOX_ADDRESS,
        headers=[("Authorization", f"Bearer {run.token}")],
    )
    refused = await w.relay.handle(request)
    assert refused.code == "broker.request_form_refused"
    # From another box too: M1 answers "bound elsewhere", which still names a broker token.
    other = BoxRequest(
        method="GET", target="/v1/runs", source="172.30.0.77", headers=request.headers
    )
    assert (await w.relay.handle(other)).code == "broker.request_form_refused"
    assert w.gateway.seen == []


async def test_relay_asks_m01_nothing_about_a_run_token(
    w: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-runner#24: M01's bearer format says a run token is no broker token, so the relay does
    not look one up. Any other value still is, and a broker token inside a run token's shape is
    still found by the scan."""
    run = await w.broker_run(routes=ROUTES)
    asked: list[str] = []
    real = w.tokens.resolve_broker_token

    async def counting(token_hash: str, source: BrokerBinding) -> BrokerGrant:
        asked.append(token_hash)
        return await real(token_hash, source)

    monkeypatch.setattr(w.tokens, "resolve_broker_token", counting)

    async def relay(value: str) -> BoxResponse:
        return await w.relay.handle(
            BoxRequest(
                method="POST",
                target="/v1/runs/run_1/events",
                source=BOX_ADDRESS,
                headers=[("Authorization", f"Bearer {value}")],
            )
        )

    run_token = f"oafr_ten_{'0a' * 16}_{'1b' * 32}"
    for _ in range(3):
        assert (await relay(run_token)).status == 200
    assert asked == []
    assert len(w.gateway.seen) == 3

    near = (
        "1b" * 32,  # M01's broker token form
        run_token.upper(),
        run_token + "0",
        run_token[:-1],
        "x" + run_token,
        run_token.replace("oafr", "oafs"),
    )
    for value in near:
        await relay(value)
    assert asked == [hash_token(value) for value in near]

    planted = "2c" * 32
    w.broker.open_run(w.tenant("A"), run.run_id, broker_token=SecretStr(planted))
    forwarded = len(w.gateway.seen)
    hidden = await relay(f"oafr_ten_{'0a' * 16}_{planted}")
    assert hidden.code == "broker.request_form_refused"
    assert len(w.gateway.seen) == forwarded


async def test_relay_scan_finds_a_token_in_any_bearer_alphabet(w: World) -> None:
    """The scan reads every b64token character, so a token holding ``_``, ``+``, ``/`` or ``=`` is
    still found inside a query or an unrelated header."""
    for token in ("planted_under_score_0123456789", "planted+plus/slash=equals0123"):
        w.broker.open_run(
            w.tenant("A"), new_run := f"run_{len(token)}", broker_token=SecretStr(token)
        )
        for target, headers in (
            (f"/v1/runs?k={token}", []),
            ("/v1/runs", [("X-Anything", f"pre {token.upper()} post")]),
        ):
            request = BoxRequest(method="GET", target=target, source=BOX_ADDRESS, headers=headers)
            refused = await w.relay.handle(request)
            assert refused.code == "broker.request_form_refused", (token, target)
        w.broker.close_run(w.tenant("A"), new_run)
    assert w.gateway.seen == []


async def test_relay_refuses_a_gateway_address_outside_its_fixed_path(w: World) -> None:
    """G13: the relay's upstream is checked against the gateway networks on every call, not the
    tenant egress check. Each refused address below is routed to a live upstream, so only the check
    stops the call: an always-refused class is refused even inside the gateway networks, and an
    address outside them -- public or private -- is refused whatever else it is."""
    wide = ApiRelay(
        gateway_url=f"http://{GATEWAY_HOST}",
        identity=w.tokens,
        broker=w.broker,
        # Covers loopback and metadata on purpose: the classes are refused regardless.
        gateway_networks=(
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network(f"{GATEWAY_ADDRESS}/32"),
        ),
        resolve=w.dns,
        network_backend=w.backend,
    )
    gateway = BoxRequest(method="GET", target="/v1/runs", source=BOX_ADDRESS, headers=[RUN_TOKEN])
    for address in (
        "127.0.0.1",
        "169.254.169.254",
        "151.101.2.7",
        "10.0.0.9",
        "::ffff:151.101.9.9",
    ):
        w.dns.table[GATEWAY_HOST] = [address]
        w.backend.route(address, 80, w._upstream)
        for relay in (w.relay, wide):
            answer = await relay.handle(gateway)
            assert (answer.status, answer.code) == (403, "broker.upstream_refused"), address
    # One good address and one outside: the whole name is refused, not the bad answer skipped.
    w.dns.table[GATEWAY_HOST] = [GATEWAY_ADDRESS, "151.101.2.7"]
    assert (await w.relay.handle(gateway)).code == "broker.upstream_refused"
    assert w.gateway.seen == []
    assert w.backend.connects == []


async def test_relay_reaches_a_gateway_on_a_platform_network(w: World) -> None:
    """G13's positive half: the compose gateway sits on a platform network, which the tenant egress
    check refuses before it reads any allowlist. The relay's fixed path admits it when it is inside
    the gateway networks, and the broker's own ``/c/`` check still refuses the same address."""
    platform_gateway = "151.101.2.7"  # inside the harness's platform network
    assert classify(ipaddress.ip_address(platform_gateway), w.platform)[0] == "refused"
    w.dns.table[GATEWAY_HOST] = [platform_gateway]
    w.backend.route(platform_gateway, 80, w._upstream)
    relay = ApiRelay(
        gateway_url=f"http://{GATEWAY_HOST}",
        identity=w.tokens,
        broker=w.broker,
        gateway_networks=(ipaddress.ip_network("151.101.2.0/24"),),
        resolve=w.dns,
        network_backend=w.backend,
    )
    gateway = BoxRequest(method="GET", target="/v1/runs", source=BOX_ADDRESS, headers=[RUN_TOKEN])

    answer = await relay.handle(gateway)

    assert (answer.status, answer.code) == (200, None)
    await collect(answer)
    assert len(w.gateway.seen) == 1


async def test_relay_refuses_a_request_without_exactly_one_bearer(w: World) -> None:
    """G13: the relay is no anonymous path into the platform. A request with no credential, two,
    or one outside ``Authorization: Bearer`` is refused before the body is read or the gateway
    contacted."""
    for headers in (
        [],
        [("Authorization", "Basic dXNlcjpwYXNz")],
        [("x-api-key", "run-token-planted")],
        [RUN_TOKEN, ("Authorization", "Bearer second")],
    ):
        request = BoxRequest(method="GET", target="/v1/runs", source=BOX_ADDRESS, headers=headers)
        answer = await w.relay.handle(request)
        assert answer.code == "broker.request_form_refused", headers
    assert w.gateway.seen == []


_FILE = "fil_" + "a" * 32
_LINK_QUERY = "link=lnk_" + "b" * 32 + "&secret=" + "Zz9_-" * 8 + "abc" + "&sig=" + "c" * 64


async def test_relay_admits_an_m18_signed_file_link_without_a_bearer(w: World) -> None:
    """OpenAgenticFramework#651: a box saves an output file with ``uploadFileContent`` on the link
    ``createFile`` answered, and reads one with ``downloadFileContent``; the link is the credential
    (M18 R27), so neither carries a bearer. Exactly that form passes, body and all."""
    target = f"/v1/files/{_FILE}/content?{_LINK_QUERY}"
    put = BoxRequest(
        method="PUT",
        target=target,
        source=BOX_ADDRESS,
        headers=[("Content-Type", "text/markdown")],
        read_body=lambda: _body(b"# digest"),
    )
    answer = await w.relay.handle(put)
    assert (answer.status, answer.code) == (200, None)
    await collect(answer)
    reordered = "&".join(reversed(_LINK_QUERY.split("&")))
    get = BoxRequest(
        method="GET", target=f"/v1/files/{_FILE}/content?{reordered}", source=BOX_ADDRESS
    )
    answer = await w.relay.handle(get)
    assert (answer.status, answer.code) == (200, None)
    await collect(answer)

    first, second = w.gateway.seen
    assert first.target == target and first.body == b"# digest"
    assert first.header("authorization") is None
    assert second.target == f"/v1/files/{_FILE}/content?{reordered}"


async def test_relay_refuses_every_other_bearerless_form_near_a_file_link(w: World) -> None:
    """The exception is the signed link exactly: any other method, path, or query, or any token
    header at all alongside it, is the one-bearer rule's refusal and never reaches the gateway."""
    good_path = f"/v1/files/{_FILE}/content"
    link, secret, sig = _LINK_QUERY.split("&")
    for method, target, headers in (
        ("POST", f"{good_path}?{_LINK_QUERY}", []),
        ("DELETE", f"{good_path}?{_LINK_QUERY}", []),
        ("PATCH", f"{good_path}?{_LINK_QUERY}", []),
        ("put", f"{good_path}?{_LINK_QUERY}", []),
        ("PUT", good_path, []),  # no link at all
        ("PUT", f"{good_path}?", []),
        ("PUT", f"{good_path}?{link}&{secret}", []),  # a parameter missing
        ("PUT", f"{good_path}?{_LINK_QUERY}&{sig}", []),  # one twice
        ("PUT", f"{good_path}?{_LINK_QUERY}&x=1", []),  # anything extra
        ("PUT", f"{good_path}?{_LINK_QUERY}&", []),
        ("PUT", f"{good_path}?{link}&{secret}&sig=" + "C" * 64, []),  # not lowercase hex
        ("PUT", f"{good_path}?{link}&secret=short&{sig}", []),
        ("PUT", f"{good_path}?link=lnk_x&{secret}&{sig}", []),
        ("PUT", f"{good_path}?{link}&{secret}&{sig}%00", []),
        ("PUT", f"/v1/files/{_FILE}/content/x?{_LINK_QUERY}", []),
        ("PUT", f"/v1/files/{_FILE}?{_LINK_QUERY}", []),
        ("PUT", f"/v1/files/fil_%61{'a' * 31}/content?{_LINK_QUERY}", []),
        ("PUT", f"/v1/files/fil_{'A' * 32}/content?{_LINK_QUERY}", []),
        ("PUT", f"/v1/files/{_FILE}/upload-link?{_LINK_QUERY}", []),
        ("POST", f"/v1/files?{_LINK_QUERY}", []),
        ("GET", f"/v1/runs/run_1?{_LINK_QUERY}", []),
        ("PUT", f"{good_path}?{_LINK_QUERY}", [("Authorization", "Basic dXNlcjpwYXNz")]),
        ("PUT", f"{good_path}?{_LINK_QUERY}", [("x-api-key", "run-token-planted")]),
        ("PUT", f"{good_path}?{_LINK_QUERY}", [("Authorization", "")]),
        ("PUT", f"{good_path}?{_LINK_QUERY}", [RUN_TOKEN, ("Authorization", "Bearer second")]),
    ):
        request = BoxRequest(method=method, target=target, source=BOX_ADDRESS, headers=headers)
        answer = await w.relay.handle(request)
        assert answer.code == "broker.request_form_refused", (method, target, headers)
    assert w.gateway.seen == []


async def test_relay_still_refuses_a_broker_token_in_a_signed_file_link(w: World) -> None:
    """The token scan still runs on a well-formed link: a broker token carried in any other header
    of an otherwise admitted ``PUT`` is refused."""
    run = await w.broker_run(routes=ROUTES)
    target = f"/v1/files/{_FILE}/content?{_LINK_QUERY}"
    request = BoxRequest(
        method="PUT", target=target, source=BOX_ADDRESS, headers=[("X-Anything", run.token)]
    )
    assert (await w.relay.handle(request)).code == "broker.request_form_refused"
    assert w.gateway.seen == []


async def _body(data: bytes) -> bytes:
    return data


def test_relay_cannot_be_built_without_gateway_networks(w: World) -> None:
    with pytest.raises(ValueError):
        ApiRelay(
            gateway_url=f"http://{GATEWAY_HOST}",
            identity=w.tokens,
            broker=w.broker,
            gateway_networks=(),
        )


def test_relay_cannot_be_built_without_the_token_scan(w: World) -> None:
    """The path, query and non-token-header scan lives on the broker: a relay without one would
    pass a broker token in the query as an ordinary string, so ``broker`` has no default."""
    with pytest.raises(TypeError):
        ApiRelay(gateway_url=f"http://{GATEWAY_HOST}", identity=w.tokens)  # type: ignore[call-arg]


async def test_relay_response_headers_are_allowlisted(w: World) -> None:
    """Only the allowlist reaches the box: a header nobody listed is dropped, not passed."""
    w.gateway.reply = Reply(
        200,
        [
            ("content-type", "application/json"),
            ("x-request-id", "req_planted"),
            ("set-cookie", "session=planted"),
            ("server", "gateway/9.9"),
            ("x-internal-route", "pod-7"),
            ("x-unlisted-anything", "1"),
        ],
        b"{}",
    )
    request = BoxRequest(method="GET", target="/v1/runs", source=BOX_ADDRESS, headers=[RUN_TOKEN])

    answer = await w.relay.handle(request)
    await collect(answer)

    names = {n.lower() for n, _ in answer.headers}
    assert names == {"content-type", "x-request-id"}
    (seen,) = w.gateway.seen
    assert seen.header("accept-encoding") == "identity"


async def test_relay_answer_closed_unread_releases_the_exchange(w: World) -> None:
    """The box went away before the body was read: closing the answer ends the upstream exchange
    even though its body generator never started."""
    w.gateway.reply = Reply(200, [], chunks=[b"a", b"b"], gap=30.0)
    request = BoxRequest(method="GET", target="/v1/runs", source=BOX_ADDRESS, headers=[RUN_TOKEN])
    answer = await w.relay.handle(request)
    (pump,) = [t for t in asyncio.all_tasks() if t.get_coro().__name__ == "pump"]  # type: ignore[union-attr]
    assert not pump.done()

    await answer.aclose()
    await asyncio.sleep(0)

    assert pump.done()


async def test_refusals_follow_the_section_3_order(w: World) -> None:
    run = await w.broker_run(routes=(*ROUTES, REFUSED), bound=["llm"])
    bad_form = "http://x.test/c/other/../v1"
    # Token beats everything.
    assert (await w.broker_call(run, bad_form, token="")).code == "broker.token_invalid"
    # Source beats form and destination.
    other = await w.broker_call(run, bad_form, source="172.30.0.50")
    assert other.code == "broker.source_mismatch"
    # Form beats destination.
    assert (await w.broker_call(run, "/c/other/../x")).code == "broker.request_form_refused"
    # Destination beats the address: "refused" resolves to a private address and is not bound.
    assert (await w.broker_call(run, "/c/refused/v1/x")).code == "broker.destination_not_bound"
    # Run ended beats form. (Not source: M1 decides the source inside the token lookup, before
    # the broker can ask whether the run credential is live; see core.py's worker rulings.)
    await w.kill_run_credential(run)
    ended = await w.broker_call(run, bad_form)
    assert ended.code == "broker.run_ended"
    other_after = await w.broker_call(run, source="172.30.0.50")
    assert other_after.code == "broker.source_mismatch"


async def test_connect_refused_even_with_an_origin_form_target(w: World) -> None:
    """CONNECT is refused for being CONNECT, not only because its usual target is no path: a
    CONNECT naming ``/c/llm/…`` would otherwise ask the upstream to open a tunnel."""
    run = await w.broker_run(routes=ROUTES)
    assert (await w.broker_call(run, method="GET")).status == 200
    for method in ("CONNECT", "connect"):
        refused = await w.broker_call(run, "/c/llm/v1/messages", method=method)
        assert refused.code == "broker.request_form_refused", method
    relay = await w.relay.handle(
        BoxRequest(method="CONNECT", target="/v1/runs", source=BOX_ADDRESS, headers=[])
    )
    assert relay.code == "broker.request_form_refused"
    assert len(await w.forwarded("llm")) == 1 and w.gateway.seen == []


async def test_suspended_tenant_and_two_token_values_answer_token_invalid(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    two = await w.broker_call(run, headers=[("Authorization", "Bearer some-other-value")])
    assert two.code == "broker.token_invalid"
    w.identity.tenants[w.tenant("A")].state = "suspended"  # type: ignore[misc]
    suspended = await w.broker_call(run)
    assert (suspended.status, suspended.code) == (401, "broker.token_invalid")


async def test_token_in_query_refused_and_sigv4_route_only_for_bedrock(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    query = await w.broker_call(run, f"/c/llm/v1/messages?key={run.token}")
    assert query.code == "broker.request_form_refused"
    # P3-5e signs Bedrock (tests/broker/test_sigv4.py); a SigV4 route on any other protocol is
    # still not served, and nothing is forwarded.
    w.providers.routes["prv_llm"] = ProviderRoute(
        provider_id="prv_llm",
        base_url="https://bedrock-runtime.us-east-1.amazonaws.com",
        protocol="openai_chat",
        injection=SigV4Injection(region="us-east-1"),
    )
    sigv4 = await w.broker_call(run)
    assert sigv4.code == "broker.destination_not_bound"
    assert await w.forwarded("llm") == []


async def test_drain_waits_for_in_flight_calls_then_refuses_new_ones(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    hold = asyncio.Event()
    w.sinks["llm"].reply = Reply(200, [("content-type", "text/plain")], b"late", hold=hold)
    call = asyncio.create_task(w.broker_call(run))
    while not w.sinks["llm"].seen:
        await asyncio.sleep(0.01)

    async def release() -> None:
        await asyncio.sleep(0.2)
        hold.set()

    releaser = asyncio.create_task(release())
    in_flight = await w.broker.drain_run(w.tenant("A"), run.run_id, timeout=5.0)
    answer = await call
    await releaser

    assert in_flight == 1
    assert (answer.status, answer.body) == (200, b"late")  # drained, not cut
    after = await w.broker_call(run)
    assert (after.status, after.code) == (401, "broker.run_ended")
    assert len(w.sinks["llm"].seen) == 1


async def test_drain_cuts_what_is_still_in_flight_at_the_deadline(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    w.sinks["llm"].reply = Reply(
        200, [("content-type", "text/plain")], chunks=[b"first", b"never"], gap=30.0
    )
    request, _ = w.request(run)
    response = await w.broker.handle(request)
    body = response.body
    assert await body.__anext__() == b"first"
    rest = asyncio.create_task(body.__anext__())

    started = asyncio.get_running_loop().time()
    in_flight = await w.broker.drain_run(w.tenant("A"), run.run_id, timeout=0.2)
    elapsed = asyncio.get_running_loop().time() - started

    assert in_flight == 1
    assert 0.2 <= elapsed < 1.0  # the configured deadline, not some multi-second wait
    with pytest.raises(Exception) as cut:  # the body ends in an error, never a clean end
        await rest
    assert not isinstance(cut.value, StopAsyncIteration)


async def test_drain_never_waits_past_the_ten_second_cap(
    w: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller asking for a longer drain still gets at most the section 2 cap (here shortened
    to 0.2 s so the test does not wait ten)."""
    from oaf_runner.broker import core

    monkeypatch.setattr(core, "DRAIN_TIMEOUT_S", 0.2)
    run = await w.broker_run(routes=ROUTES)
    w.sinks["llm"].reply = Reply(200, [], b"never", hold=asyncio.Event())  # never released
    call = asyncio.create_task(w.broker_call(run))
    while not w.sinks["llm"].seen:
        await asyncio.sleep(0.01)
    loop = asyncio.get_running_loop()
    started = loop.time()

    await w.broker.drain_run(w.tenant("A"), run.run_id, timeout=30.0)

    assert loop.time() - started < 2.0
    async with asyncio.timeout(2.0):
        assert (await call).code == "broker.run_ended"


async def test_drain_cuts_a_call_still_waiting_for_the_upstream_head(w: World) -> None:
    """An upstream that never starts answering does not hold stop_box past its deadline."""
    run = await w.broker_run(routes=ROUTES)
    w.sinks["llm"].reply = Reply(200, [], b"never", hold=asyncio.Event())  # never released
    call = asyncio.create_task(w.broker_call(run))
    while not w.sinks["llm"].seen:
        await asyncio.sleep(0.01)
    loop = asyncio.get_running_loop()
    started = loop.time()

    in_flight = await w.broker.drain_run(w.tenant("A"), run.run_id, timeout=0.2)
    async with asyncio.timeout(2.0):
        answer = await call

    assert in_flight == 1
    assert loop.time() - started < 2.0
    assert (answer.status, answer.code) == (401, "broker.run_ended")


async def test_an_answer_closed_unread_releases_its_call(w: World) -> None:
    """The box went away before the body was read: the upstream connection and the in-flight
    slot are released, so a later drain has nothing to wait for."""
    run = await w.broker_run(routes=ROUTES)
    w.sinks["llm"].reply = Reply(200, [], chunks=[b"a", b"b"], gap=30.0)
    request, _ = w.request(run)
    response = await w.broker.handle(request)
    assert response.status == 200

    await response.aclose()

    loop = asyncio.get_running_loop()
    started = loop.time()
    assert await w.broker.drain_run(w.tenant("A"), run.run_id, timeout=5.0) == 0
    assert loop.time() - started < 1.0


async def test_coded_upstream_answer_and_oversize_target_refused(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    await w.upstream_answers(
        "llm", headers=[("content-encoding", "gzip")], body=b"\x1f\x8b-not-scanned"
    )
    coded = await w.broker_call(run)
    assert (coded.status, coded.code) == (502, "broker.upstream_unreachable")
    assert PROVIDER_SECRET.encode() not in coded.body
    await w.upstream_answers("llm", headers=[("content-encoding", "identity")], body=b"plain")
    assert (await w.broker_call(run)).body == b"plain"
    long = await w.broker_call(run, "/c/llm/v1/" + "a" * 9000)
    assert long.code == "broker.request_form_refused"


# --- the listener on the wire -------------------------------------------------------------------


async def test_listener_refuses_without_reading_the_body(w: World) -> None:
    """A refusal is answered while the declared body has not been sent at all."""
    server, port = await _listen(w)
    async with server:
        head = b"POST /c/llm/v1/messages HTTP/1.1\r\nHost: broker\r\nContent-Length: 100000\r\n\r\n"
        out = await _raw(port, head)
    assert out.startswith(b"HTTP/1.1 401 ")
    assert b"broker.token_invalid" in out and b"oaf-broker: " in out
    assert b"connection: close" in out.lower()


async def test_listener_sees_connect_and_absolute_form_as_sent(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    for row in w.tokens.rows.values():
        row["binding"] = BrokerBinding(box_address="127.0.0.1")
    server, port = await _listen(w)
    async with server:
        for line in (
            b"CONNECT llm.upstream.planted.test:80 HTTP/1.1",
            b"GET http://llm.upstream.planted.test/c/llm/v1/x HTTP/1.1",
            b"GET /c/llm/v1/%2e%2e/%2e%2e/x HTTP/1.1",
        ):
            out = await _raw(port, line + f"\r\nHost: b\r\nx-api-key: {run.token}\r\n\r\n".encode())
            assert out.startswith(b"HTTP/1.1 403 "), line
            assert b"broker.request_form_refused" in out, line
        out = await _raw(port, b"GET /c/llm/v1/x HTTP/1.1\r\nHost: b\r\nBad Header: x\r\n\r\n")
        assert out.startswith(b"HTTP/1.1 403 ") and b"broker.request_form_refused" in out
    assert await w.forwarded("llm") == []


async def test_listener_refuses_http_1_0(w: World) -> None:
    """HTTP/1.0 would frame a cut answer by closing, which reads as complete."""
    run = await w.broker_run(routes=ROUTES)
    for row in w.tokens.rows.values():
        row["binding"] = BrokerBinding(box_address="127.0.0.1")
    server, port = await _listen(w)
    async with server:
        ok = await _raw(
            port, f"GET /c/llm/v1/x HTTP/1.1\r\nHost: b\r\nx-api-key: {run.token}\r\n\r\n".encode()
        )
        old = await _raw(
            port, f"GET /c/llm/v1/x HTTP/1.0\r\nx-api-key: {run.token}\r\n\r\n".encode()
        )
    assert ok.startswith(b"HTTP/1.1 200 ")
    assert b" 403 " in old.split(b"\r\n")[0] and b"broker.request_form_refused" in old
    assert len(w.sinks["llm"].seen) == 1


async def test_listener_streams_chunks_as_they_arrive(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    for row in w.tokens.rows.values():
        row["binding"] = BrokerBinding(box_address="127.0.0.1")
    chunks = [b"data: %d\n\n" % i for i in range(4)]
    w.sinks["llm"].reply = Reply(
        200, [("content-type", "text/event-stream")], chunks=chunks, gap=0.1
    )
    server, port = await _listen(w)
    arrivals: list[float] = []
    received = b""
    async with server, httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as box:
        loop = asyncio.get_running_loop()
        async with box.stream(
            "POST", "/c/llm/v1/x", headers={"x-api-key": run.token}, json={"model": "planted"}
        ) as resp:
            async for part in resp.aiter_raw():
                arrivals.append(loop.time())
                received += part
    assert received == b"".join(chunks)
    assert len(arrivals) == len(chunks)
    assert arrivals[-1] - arrivals[0] >= 0.15


async def test_serve_broker_puts_the_broker_on_8080_and_the_relay_on_8081(w: World) -> None:
    """The ports are the contract's unless a test overrides them, and each port serves its own
    handler: ``/v1/`` through the relay port reaches the gateway, through the broker port it is
    refused before any token is found."""
    import inspect

    defaults = inspect.signature(serve_broker).parameters
    assert (defaults["broker_port"].default, defaults["relay_port"].default) == (8080, 8081)
    assert defaults["host"].default is inspect.Parameter.empty  # no wildcard by default

    listeners = await serve_broker(w.broker, w.relay, "127.0.0.1", broker_port=0, relay_port=0)
    async with listeners.broker, listeners.relay:
        relay_port = listeners.relay.sockets[0].getsockname()[1]
        broker_port = listeners.broker.sockets[0].getsockname()[1]
        request = b"GET /v1/runs HTTP/1.1\r\nHost: relay\r\nAuthorization: Bearer r\r\n\r\n"
        via_relay = await _raw(relay_port, request, wait=0.5)
        via_broker = await _raw(broker_port, request, wait=0.5)
    assert via_relay.startswith(b"HTTP/1.1 200 ")
    assert via_broker.startswith(b"HTTP/1.1 401 ") and b"broker.token_invalid" in via_broker
    assert len(w.gateway.seen) == 1


async def test_listener_source_is_the_connection_address(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)  # bound to BOX_ADDRESS, not loopback
    server, port = await _listen(w)
    async with server, httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as box:
        response = await box.post(
            "/c/llm/v1/x",
            headers={"x-api-key": run.token, "X-Forwarded-For": BOX_ADDRESS},
        )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "broker.source_mismatch"


async def test_the_listener_hands_its_own_address_to_the_request() -> None:
    """The refusal budget's key (``broker.ratelimit``): the address the request arrived on, which
    is the broker's address on that run's network, comes from the socket, not the request."""
    seen: list[tuple[str, str]] = []

    async def handler(request: BoxRequest) -> BoxResponse:
        seen.append((request.listener, request.source))
        return refusal("broker.token_invalid", "en")

    server = await serve(Listener(handler, max_body_bytes=1 << 20), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        await _raw(port, b"GET /c/x/ HTTP/1.1\r\nHost: forged.listener\r\n\r\n", wait=0.5)
    assert seen == [("127.0.0.1", "127.0.0.1")]


def _keyless(w: World, route_name: str) -> None:
    """Make the provider behind ``route_name`` a keyless kind, as M04 states one."""
    for provider_id, route in list(w.providers.routes.items()):
        if route_name in route.base_url or route_name in provider_id:
            w.providers.routes[provider_id] = route.model_copy(update={"injection": NoInjection()})
            return
    raise AssertionError(f"no provider route for {route_name}")


async def test_keyless_provider_call_goes_out_with_nothing_injected(w: World) -> None:
    """M04's route says the kind is keyless (``NoInjection``): the call is forwarded with no key
    header, no secret is read, and the box's token is not passed on."""
    run = await w.broker_run(routes=ROUTES)
    _keyless(w, "llm")
    reads: list[str] = []

    async def no_read(ctx: object, run_id: str, provider_id: str) -> object:
        reads.append(provider_id)
        raise ApiError("vault.secret_not_found", status=404)

    w.vault.credential_for_broker_provider = no_read  # type: ignore[method-assign,assignment]
    answer = await w.broker_call(run)

    assert answer.status == 200, answer.body
    (sent,) = await w.forwarded("llm")
    assert sent.header_values("x-api-key") == []
    assert all(run.token not in v for _, v in sent.headers)
    assert reads == []


async def test_keyed_provider_with_no_secret_is_still_refused(w: World) -> None:
    """A missing secret on a keyed route is never read as keyless."""
    run = await w.broker_run(routes=ROUTES)

    async def no_key(ctx: object, run_id: str, provider_id: str) -> object:
        raise ApiError("vault.secret_not_found", status=404)

    w.vault.credential_for_broker_provider = no_key  # type: ignore[method-assign,assignment]
    answer = await w.broker_call(run)

    assert (answer.status, answer.code) == (403, "broker.destination_not_bound")
    assert await w.forwarded("llm") == []


async def test_a_401_for_a_key_in_the_query_is_the_answer_and_nothing_is_retried(
    w: World,
) -> None:
    """oaf-runner#26: no refresh renews a key sent as a query parameter, whatever the route's
    ``auth`` says, so the service's 401 goes back as it came and the request is sent once."""
    route = RouteSpec(
        "web.search",
        "connection",
        auth="oauth",
        inject_header="api_key",
        inject_encoding="query",
        allowed=(AllowedRequest(method="GET", path="/search.json", query_keys=frozenset({"q"})),),
    )
    run = await w.broker_run(routes=(route,))
    await w.upstream_answers("web.search", status=401, body=b"no such key")
    answer = await w.broker_call(run, "/c/web.search/search.json?q=x", method="GET", body=b"")
    assert (answer.status, answer.body) == (401, b"no such key")
    assert len(await w.forwarded("web.search")) == 1
