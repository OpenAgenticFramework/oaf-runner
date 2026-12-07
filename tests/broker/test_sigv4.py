# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``sign_sigv4``: the broker signs Bedrock (oaf-runner#6, P3-5e; ADR 0001 rule 8; contract M10
section 3 *Routes*).

Three layers:

* the signer, byte for byte against botocore's ``SigV4Auth`` (the ADR's named signer, a test
  dependency here) over varied requests, and against AWS's published ``get-vanilla`` example;
* the real broker over a real local upstream standing in for the regional host: the box sends an
  unsigned request with its broker token only, the upstream checks the signature with botocore,
  sees no box-set signature material and no broker token, and the key pair is redacted from the
  answer;
* the usage of record for a Bedrock call: the requested model from the path, the counts from a
  Converse answer and from AWS's binary event stream.
"""

import binascii
import json
import struct
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import ModelPrice, ProviderRoute, SigV4Injection
from oaf_kernel.testing.m10_runner import RouteSpec

from oaf_runner.broker.rules import EchoSurvived, Redactor
from oaf_runner.broker.sigv4 import AwsKey, forwardable, sign_sigv4
from oaf_runner.broker.steps import ModelCall, model_call
from oaf_runner.broker.usage import UsageMeter

from ..broker_harness import PROVIDER_SECRET, BrokerRun, World, world

ACCESS_KEY_ID = "PLANTEDACCESSKEYID01"
SECRET_ACCESS_KEY = "planted/bedrock+secret/KEY0123456789abcdefgh"
REGION = "eu-west-3"
MODEL = "amazon.titan-text-express-v1:0"
MODEL_PATH = "/model/amazon.titan-text-express-v1%3A0/converse"
LLM = RouteSpec("llm", "provider", inject_header="x-api-key")
WHEN = datetime(2026, 11, 18, 12, 30, 5, tzinfo=UTC)


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


# --- the signer ---------------------------------------------------------------------------------


def _botocore(
    method: str,
    url: str,
    headers: list[tuple[str, str]],
    body: bytes,
    key: AwsKey,
    region: str,
    when: datetime,
    monkeypatch: pytest.MonkeyPatch,
    service: str = "bedrock",
) -> dict[str, str]:
    """What botocore's signer adds to the same request at the same instant."""
    monkeypatch.setattr("botocore.auth.get_current_datetime", lambda: when.replace(tzinfo=None))
    request = AWSRequest(method=method, url=url, data=body)
    for name, value in headers:
        request.headers[name] = value  # botocore's HTTPHeaders appends, as on the wire
    credentials = Credentials(key.access_key_id, key.secret_access_key, key.session_token)
    SigV4Auth(credentials, service, region).add_auth(request)
    return {k.lower(): v for k, v in request.headers.items()}


CASES: list[tuple[str, str, list[tuple[str, str]], bytes, str | None]] = [
    ("POST", MODEL_PATH, [("Content-Type", "application/json")], b'{"messages":[]}', None),
    (
        "POST",
        "/model/arn%3Aaws%3Abedrock%3Aeu-west-3%3A1%3Aprovisioned-model%2Fabc/converse-stream",
        [("content-type", "application/json"), ("Accept", "application/vnd.amazon.eventstream")],
        b'{"messages":[{"role":"user","content":[{"text":"hi"}]}]}',
        "planted-session-token-0001",
    ),
    ("GET", "/foundation-models", [("Accept", "application/json")], b"", None),
    (
        "POST",
        "/model/m/invoke?b=2&a=1&a=0",
        [("Content-Type", "application/json"), ("X-Amzn-Bedrock-Trace", "  ENABLED   now ")],
        b"{}",
        None,
    ),
    ("POST", "//model//m/./converse", [("content-type", "application/json")], b"{}", None),
]


@pytest.mark.parametrize(("method", "target", "headers", "body", "session"), CASES)
def test_signer_equals_botocore(
    method: str,
    target: str,
    headers: list[tuple[str, str]],
    body: bytes,
    session: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = AwsKey(ACCESS_KEY_ID, SECRET_ACCESS_KEY, session)
    host = f"bedrock-runtime.{REGION}.amazonaws.com"
    ours = dict(
        (n.lower(), v)
        for n, v in sign_sigv4(
            method=method,
            host=host,
            target=target,
            headers=headers,
            body=body,
            key=key,
            region=REGION,
            now=WHEN,
        )
    )
    theirs = _botocore(
        method, f"https://{host}{target}", headers, body, key, REGION, WHEN, monkeypatch
    )
    assert ours["authorization"] == theirs["authorization"]
    assert ours["x-amz-date"] == theirs["x-amz-date"] == "20261118T123005Z"
    assert ours.get("x-amz-security-token") == theirs.get("x-amz-security-token") == session


def test_signer_matches_aws_published_example() -> None:
    # AWS Signature Version 4 test suite, ``get-vanilla``.
    added = sign_sigv4(
        method="GET",
        host="example.amazonaws.com",
        target="/",
        headers=[],
        body=b"",
        key=AwsKey("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        region="us-east-1",
        service="service",
        now=datetime(2015, 8, 30, 12, 36, 0, tzinfo=UTC),
    )
    assert dict(added)["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date, "
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    )


def test_only_what_aws_needs_is_forwarded_and_nothing_the_signer_sets() -> None:
    kept = forwardable(
        [
            ("Content-Type", "application/json"),
            ("X-Amz-Date", "20000101T000000Z"),
            ("X-Amz-Security-Token", "box-token"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("Authorization", "AWS4-HMAC-SHA256 box"),
            ("User-Agent", "Boto3/1"),
            ("amz-sdk-invocation-id", "1"),
            ("X-Amzn-Bedrock-GuardrailIdentifier", "g1"),
            ("Accept", "application/json"),
        ]
    )
    assert [n.lower() for n, _ in kept] == [
        "content-type",
        "x-amzn-bedrock-guardrailidentifier",
        "accept",
    ]


def test_a_key_pair_is_never_shown() -> None:
    key = AwsKey(ACCESS_KEY_ID, SECRET_ACCESS_KEY, "tok")
    assert SECRET_ACCESS_KEY not in repr(key) and ACCESS_KEY_ID not in repr(key)
    with pytest.raises(ValueError):
        AwsKey(ACCESS_KEY_ID, "")


def test_bedrock_model_is_read_from_the_path() -> None:
    assert model_call("bedrock_converse", "POST", MODEL_PATH, b"{}") == ModelCall(MODEL, True)
    stream = "/model/amazon.titan-text-express-v1%3A0/converse-stream"
    assert model_call("bedrock_converse", "POST", stream, None) == ModelCall(MODEL, True)
    count = "/model/m1/count-tokens"
    assert model_call("bedrock_converse", "POST", count, b"{}") == ModelCall("m1", False)
    # No model in the path: not checkable, so refused as unpinned by the broker.
    assert model_call("bedrock_converse", "POST", "/converse", b'{"model":"m1"}') == ModelCall(
        None, True
    )
    assert model_call("bedrock_converse", "GET", "/foundation-models", None) is None


# --- the broker signs -----------------------------------------------------------------------------


async def _bedrock(w: World, *, fields: dict[str, str] | None = None) -> BrokerRun:
    """A run whose ``llm`` route is a Bedrock provider: M04 answers a ``sign_sigv4`` route for it,
    and M03 holds an access key pair for it, bound to the run."""
    run = await w.broker_run(routes=(LLM,))
    base_url = w.providers.routes["prv_llm"].base_url
    w.providers.routes["prv_llm"] = ProviderRoute(
        provider_id="prv_llm",
        base_url=base_url,
        protocol="bedrock_converse",
        injection=SigV4Injection(region=REGION),
    )
    # An access key pair; or, for the refusal, a secret of another shape (an API key).
    value = (
        SecretValue(kind="api_key", fields=fields)
        if fields is not None
        else SecretValue(
            kind="aws_access_key",
            fields={"access_key_id": ACCESS_KEY_ID, "secret_access_key": SECRET_ACCESS_KEY},
        )
    )
    admin = await w._admin("A")  # type: ignore[attr-defined]
    secret = await w.vault.create_secret(admin, f"bedrock-{run.run_id}", value)
    w.vault.bind_provider(run.run_id, "prv_llm", secret.id)
    return run


BOX_HEADERS = [
    ("Content-Type", "application/json"),
    ("User-Agent", "Boto3/1.40 md/Botocore#1.40"),
    ("X-Amz-Date", "20000101T000000Z"),
    ("X-Amz-Security-Token", "box-planted-session"),
    ("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD"),
    ("OAF-Step-Id", "step_1"),
]


async def test_bedrock_request_signed_by_broker_and_unsigned_in_box(
    w: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = await _bedrock(w)
    body = json.dumps({"messages": [{"role": "user", "content": [{"text": "hi"}]}]}).encode()
    # The upstream echoes both halves of the key pair: the box must see neither.
    echo = f"{ACCESS_KEY_ID} {SECRET_ACCESS_KEY}".encode()
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "application/json")],
        body=b'{"usage":{"inputTokens":7,"outputTokens":3},"echo":"' + echo + b'"}',
    )
    answer = await w.broker_call(run, f"/c/llm{MODEL_PATH}", headers=BOX_HEADERS, body=body)
    assert answer.code is None and answer.status == 200
    assert ACCESS_KEY_ID.encode() not in answer.body
    assert SECRET_ACCESS_KEY.encode() not in answer.body

    (seen,) = await w.forwarded("llm")
    names = [n.lower() for n, _ in seen.headers]
    assert seen.path == MODEL_PATH and seen.body == body
    # Nothing of the box's signature material, credential or labels reached AWS.
    assert seen.header_values("x-amz-security-token") == []
    assert seen.header_values("x-amz-content-sha256") == []
    assert seen.header_values("user-agent") == []
    assert not any(n.startswith("oaf-") for n in names)
    assert all(run.token not in v for _, v in seen.headers)
    assert names.count("authorization") == 1 and names.count("x-amz-date") == 1
    (authorization,) = seen.header_values("authorization")
    (stamp,) = seen.header_values("x-amz-date")
    assert stamp != "20000101T000000Z"
    assert authorization.startswith(
        f"AWS4-HMAC-SHA256 Credential={ACCESS_KEY_ID}/{stamp[:8]}/{REGION}/bedrock/aws4_request, "
    )
    assert SECRET_ACCESS_KEY not in authorization

    # The upstream checks the signature as AWS does: botocore re-signs what it received.
    signed = authorization.split("SignedHeaders=")[1].split(",")[0].split(";")
    received = [(n, v) for n, v in seen.headers if n.lower() in signed and n.lower() != "host"]
    host = next(v for n, v in seen.headers if n.lower() == "host")
    when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    expected = _botocore(
        "POST",
        f"http://{host}{seen.path}",
        [(n, v) for n, v in received if n.lower() != "x-amz-date"],
        seen.body,
        AwsKey(ACCESS_KEY_ID, SECRET_ACCESS_KEY),
        REGION,
        when,
        monkeypatch,
    )
    assert expected["authorization"] == authorization
    assert "host" in signed and "content-type" in signed

    # Usage of record: the model from the path (Bedrock's body names none), Converse's counts.
    ((record, _hash),) = w.usage.rows.values()
    assert (record.requested_model, record.answered_model) == (MODEL, None)
    assert (record.input_tokens, record.output_tokens) == (7, 3)
    assert record.label_step_id == "step_1"


async def test_bedrock_key_never_a_header_value_the_box_can_name(w: World) -> None:
    """The broker-token injection header of the old route kind is not set on a SigV4 route, and the
    provider's api_key style secret is never sent: only the signature carries the key."""
    run = await _bedrock(w)
    await w.broker_call(run, f"/c/llm{MODEL_PATH}", headers=BOX_HEADERS, body=b"{}")
    (seen,) = await w.forwarded("llm")
    assert seen.header_values("x-api-key") == []
    assert all(PROVIDER_SECRET not in v and SECRET_ACCESS_KEY not in v for _, v in seen.headers)


async def test_a_bedrock_route_without_a_key_pair_forwards_nothing(w: World) -> None:
    run = await _bedrock(w, fields={"api_key": "sk-not-a-pair"})
    answer = await w.broker_call(run, f"/c/llm{MODEL_PATH}", headers=BOX_HEADERS, body=b"{}")
    assert answer.code == "broker.destination_not_bound" and not answer.upstream_called
    assert await w.forwarded("llm") == []


async def test_bedrock_calls_are_held_to_max_spend(w: World) -> None:
    """A Bedrock call reserves its body's bytes and ``inferenceConfig.maxTokens`` at M04's price
    for the model in the path; a body with no ``maxTokens`` cannot be bounded and is refused."""
    run = await _bedrock(w)
    _reopen_with_spend(w, run, Decimal("0.002"))
    w.usage.prices[("prv_llm", MODEL)] = ModelPrice(
        price_per_input_token=Decimal("0.000001"),
        price_per_output_token=Decimal("0.00001"),
        price_per_cached_token=None,
    )
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "application/json")],
        body=b'{"usage":{"inputTokens":10,"outputTokens":100}}',
    )
    body = b'{"inferenceConfig":{"maxTokens":100},"messages":[]}'
    target = f"/c/llm{MODEL_PATH}"
    unbounded = await w.broker_call(run, target, body=b'{"messages":[]}')
    assert unbounded.code == "broker.max_spend_reached"
    assert (await w.broker_call(run, target, body=body)).code is None  # 0.00101 recorded
    # 0.00101 + (52 bytes x 0.000001 + 100 x 0.00001 = 0.001052) passes 0.002: refused.
    refused = await w.broker_call(run, target, body=body)
    assert refused.code == "broker.max_spend_reached" and not refused.upstream_called
    assert len(await w.forwarded("llm")) == 1
    assert ("run", "prv_llm", MODEL) in w.usage.price_calls  # the path's model, decoded


async def test_a_secret_in_an_event_stream_frame_cuts_the_answer_unrewritten(w: World) -> None:
    """Review round 1 of oaf-runner#73: AWS's event stream is framed with lengths and CRCs, so a
    hidden value found in a frame is not byte-redacted (that would leave a frame whose CRC no
    longer matches). The broker cuts the answer: the box gets the frames before it, unchanged,
    and never the frame with the secret."""
    run = await _bedrock(w)
    clean = _frame("contentBlockDelta", {"delta": {"text": "hello"}, "contentBlockIndex": 0})
    leaking = _frame("contentBlockDelta", {"delta": {"text": f"key {SECRET_ACCESS_KEY}"}})
    await w.upstream_answers(
        "llm",
        headers=[("content-type", "application/vnd.amazon.eventstream")],
        chunks=[clean, leaking, _frame("messageStop", {"stopReason": "end_turn"})],
    )
    request, _ = w.request(
        run, "/c/llm/model/amazon.titan-text-express-v1%3A0/converse-stream", body=b"{}"
    )
    response = await w.broker.handle(request)
    assert response.code is None
    received = b""
    with pytest.raises(EchoSurvived):
        async for chunk in response.body:
            received += chunk
    await response.aclose()
    assert SECRET_ACCESS_KEY.encode() not in received
    assert b"[REDACTED" not in received.upper() and received == clean[: len(received)]
    assert clean.startswith(received)  # nothing rewritten: what passed is the clean frame


def test_a_secret_in_a_framed_body_is_refused_not_rewritten() -> None:
    hidden = [SECRET_ACCESS_KEY]
    framed = Redactor(hidden, refuse_on_match=True)
    with pytest.raises(EchoSurvived):
        framed.feed(_frame("x", {"text": SECRET_ACCESS_KEY}))
    split = Redactor(hidden, refuse_on_match=True)
    frame = _frame("x", {"text": SECRET_ACCESS_KEY})
    cut = frame.index(SECRET_ACCESS_KEY.encode()) + 5
    with pytest.raises(EchoSurvived):
        split.feed(frame[:cut])
        split.feed(frame[cut:])
        split.finish()
    plain = Redactor(hidden)  # every other body is still redacted in place
    assert SECRET_ACCESS_KEY.encode() not in plain.feed(frame) + plain.finish()


def _reopen_with_spend(w: World, run: BrokerRun, max_spend: Decimal) -> None:
    from pydantic import SecretStr

    from oaf_runner.broker.steps import ModelLimits

    from ..broker_harness import HARNESS_LIMITS

    bindings, free = w._bindings[run.run_id]  # type: ignore[attr-defined]
    w.broker.open_run(
        w._runs[run.run_id].tenant_id,  # type: ignore[attr-defined]
        run.run_id,
        bindings,
        free,
        broker_token=SecretStr(run.token),
        model_limits=ModelLimits(
            max_steps=HARNESS_LIMITS.max_steps,
            models=frozenset(),
            any_model=True,
            max_spend=max_spend,
        ),
    )


# --- AWS's binary event stream ----------------------------------------------------------------


def _frame(event: str, payload: dict[str, Any]) -> bytes:
    """One ``application/vnd.amazon.eventstream`` message, as Bedrock's ConverseStream sends."""
    headers = b""
    for name, value in ((":event-type", event), (":message-type", "event")):
        raw = value.encode()
        headers += bytes([len(name)]) + name.encode() + b"\x07" + struct.pack(">H", len(raw)) + raw
    data = json.dumps(payload).encode()
    total = 12 + len(headers) + len(data) + 4
    prelude = struct.pack(">II", total, len(headers))
    prelude += struct.pack(">I", binascii.crc32(prelude))
    message = prelude + headers + data
    return message + struct.pack(">I", binascii.crc32(message))


async def test_bedrock_event_stream_usage_is_recorded_through_the_broker(w: World) -> None:
    run = await _bedrock(w)
    stream = (
        _frame("messageStart", {"role": "assistant"})
        + _frame("contentBlockDelta", {"delta": {"text": "hello"}, "contentBlockIndex": 0})
        + _frame("messageStop", {"stopReason": "end_turn"})
        + _frame(
            "metadata",
            {"usage": {"inputTokens": 21, "outputTokens": 9, "cacheReadInputTokens": 4}},
        )
    )
    # Split across chunks at awkward places, frames and preludes cut in two.
    pieces = [stream[:5], stream[5:40], stream[40:41], stream[41:]]
    await w.upstream_answers(
        "llm", headers=[("content-type", "application/vnd.amazon.eventstream")], chunks=pieces
    )
    target = "/c/llm/model/amazon.titan-text-express-v1%3A0/converse-stream"
    answer = await w.broker_call(run, target, body=b"{}")
    assert answer.code is None and answer.body == stream  # passed through unchanged
    ((record, _hash),) = w.usage.rows.values()
    assert record.requested_model == MODEL
    assert (record.input_tokens, record.output_tokens, record.cached_tokens) == (21, 9, 4)


def test_an_event_stream_frame_that_does_not_add_up_stops_the_reading() -> None:
    meter = UsageMeter.start(
        call_id="call_1",
        run_id="run_1",
        version_ref="ver_1",
        provider_id="prv_1",
        body=b"{}",
        headers=[],
        model=MODEL,
    )
    meter.answered(200, [("content-type", "application/vnd.amazon.eventstream")])
    good = _frame("metadata", {"usage": {"inputTokens": 2, "outputTokens": 1}})
    meter.feed(good)
    meter.feed(struct.pack(">II", 2**31, 0) + b"\x00" * 8)  # a length past the bound
    meter.feed(_frame("metadata", {"usage": {"inputTokens": 99, "outputTokens": 99}}))
    meter.finished()
    record = meter.record()
    assert (record.input_tokens, record.output_tokens) == (2, 1)
    assert record.requested_model == MODEL and record.status == "ok"
