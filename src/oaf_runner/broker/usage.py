# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Usage of record for every LLM call from a box (contract M10 section 3 *Usage of record*; ADR 0001
rule 7; rulings R2, R22, P2-G24).

The broker is the only source of record for calls from boxes. For each answered provider-route
call it writes one row through ``M04.record_usage``, under the run's own credential (the grant's
run credential hash, ruling R2), with what the broker derives itself:

* ``call_id``: the broker's id for the call, minted once per call and **the idempotency key** -- a
  retried record carries the same id and M04 stores it once;
* ``run_id`` and ``version_ref`` from M01's ``BrokerGrant``, never from the box;
* ``provider_id`` from the run's route binding;
* ``requested_model`` from the request body the broker read, and **the model that answered** and
  the token counts from the upstream's answer, JSON or a server-sent event stream;
* ``latency_ms`` and ``status``.

The step id and agent version are taken only as untrusted labels, from the box's ``OAF-Step-Id``
and ``OAF-Agent-Version`` headers, which the broker strips before forwarding; nothing is totalled,
limited or grouped on them.

**Every string in a row is checked twice before it leaves** (box-supplied ones and the answer's
model alike): it must match its field's format (:data:`MODEL_ID`, :data:`STEP_ID`,
:data:`AGENT_VERSION`), and it must not contain the call's secret, its injected forms or the broker
token, in any of the encodings the response redactor matches (``rules.encoded_forms``), in any
letter case, nor any other secret of the run (a way 3 secret injected into its box for another
connection, or one brokered on another of its calls), which the broker holds only as digests of
each encoded form (``rules.secret_digests``). A value that fails either is dropped (``""`` for
the requested model, ``None`` for the rest), never truncated or partly masked, so a box cannot use
a label or the model name to carry a credential into M04.

**Bedrock** (P3-5e). The requested model is the one in the path (``broker.steps`` reads it), since
a Converse body names none. A Converse answer is JSON whose ``usage`` counts are camel-case
(``inputTokens``, ``outputTokens``, ``cacheReadInputTokens``); a streamed one is AWS's binary event
stream (``application/vnd.amazon.eventstream``), whose ``metadata`` event carries the same
``usage``. Each frame's payload is read as JSON; its prelude says how long the frame is, and a
frame longer than :data:`MAX_SCAN_BYTES`, or a prelude that does not add up, stops the reading (the
call is still recorded, with what was found). Bedrock names no answering model, so
``answered_model`` stays ``None`` (unknown) and M04 prices the requested one.

**What is read of the answer.** Only the redacted bytes the box receives, so a secret the upstream
echoed cannot reach a usage row. At most :data:`MAX_SCAN_BYTES` of a JSON answer are kept for
this, and on an event stream at most that much of one line; past either bound the call is still
recorded, with what was found (``None`` for a count never seen: unknown, never estimated).

Worker rulings (the contract names the fields, not where each comes from):

- **An unknown requested model is the empty string.** ``requested_model`` is required by
  ``UsageRecordIn``; a request whose body names no ``model`` (or is not JSON) is recorded rather
  than dropped, because a call with no row is a call nobody pays attention to.
- **Latency is the whole call**, from the request reaching the broker to the end of the answer
  (or the cut), not the time to the upstream's first byte.
- **``status`` is ``ok`` for a 2xx answer read to its end**; anything else, a cut by the drain
  included, is ``error``.
"""

import json
import re
import struct
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from oaf_kernel.contracts.m04_providers import UsageRecordIn

from oaf_runner.broker.rules import HiddenForms, SecretDigest, carries_digest, encoded_forms

__all__ = [
    "AGENT_VERSION",
    "AWS_EVENT_STREAM",
    "LABEL_HEADERS",
    "MODEL_ID",
    "STEP_ID",
    "MAX_LABEL_CHARS",
    "MAX_SCAN_BYTES",
    "UsageMeter",
    "requested_model",
]

MAX_SCAN_BYTES = 1024 * 1024
AWS_EVENT_STREAM = "application/vnd.amazon.eventstream"
_PRELUDE = 12  # total length, headers length, prelude CRC: four bytes each
MAX_LABEL_CHARS = 200
# Field formats (worker ruling: M04 types these as plain strings). A provider model id: letters,
# digits and the separators real ids use (``gpt-4o-2024-08-06``, ``models/gemini-1.5-pro``,
# ``amazon.titan-text-express-v1:0``, ``meta-llama/Llama-3-70b``). A step id and an agent version:
# identifiers -- a kernel ``<prefix>_<hex>`` id, a step name, a version string.
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}")
STEP_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
AGENT_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,63}")
# The untrusted labels, lower-cased (section 3: ``oaf-`` labels, stripped before forwarding).
LABEL_HEADERS = {"oaf-step-id": "label_step_id", "oaf-agent-version": "label_agent_version"}


def clean(
    value: str | None,
    form: re.Pattern[str],
    hidden: Iterable[str],
    digests: Iterable[SecretDigest] = (),
    lowered: Sequence[str] | None = None,
) -> str | None:
    """``value`` if it matches ``form`` and carries none of ``hidden`` in any encoded form or
    letter case, nor any secret the run's ``digests`` stand for; otherwise ``None``. ``lowered``
    is every encoded form of ``hidden``, lower-cased (``HiddenForms.lowered``), when the caller
    already has them."""
    if value is None or not form.fullmatch(value):
        return None
    if carries_digest(value, digests):
        return None
    folded = value.lower()
    if lowered is not None:
        return None if any(f in folded for f in lowered) else value
    for secret in hidden:
        if secret and any(f.lower() in folded for f in encoded_forms(secret)):
            return None
    return value


def requested_model(body: bytes | None) -> str:
    """The ``model`` a provider request names, or ``""`` (see the module's rulings)."""
    if not body:
        return ""
    try:
        document = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return ""
    if isinstance(document, dict):
        model = document.get("model")
        if isinstance(model, str):
            return model[:MAX_LABEL_CHARS]
    return ""


def _count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _labels(headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for name, value in headers:
        key = LABEL_HEADERS.get(name.strip().lower())
        if key is not None and key not in found:
            found[key] = value[:MAX_LABEL_CHARS]
    return found


@dataclass(eq=False)
class UsageMeter:
    """One provider call's usage, filled as its answer streams past, recorded once."""

    call_id: str
    run_id: str
    version_ref: str
    provider_id: str
    requested_model: str
    labels: dict[str, str] = field(default_factory=dict)
    # The call's secret, its injected forms and the broker token: never in a row.
    hidden: tuple[str, ...] = field(default=(), repr=False)
    # Their encoded forms, lower-cased, worked out once for the call (``HiddenForms``).
    lowered: tuple[str, ...] | None = field(default=None, repr=False)
    # Every other secret of the run, as digests: injected into its box (way 3, from the runner)
    # or brokered on any of its calls. The run's own set, read when the row is built.
    digests: set[SecretDigest] = field(default_factory=set, repr=False)
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    started: float = 0.0
    status_code: int | None = None
    event_stream: bool = False
    aws_event_stream: bool = False
    answered_model: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_tokens: int | None = None
    complete: bool = False
    _buffer: bytearray = field(default_factory=bytearray, repr=False)
    _overflow: bool = False

    @classmethod
    def start(
        cls,
        *,
        call_id: str,
        run_id: str,
        version_ref: str,
        provider_id: str,
        body: bytes | None,
        headers: Sequence[tuple[str, str]],
        hidden: Iterable[str] = (),
        digests: set[SecretDigest] | None = None,
        clock: Callable[[], float] = time.monotonic,
        model: str | None = None,
        forms: HiddenForms | None = None,
    ) -> "UsageMeter":
        """``model`` is the requested model when the request names it outside the body (Bedrock's
        path); otherwise it is read from the body."""
        return cls(
            digests=digests if digests is not None else set(),
            hidden=tuple(h for h in hidden if h),
            lowered=forms.lowered if forms is not None else None,
            call_id=call_id,
            run_id=run_id,
            version_ref=version_ref,
            provider_id=provider_id,
            requested_model=model[:MAX_LABEL_CHARS] if model else requested_model(body),
            labels=_labels(headers),
            clock=clock,
            started=clock(),
        )

    def answered(self, status: int, headers: Iterable[tuple[str, str]]) -> None:
        """The upstream's head: its status, and whether the body is an event stream."""
        self.status_code = status
        for name, value in headers:
            if name.strip().lower() == "content-type":
                media = value.split(";")[0].strip().lower()
                self.event_stream = media == "text/event-stream"
                self.aws_event_stream = media == AWS_EVENT_STREAM

    def feed(self, chunk: bytes) -> None:
        """A redacted chunk of the answer, as the box receives it."""
        if self._overflow or not chunk:
            return
        self._buffer += chunk
        if self.aws_event_stream:
            self._frames()
            return
        if not self.event_stream:
            if len(self._buffer) > MAX_SCAN_BYTES:
                self._overflow = True
                self._buffer.clear()
            return
        *lines, rest = bytes(self._buffer).split(b"\n")
        for line in lines:
            self._event_line(line)
        self._buffer = bytearray(rest)
        if len(self._buffer) > MAX_SCAN_BYTES:  # one line past the bound: stop reading
            self._overflow = True
            self._buffer.clear()

    def finished(self) -> None:
        """The answer was read to its end (not cut)."""
        self.complete = True

    def _frames(self) -> None:
        """Every whole AWS event-stream frame in the buffer: prelude (total length, headers length,
        CRC), headers, payload, CRC. Only the payload is read, as JSON."""
        while len(self._buffer) >= _PRELUDE:
            total, headers = struct.unpack(">II", self._buffer[:8])
            if total > MAX_SCAN_BYTES or total < _PRELUDE + 4 or headers > total - _PRELUDE - 4:
                self._overflow = True  # not a frame this reads: stop, keep what was found
                self._buffer.clear()
                return
            if len(self._buffer) < total:
                return
            payload = bytes(self._buffer[_PRELUDE + headers : total - 4])
            del self._buffer[:total]
            if payload:
                self._document(payload)

    def _event_line(self, line: bytes) -> None:
        text = line.strip()
        if not text.startswith(b"data:"):
            return
        payload = text[5:].strip()
        if not payload or payload == b"[DONE]":
            return
        self._document(payload)

    def _document(self, payload: bytes) -> None:
        try:
            document = json.loads(payload)
        except (ValueError, UnicodeDecodeError):
            return
        if not isinstance(document, dict):
            return
        for part in (document, document.get("message"), document.get("response")):
            if not isinstance(part, dict):
                continue
            model = part.get("model")
            if self.answered_model is None and isinstance(model, str) and model:
                self.answered_model = model[:MAX_LABEL_CHARS]
            usage = part.get("usage")
            if isinstance(usage, dict):
                self._usage(usage)

    def _usage(self, usage: dict[str, Any]) -> None:
        # The latest count seen wins: a stream's closing event carries the final output count.
        for target, names in (
            ("input_tokens", ("input_tokens", "prompt_tokens", "inputTokens")),
            ("output_tokens", ("output_tokens", "completion_tokens", "outputTokens")),
        ):
            for name in names:
                value = _count(usage.get(name))
                if value is not None:
                    setattr(self, target, value)
                    break
        cached = _count(usage.get("cache_read_input_tokens"))
        if cached is None:
            cached = _count(usage.get("cacheReadInputTokens"))
        if cached is None:
            for details in ("prompt_tokens_details", "input_tokens_details"):
                nested = usage.get(details)
                if isinstance(nested, dict):
                    cached = _count(nested.get("cached_tokens"))
                    if cached is not None:
                        break
        if cached is not None:
            self.cached_tokens = cached

    def record(self) -> UsageRecordIn:
        """The row to write. Called once per call, whether the answer ended or was cut."""
        if self.aws_event_stream:
            pass  # only whole frames are read; a cut frame carries nothing that can be trusted
        elif not self.event_stream and self._buffer and not self._overflow:
            self._document(bytes(self._buffer))
        elif self.event_stream and self._buffer and not self._overflow:
            self._event_line(bytes(self._buffer))
        self._buffer.clear()
        ok = self.complete and self.status_code is not None and 200 <= self.status_code < 300
        labels = {
            "label_step_id": clean(
                self.labels.get("label_step_id"), STEP_ID, self.hidden, self.digests, self.lowered
            ),
            "label_agent_version": clean(
                self.labels.get("label_agent_version"),
                AGENT_VERSION,
                self.hidden,
                self.digests,
                self.lowered,
            ),
        }
        return UsageRecordIn(
            call_id=self.call_id,
            run_id=self.run_id,
            version_ref=self.version_ref,
            provider_id=self.provider_id,
            requested_model=clean(
                self.requested_model, MODEL_ID, self.hidden, self.digests, self.lowered
            )
            or "",
            answered_model=clean(
                self.answered_model, MODEL_ID, self.hidden, self.digests, self.lowered
            ),
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cached_tokens=self.cached_tokens,
            latency_ms=max(0, int((self.clock() - self.started) * 1000)),
            status="ok" if ok else "error",
            **labels,
        )
