# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's header, request-form and response rules (contract M10 section 3).

Pure functions over ``(name, value)`` pairs, shared by the broker and the API relay:

* the request form both listeners apply (origin-form only, no ``CONNECT``, no ``..`` after
  percent-decoding, no CR or LF in a header, a header-size cap);
* where the broker token is read from, and what is stripped before anything is forwarded;
* the response-header allowlist, and a redactor that removes the injected value (and the broker
  token) from a response streamed in chunks of any size, in plain text and in the reversible
  encodings an upstream could echo it in (``encoded_forms``).

Names are compared trimmed, lower-cased and with ``_`` read as ``-``, so a header a server would
fold into ``OAF-On-Behalf-Of`` is stripped as that header.
"""

import base64
import codecs
import hashlib
import re
from collections.abc import Iterable, Sequence
from urllib.parse import quote, quote_plus, unquote

from oaf_kernel.contracts.m10_runner import MAX_HEADER_BYTES

__all__ = [
    "CONNECTION_REQUEST_HEADERS",
    "CREDENTIAL_HEADERS",
    "HOP_BY_HOP",
    "RESPONSE_HEADER_ALLOWLIST",
    "RESPONSE_HEADER_PREFIXES",
    "TOKEN_HEADERS",
    "FormRefused",
    "Header",
    "MARKER",
    "EchoSurvived",
    "Redactor",
    "Unscannable",
    "body_charset",
    "SecretDigest",
    "carries_digest",
    "encoded_forms",
    "hash_token",
    "secret_digests",
    "header_size",
    "norm",
    "origin_form",
    "presented_tokens",
    "response_headers",
    "strip_for_relay",
    "strip_for_upstream",
    "traverses",
]

Header = tuple[str, str]

# Section 3 *Stripping*: the incoming credential headers. The broker token is read from the two
# headers an SDK's key setting fills (ADR 0019 rule 2), and stripped wherever else it appears.
CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "proxy-authorization", "cookie"})
TOKEN_HEADERS = ("authorization", "x-api-key")
# Section 3 *Stripping*: the response-header allowlist, and the rate-limit prefixes.
RESPONSE_HEADER_ALLOWLIST = frozenset(
    {
        "content-type",
        "content-length",
        "content-encoding",
        "cache-control",
        "etag",
        "last-modified",
        "location",
        "retry-after",
        "x-request-id",
    }
)
RESPONSE_HEADER_PREFIXES = ("x-ratelimit-", "anthropic-ratelimit-")
# Slice 2 (S10-3): the only request headers a connection route forwards, after stripping. Git smart
# HTTP needs ``Git-Protocol`` (protocol v2), ``Content-Type`` (``application/x-git-*-request``) and
# ``Accept``; ``Content-Encoding`` carries git's gzip on ``git-upload-pack`` (a push with one is
# refused before this); the GitHub API reads ``Accept``, ``Content-Type`` and its version header.
# Everything else a box sends -- a header an upstream could route, trust or log by -- is dropped.
CONNECTION_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-encoding",
        "content-type",
        "git-protocol",
        "user-agent",
        "x-github-api-version",
    }
)
# The connection's own framing: never forwarded in either direction, the server sets its own.
HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "expect",
        "accept-encoding",  # the broker asks for identity, so the redaction scan sees plain bytes
    }
)
# Headers that name a host, a client or a URL an upstream could route or trust by.
FORWARDING_HEADERS = frozenset(
    {
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "x-host",
        "x-original-host",
        "x-original-url",
        "x-rewrite-url",
        "true-client-ip",
    }
)
_PLATFORM_PREFIX = "oaf-"  # OAF-On-Behalf-Of, OAF-Service-Token, the C50 header, the oaf- labels

_BAD_TARGET_CHARS = re.compile(r"[\x00-\x20\x7f\\#]")
_CRLF = re.compile(r"[\r\n]")
_BEARER = re.compile(r"bearer\s+", re.IGNORECASE)
_DECODE_ROUNDS = 3
MAX_TARGET_CHARS = 8_192  # a request-target above this is refused, never scanned or forwarded
# An encoded form shorter than this is not redacted on its own: too likely to be ordinary text.
_MIN_FORM_CHARS = 8
#: What a redacted form becomes (oaf-runner#63 round 1). Not the kernel's ``[secret]``, whose word
#: a credential can contain in another case; whatever the marker, the check after redaction
#: (:class:`EchoSurvived`) refuses an answer in which any hidden form is still found.
MARKER = b"[redacted]"
# Charsets in which ASCII stays one ASCII byte per character, so the byte forms the redactor
# replaces are the bytes on the wire; the codec the check decodes with.
_ASCII_SAFE_CHARSETS = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "us-ascii": "utf-8",
    "ascii": "utf-8",
    "iso-8859-1": "latin-1",
    "latin-1": "latin-1",
    "latin1": "latin-1",
}


class EchoSurvived(Exception):
    """A hidden value is still found after redaction: the answer is refused, never passed."""


class Unscannable(Exception):
    """The body declares a charset the redactor cannot match in: the answer is refused."""


class FormRefused(Exception):
    """The request form is refused: 403 ``broker.request_form_refused``."""


def norm(name: str) -> str:
    """A header name as every comparison here reads it."""
    return name.strip().lower().replace("_", "-")


def hash_token(value: str) -> str:
    """sha256 of a bearer value, the key M01 looks a broker token up by."""
    return hashlib.sha256(value.encode()).hexdigest()


# A secret as the broker may keep it beyond one call: the length and sha256 of one of its encoded
# forms, lower-cased. Never the value.
SecretDigest = tuple[int, str]


def secret_digests(value: str) -> set[SecretDigest]:
    """Every encoded form of ``value`` (``encoded_forms``) as a digest, for ``carries_digest``."""
    if not value:
        return set()
    return {(len(f), hash_token(f.lower())) for f in encoded_forms(value) if f}


def carries_digest(text: str, digests: Iterable[SecretDigest]) -> bool:
    """Whether ``text``, in any letter case, contains a value whose digest is in ``digests``.
    Every window of every known length is hashed: for the short strings a usage row holds."""
    known = set(digests)
    if not known or not text:
        return False
    folded = text.lower()
    hashes = {digest for _, digest in known}
    for length in {length for length, _ in known}:
        for start in range(len(folded) - length + 1):
            if hash_token(folded[start : start + length]) in hashes:
                return True
    return False


def header_size(headers: Sequence[Header]) -> int:
    return sum(len(n.encode()) + len(v.encode()) for n, v in headers)


def traverses(path: str) -> bool:
    """A ``..`` or ``..;…`` segment after up to three rounds of percent-decoding, with ``/`` and
    ``\\`` both read as separators. Still changing after the rounds allowed is refused too."""
    current = path
    for _ in range(_DECODE_ROUNDS + 1):
        segments = re.split(r"[/\\]", current)
        if ".." in segments or any(s.startswith("..;") for s in segments):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return True


def origin_form(
    method: str, target: str, headers: Sequence[Header], max_header_bytes: int = MAX_HEADER_BYTES
) -> tuple[str, str | None]:
    """The request-form rules of both listeners; returns ``(path, query or None)``.

    Refused: ``CONNECT`` or a method that is not a plain token, absolute-form, authority-form,
    asterisk-form and scheme-relative targets, a target holding a space, control character, ``\\``
    or ``#`` or longer than ``MAX_TARGET_CHARS``, CR or LF in any header, and headers above
    ``max_header_bytes`` together.
    """
    if method.upper() == "CONNECT" or not method.isalpha() or not method.isascii():
        raise FormRefused
    if header_size(headers) > max_header_bytes:
        raise FormRefused
    if any(_CRLF.search(n) or _CRLF.search(v) for n, v in headers):
        raise FormRefused
    if not target.startswith("/") or target.startswith("//"):
        raise FormRefused
    if _BAD_TARGET_CHARS.search(target) or not target.isascii() or len(target) > MAX_TARGET_CHARS:
        raise FormRefused
    path, sep, query = target.partition("?")
    return path, (query if sep else None)


def presented_tokens(headers: Sequence[Header]) -> set[str]:
    """Every distinct value in the token headers, ``Bearer`` taken off ``Authorization``."""
    values: set[str] = set()
    for name, value in headers:
        lname = norm(name)
        if lname not in TOKEN_HEADERS:
            continue
        candidate = _BEARER.sub("", value, count=1) if lname == "authorization" else value
        if candidate.strip():
            values.add(candidate.strip())
    return values


def carries(text: str, needles: Iterable[str]) -> bool:
    """Whether any of ``needles`` appears in ``text``, in any letter case, after up to three rounds
    of percent-decoding (``+`` read as a space). Encoded deeper than that is treated as carrying."""
    folded = [n.lower() for n in needles if n]
    if not folded:
        return False
    current = text
    for _ in range(_DECODE_ROUNDS + 1):
        lowered = current.lower()
        if any(n in lowered for n in folded):
            return True
        decoded = unquote(current.replace("+", " "))
        if decoded == current:
            return False
        current = decoded
    return True


def strip_for_upstream(
    headers: Sequence[Header], inject_header: str | None, tokens: Iterable[str]
) -> list[Header]:
    """What the broker forwards: no credential header, no token header, no route injection header,
    no ``OAF-*`` header, no framing or forwarding header, and no header carrying a broker token
    anywhere in its value. Case-insensitive; every duplicate is dropped."""
    drop = CREDENTIAL_HEADERS | set(TOKEN_HEADERS) | HOP_BY_HOP | FORWARDING_HEADERS
    if inject_header is not None:
        drop = drop | {norm(inject_header)}
    secrets = [t for t in tokens if t]
    kept: list[Header] = []
    for name, value in headers:
        lname = norm(name)
        if lname in drop or lname.startswith((_PLATFORM_PREFIX, "proxy-", "x-forwarded-")):
            continue
        if carries(f"{name}: {value}", secrets):
            continue
        kept.append((name, value))
    return kept


def strip_for_relay(headers: Sequence[Header]) -> list[Header]:
    """What the relay forwards: every ``OAF-*`` header, the box's ``Host``, the framing headers and
    every forwarding header are dropped; the box's own run token passes untouched."""
    kept: list[Header] = []
    for name, value in headers:
        lname = norm(name)
        if lname in HOP_BY_HOP or lname in FORWARDING_HEADERS:
            continue
        if lname.startswith((_PLATFORM_PREFIX, "proxy-", "x-forwarded-")):
            continue
        kept.append((name, value))
    return kept


def _allowed(name: str) -> bool:
    lname = name.lower()
    return lname in RESPONSE_HEADER_ALLOWLIST or lname.startswith(RESPONSE_HEADER_PREFIXES)


def _base64_cores(raw: bytes) -> list[str]:
    """The base64 characters that encode only ``raw``'s bytes, for each of the three offsets
    ``raw`` can start at inside a longer encoded text; standard and URL-safe alphabets."""
    cores: list[str] = []
    for offset in range(3):
        encoded = base64.b64encode(b"\0" * offset + raw + b"\0\0").decode("ascii")
        first = -(-8 * offset // 6)  # the first character whose six bits all come from raw
        last = 8 * (offset + len(raw)) // 6
        core = encoded[first:last]
        cores += [core, core.replace("+", "-").replace("/", "_")]
    return cores


def encoded_forms(value: str) -> list[str]:
    """``value`` and the reversible encodings an upstream could echo it in, longest first.

    Plain; percent-encoded (only the reserved characters, and every byte, in either hex case;
    ``+`` for a space); JSON ``\\uXXXX`` for every character, in either hex case, and ``\\/``;
    hexadecimal in either case; base64 and base64url at any offset. The redactor and the header
    filter compare in any ASCII letter case, so mixed-case hex and percent escapes, and a value
    echoed upper- or lower-cased, are matched too. Not covered, and recorded as such: a form
    mixing encodings within one value, and encodings nested more than once. The redactor matches
    exactly this list, so the list is the boundary.
    """
    raw = value.encode()
    forms = {
        value,
        quote(value, safe=""),
        quote_plus(value, safe=""),
        "".join(f"%{b:02X}" for b in raw),
        "".join(f"%{b:02x}" for b in raw),
        "".join(f"\\u{ord(c):04x}" for c in value),
        "".join(f"\\u{ord(c):04X}" for c in value),
        value.replace("/", "\\/"),
        raw.hex(),
        raw.hex().upper(),
        *_base64_cores(raw),
    }
    for form in list(forms):
        lowered_escapes = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), form)
        forms.add(lowered_escapes)
    kept = {f for f in forms if f and (f == value or len(f) >= _MIN_FORM_CHARS)}
    return sorted(kept, key=lambda f: (-len(f), f))


def _all_forms(hidden: Iterable[str]) -> list[str]:
    forms = {form for h in hidden if h for form in encoded_forms(h)}
    return sorted(forms, key=lambda f: (-len(f), f))


def _replace_folded(data: bytes, needles: Sequence[bytes]) -> bytes:
    """``data`` with every occurrence of each of ``needles`` (lower-cased) replaced by
    :data:`MARKER`, compared in any ASCII letter case. Overlapping matches are redacted as their
    union, so no part of a value survives because a shorter form matched first."""
    folded = data.lower()
    spans: list[tuple[int, int]] = []
    for needle in needles:
        start = folded.find(needle)
        while start != -1:
            spans.append((start, start + len(needle)))
            start = folded.find(needle, start + 1)
    if not spans:
        return data
    spans.sort()
    out = bytearray()
    pos = 0
    for start, end in spans:
        if start < pos:  # inside, or overlapping, the span already redacted
            pos = max(pos, end)
            continue
        out += data[pos:start] + MARKER
        pos = end
    out += data[pos:]
    return bytes(out)


class HiddenForms:
    """Every encoded form of one call's hidden values, worked out once for the call and shared by
    the header filter, the body redactor and the usage-row check (oaf-runner#6: the load test
    found ``encoded_forms`` run a few dozen times per call). Held by the call only, never cached
    past it; its ``repr`` shows nothing."""

    __slots__ = ("folded", "lowered", "texts")

    def __init__(self, hidden: Iterable[str]) -> None:
        forms = _all_forms(hidden)
        #: Lower-cased bytes, longest first: what the redactor and the header filter replace.
        self.folded: list[bytes] = sorted(
            {f.encode().lower() for f in forms}, key=len, reverse=True
        )
        #: Unicode case-folded, longest first: the check after redaction.
        self.texts: list[str] = sorted({f.casefold() for f in forms}, key=len, reverse=True)
        #: ASCII lower-cased: the usage-row check (``usage.clean``).
        self.lowered: tuple[str, ...] = tuple(sorted({f.lower() for f in forms}, key=len))

    def __repr__(self) -> str:
        return f"HiddenForms({len(self.folded)} forms)"


def _carries_text(text: str, forms: Sequence[str]) -> bool:
    folded = text.casefold()
    return any(form in folded for form in forms)


def body_charset(headers: Sequence[Header]) -> str | None:
    """The codec the response body is checked in: the ``charset`` its ``Content-Type`` declares,
    ``None`` when it declares none (the check then reads it as UTF-8 **and** as Latin-1). Only
    charsets that keep ASCII as ASCII bytes are admitted, because the redactor replaces byte forms;
    any other is :class:`Unscannable` and the answer is refused, never passed unchecked."""
    declared = None
    for name, value in headers:
        if norm(name) == "content-type":
            for param in value.split(";")[1:]:
                key, _, charset = param.partition("=")
                if key.strip().lower() == "charset":
                    declared = charset.strip().strip('"').lower()
    if declared is None:
        return None
    codec = _ASCII_SAFE_CHARSETS.get(declared)
    if codec is None:
        raise Unscannable
    return codec


def response_headers(
    headers: Sequence[Header], hidden: Sequence[str], forms: HiddenForms | None = None
) -> list[Header]:
    """The upstream's headers the box may see: the allowlist only, every value redacted of each
    hidden value in every form ``encoded_forms`` names, in any letter case (a ``Location`` carries
    a key percent-encoded as readily as plain). A header whose **name** carries one is dropped
    whole: the rate-limit prefixes admit names an upstream chooses.

    After redaction every kept name and value is checked again, Unicode case-folded and read both
    as Latin-1 and as UTF-8; a hidden form still found raises :class:`EchoSurvived`, and the broker
    refuses the whole answer.

    ``content-length`` is dropped as well: redaction can change the body's length, so the listener
    frames the streamed body itself. ``forms`` is ``hidden``'s :class:`HiddenForms` when the
    caller already has them."""
    shared = forms if forms is not None else HiddenForms(hidden)
    forms_bytes, texts = shared.folded, shared.texts
    out: list[Header] = []
    for name, value in headers:
        if not _allowed(name) or name.lower() == "content-length":
            continue
        raw_name = name.encode("latin-1", errors="replace")
        if forms_bytes and _replace_folded(raw_name, forms_bytes) != raw_name:
            continue
        raw = _replace_folded(value.encode("latin-1", errors="replace"), forms_bytes)
        for text in (name, raw.decode("latin-1"), raw.decode("utf-8", errors="replace")):
            if texts and _carries_text(text, texts):
                raise EchoSurvived
        out.append((name, raw.decode("latin-1")))
    return out


class Redactor:
    """Replaces every occurrence of each hidden value, in each of its ``encoded_forms`` and in any
    ASCII letter case, in a stream of chunks; then checks what it emits.

    It holds back the longest tail of what it has seen that is the start of a hidden form, so a
    form split across two chunks is still found; ``finish`` releases the rest. A compressed echo
    is not matched, which is why the broker asks the upstream for ``identity`` and refuses a coded
    answer.

    **The check after redaction** (oaf-runner#63 round 1). ``bytes.lower`` folds ASCII only, so
    what the redactor emits is also decoded in the body's charset (:func:`body_charset`,
    undecodable bytes replaced, so a binary body such as a git pack is still read; a body that
    declares none is decoded both as UTF-8 and as Latin-1, which decodes every byte) and searched,
    Unicode case-folded, for every hidden form, across chunk boundaries. A form found there -- a
    value echoed in a non-ASCII case variant, or a value the marker itself contains -- raises
    :class:`EchoSurvived`: the broker cuts the answer rather than pass it.
    """

    def __init__(
        self,
        hidden: Iterable[str],
        charset: str | None = None,
        forms: HiddenForms | None = None,
        *,
        refuse_on_match: bool = False,
    ) -> None:
        shared = forms if forms is not None else HiddenForms(list(hidden))
        # A framed binary body (AWS's event stream: each frame carries its own lengths and CRCs)
        # is never rewritten: a hidden form found in it raises EchoSurvived and the broker cuts
        # the answer (review round 1 of oaf-runner#73).
        self._refuse = refuse_on_match
        self._hidden = shared.folded
        self._texts = shared.texts
        self._keep = max((len(v) for v in self._hidden), default=1) - 1
        self._text_keep = max((len(t) for t in self._texts), default=1) - 1
        # The hidden forms by their first byte: a held tail starts with the first byte of a form,
        # so only the positions holding one are candidates (oaf-runner#6: the load test found the
        # tail search, every size against every form, was most of the broker's time per chunk).
        self._by_first: dict[int, tuple[bytes, ...]] = {}
        for value in self._hidden:
            if value:
                self._by_first[value[0]] = (*self._by_first.get(value[0], ()), value)
        self._firsts = (
            re.compile(b"[" + b"".join(re.escape(bytes([c])) for c in self._by_first) + b"]")
            if self._by_first
            else None
        )
        self._pending = b""
        codecs_used = [charset] if charset is not None else ["utf-8", "latin-1"]
        self._decoders = [codecs.getincrementaldecoder(c)(errors="replace") for c in codecs_used]
        self._seen = ["" for _ in codecs_used]

    def _scrub(self, data: bytes) -> bytes:
        return _replace_folded(data, self._hidden)

    def _check(self, out: bytes, final: bool = False) -> bytes:
        for i, decoder in enumerate(self._decoders):
            text = self._seen[i] + decoder.decode(out, final=final).casefold()
            if any(form in text for form in self._texts):
                raise EchoSurvived
            self._seen[i] = text[-self._text_keep :] if self._text_keep else ""
        return out

    def feed(self, chunk: bytes) -> bytes:
        if not self._hidden:
            return chunk
        raw = self._pending + chunk
        data = self._scrub(raw)
        if self._refuse and data != raw:
            raise EchoSurvived
        # Hold back only a tail that could be the start of a hidden value, so a value split across
        # two chunks is still found and a chunk that cannot be one passes at once (streaming).
        hold = self._held_tail(data)
        self._pending = data[len(data) - hold :] if hold else b""
        return self._check(data[: len(data) - hold])

    def _held_tail(self, data: bytes) -> int:
        """The longest tail of ``data``, at most ``_keep`` bytes, that is the start of a hidden
        form (folded). Positions are tried from the longest tail down, and at each only the forms
        that start with the byte found there; the first match is the longest."""
        folded = data[-self._keep :].lower() if self._keep else b""
        if self._firsts is None:
            return 0
        for found in self._firsts.finditer(folded):
            index = found.start()
            tail = folded[index:]
            if any(value.startswith(tail) for value in self._by_first[folded[index]]):
                return len(folded) - index
        return 0

    def finish(self) -> bytes:
        pending = self._pending
        rest, self._pending = self._scrub(pending), b""
        if self._refuse and rest != pending:
            raise EchoSurvived
        if not self._hidden:
            return rest
        return self._check(rest, final=True)
