# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``sign_sigv4``: the broker signs a Bedrock request the box sent unsigned (ADR 0001 rule 8, which
amends ADR 0019 rule 1; contract M10 section 3 *Routes*; oaf-runner#6, P3-5e).

In the box, the Bedrock adapter sends **unsigned** requests (botocore's unsigned mode) to its
provider route, carrying only the broker token. The broker strips ``/c/<route>``, sets the upstream
regional host (``M04.get_provider_route``: ``https://bedrock-runtime.<region>.amazonaws.com``, with
a ``sign_sigv4`` injection naming the region), reads the body whole and signs the request --
method, upstream path, query, headers and body hash -- with AWS Signature Version 4 under the
provider's static access key pair, which it fetches per request with
``M03.credential_for_broker_provider`` (fields ``access_key_id`` and ``secret_access_key``, and
``session_token`` when the pair carries one). The key pair never enters the box, and the box's own
signature material never reaches AWS:

* **What is forwarded.** Only the request headers in :data:`SIGV4_REQUEST_HEADERS` (and any
  ``x-amzn-bedrock-*`` request option) pass, after the broker's own stripping; every other header
  the box sent is dropped. So a box-set ``X-Amz-Date``, ``X-Amz-Security-Token``,
  ``X-Amz-Content-Sha256`` or ``Authorization`` is never forwarded and never signed: the broker
  sets ``X-Amz-Date``, the session token and ``Authorization`` itself, once.
* **What is signed.** Every header forwarded, plus ``host`` (the regional host the connection is
  made to), so nothing reaches AWS outside the signature but the framing headers the connection
  adds (``Content-Length``).

**The signer** follows botocore's ``SigV4Auth`` exactly: the canonical URI is the forwarded path
with dot segments and empty segments removed, percent-encoded again (``safe='/~'``, so a model
id's ``%3A`` is signed as ``%253A``, as AWS expects for every service but S3); the canonical query
sorts the raw
``key=value`` pairs; header values have their whitespace runs folded; the payload hash is the hex
SHA-256 of the body. ``tests/broker/test_sigv4.py`` checks it byte for byte against botocore's
signer and against AWS's published example.

Worker ruling (the ADR names botocore's signer): botocore is not a runtime dependency. It brings
``python-dateutil``, whose metadata names no single licence the licence check can read (audit
G56), and the signer is about a hundred lines of the standard library; botocore stays a test
dependency, as the reference this signer must equal.
"""

import hashlib
import hmac
from collections.abc import Sequence
from datetime import UTC, datetime
from urllib.parse import quote

from oaf_runner.broker.rules import Header, norm

__all__ = [
    "SERVICE",
    "SIGV4_REQUEST_HEADERS",
    "AwsKey",
    "forwardable",
    "sign_sigv4",
]

#: The signing name of ``bedrock-runtime`` (its endpoints sign as ``bedrock``).
SERVICE = "bedrock"
_ALGORITHM = "AWS4-HMAC-SHA256"
#: Request headers a box's Bedrock call may carry to AWS (lower case). Everything else is dropped.
SIGV4_REQUEST_HEADERS = frozenset({"content-type", "accept", "accept-encoding"})
#: Bedrock's own request options (``X-Amzn-Bedrock-Trace``, ``-GuardrailIdentifier``, ...).
_BEDROCK_OPTION = "x-amzn-bedrock-"
#: botocore's ``SIGNED_HEADERS_BLACKLIST``: never part of a signature.
_UNSIGNED = frozenset({"expect", "transfer-encoding", "user-agent", "x-amzn-trace-id"})
#: Set only by the signer; whatever the box sent under these names is gone before signing.
_SIGNER_SET = frozenset({"authorization", "x-amz-date", "x-amz-security-token"})


class AwsKey:
    """A static access key pair (and optional session token). Never logged: no ``repr`` of it
    shows a value."""

    __slots__ = ("access_key_id", "secret_access_key", "session_token")

    def __init__(
        self, access_key_id: str, secret_access_key: str, session_token: str | None = None
    ) -> None:
        if not access_key_id or not secret_access_key:
            raise ValueError("an access key pair needs both parts")
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.session_token = session_token or None

    def __repr__(self) -> str:
        return "AwsKey(***)"

    def values(self) -> list[str]:
        """Every part of the pair, for the response redactor and the usage-row check."""
        return [v for v in (self.access_key_id, self.secret_access_key, self.session_token) if v]


def forwardable(headers: Sequence[Header]) -> list[Header]:
    """The headers of a box's Bedrock request that may be forwarded and signed: those in
    :data:`SIGV4_REQUEST_HEADERS` and Bedrock's ``x-amzn-bedrock-*`` options, already stripped of
    every credential header by the broker. Nothing the signer sets survives from the box."""
    kept: list[Header] = []
    for name, value in headers:
        lname = norm(name)
        if lname in _SIGNER_SET:
            continue
        if lname in SIGV4_REQUEST_HEADERS or lname.startswith(_BEDROCK_OPTION):
            kept.append((name, value))
    return kept


def sign_sigv4(
    *,
    method: str,
    host: str,
    target: str,
    headers: Sequence[Header],
    body: bytes,
    key: AwsKey,
    region: str,
    service: str = SERVICE,
    now: datetime | None = None,
) -> list[Header]:
    """The headers to add to the request so AWS accepts it: ``X-Amz-Date``, the session token when
    the pair has one, and ``Authorization``. ``host`` is the ``Host`` the connection sends (port
    included when it is not the scheme's default), ``target`` the path and query exactly as
    forwarded, ``headers`` every other header forwarded (``forwardable``)."""
    when = (now or datetime.now(UTC)).astimezone(UTC)
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    day = when.strftime("%Y%m%d")
    added: list[Header] = [("X-Amz-Date", stamp)]
    if key.session_token:
        added.append(("X-Amz-Security-Token", key.session_token))

    signed: dict[str, list[str]] = {"host": [host]}
    for name, value in [*headers, *added]:
        lname = norm(name)
        if lname in _UNSIGNED or lname == "host":
            continue
        signed.setdefault(lname, []).append(value)
    names = sorted(signed)
    canonical_headers = "\n".join(
        f"{n}:{','.join(' '.join(v.split()) for v in signed[n])}" for n in names
    )
    signed_headers = ";".join(names)

    # Split by hand: ``urlsplit`` would read a path starting ``//`` as a host.
    path, _, query = target.partition("?")
    canonical = "\n".join(
        [
            method.upper(),
            quote(_normalize_path(path), safe="/~"),
            _canonical_query(query),
            canonical_headers + "\n",
            signed_headers,
            hashlib.sha256(body).hexdigest(),
        ]
    )
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(
        [_ALGORITHM, stamp, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()]
    )
    signing_key = _hmac(("AWS4" + key.secret_access_key).encode("utf-8"), day)
    for part in (region, service, "aws4_request"):
        signing_key = _hmac(signing_key, part)
    signature = hmac.new(signing_key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    added.append(
        (
            "Authorization",
            f"{_ALGORITHM} Credential={key.access_key_id}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}",
        )
    )
    return added


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _canonical_query(query: str) -> str:
    """botocore's ``_canonical_query_string_url``: the raw pairs, sorted, not re-encoded."""
    if not query:
        return ""
    pairs = []
    for pair in query.split("&"):
        key, _, value = pair.partition("=")
        pairs.append((key, value))
    return "&".join(f"{k}={v}" for k, v in sorted(pairs))


def _normalize_path(path: str) -> str:
    """botocore's ``normalize_url_path``: RFC 3986 dot-segment removal, with the empty segments
    of consecutive slashes removed too (AWS requires it), and ``/`` for nothing."""
    if not path:
        return "/"
    output: list[str] = []
    for segment in path.split("/"):
        if segment and segment != ".":
            if segment == "..":
                if output:
                    output.pop()
            else:
                output.append(segment)
    first = "/" if path.startswith("/") else ""
    last = "/" if path.endswith("/") and output else ""
    return first + "/".join(output) + last
