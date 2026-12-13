# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``proxy_fetch``: the platform-side egress proxy (contract M10 section 2; rulings R8, R18).

Fetch rules 6-10 of *``proxy_fetch`` in phase 1* (ruled 2026-11-02), over the address check of
``address_check``:

* every hop is resolved once and checked, and the socket is opened **to an address the check
  returned**, with the URL's host kept for TLS SNI, certificate verification and ``Host``;
* each hop gets a fresh connection pool, so no connection verified for one host carries a request
  for another that happens to share its address;
* at most :data:`MAX_REDIRECTS` redirects. A hop to another origin drops ``injected_headers`` for
  good, and ``injected_query`` is added to the first request alone; a 307 or 308 to another origin
  is returned to the caller unresolved; 301, 302 and 303 continue as a body-less ``GET`` (``HEAD``
  stays ``HEAD``);
* no cookie jar, no environment proxy, no switch to turn certificate checks off. The HTTP layer is
  ``httpcore`` driven directly, which has none of the three;
* ``Accept-Encoding: identity`` is sent; one ``gzip`` or ``deflate`` coding is decoded with every
  decompression call bounded by what is left of :data:`MAX_RESPONSE_BODY_BYTES`;
* each connect (TLS included) within :data:`CONNECT_TIMEOUT_S`, the whole fetch within
  :data:`FETCH_TIMEOUT_S` or what is left of the call's ``OAF-Deadline``.

Every refusal and every failure answers one ``egress.unreachable`` with no details (ruling R18,
Phase 1 plan Ruling 4). A refusal is logged with the route kind and the refused range; a failure
with the route kind and the exception's type. Never a URL, a header or a body.
"""

import asyncio
import base64
import logging
import ssl
import time
import zlib
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from urllib.parse import quote, urljoin, urlsplit

import httpcore
from oaf_kernel.context import CredentialKind
from oaf_kernel.contracts.m10_runner import (
    CONNECT_TIMEOUT_S,
    EGRESS_UNREACHABLE,
    FETCH_ROUTE_OWNERS,
    FETCH_TIMEOUT_S,
    MAX_REDIRECTS,
    MAX_RESPONSE_BODY_BYTES,
    MAX_RESPONSE_HEADER_BYTES,
    NO_REDIRECT_ROUTE_KINDS,
    RESPONSE_HEADER_ALLOWLIST,
    FetchMethod,
    FetchRouteKind,
    OutboundRequest,
    OutboundResponse,
    RouteKind,
    query_with_secret,
)
from oaf_kernel.db import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import call_deadline, current_connection, current_service
from oaf_kernel.internal.http import internal_masking_filter
from oaf_kernel.logmask import MaskingFilter
from pydantic import ValidationError

from oaf_runner.egress.address_check import (
    AddressRefused,
    IPAddress,
    IPNetwork,
    Resolver,
    check_address,
    system_resolver,
)
from oaf_runner.egress.allowlist import Allowlist, AllowlistStore

logger = logging.getLogger("oaf_runner.egress")
# httpcore's DEBUG trace names the address connected to and prints the upstream's response
# headers (Set-Cookie included). Rule: refusals log the route kind and range only, so its
# trace never reaches a handler, whatever level the process runs at.
logging.getLogger("httpcore").setLevel(logging.WARNING)

# Rule 10: a route kind is admitted only from its owning caller (bare service names, ADR 0020)
# under that caller's credential kinds: ``key_test`` from ``api`` under ``session`` or ``api_key``
# (phase 1), ``watcher`` from ``triggers`` under ``job`` (phase 2, oaf-runner#4). The kernel's
# table, never a copy: the declaration's callers and kinds are its union, so the adapter alone
# would let ``api`` ask for ``watcher`` or a ``job`` reach ``key_test``.
ROUTE_KIND_CALLERS: Mapping[str, tuple[str, frozenset[CredentialKind]]] = FETCH_ROUTE_OWNERS

_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_KEEP_METHOD = frozenset({307, 308})
_DEFAULT_PORT = {"http": 80, "https": 443}
_CODINGS = {"gzip": 16 + zlib.MAX_WBITS, "deflate": zlib.MAX_WBITS}
# How long before the call's OAF-Deadline the fetch gives up, so it answers first (rule 8).
DEADLINE_MARGIN_S = 0.25

__all__ = ["ROUTE_KIND_CALLERS", "EgressProxy", "unreachable"]


def unreachable() -> ApiError:
    """The one error ``proxy_fetch`` raises: 502, no details."""
    return ApiError(EGRESS_UNREACHABLE, status=502)


class _Unreachable(Exception):
    """Internal: stop the fetch. ``cause`` names a rule for the log line, never a value."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


@dataclass(frozen=True)
class _Target:
    scheme: str
    host: str  # as urlsplit gives it: lower-case, IPv6 without brackets
    port: int
    target: bytes  # the request target: path and query

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host.rstrip("."), self.port)

    @property
    def host_header(self) -> bytes:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port != _DEFAULT_PORT[self.scheme]:
            host = f"{host}:{self.port}"
        return host.encode("ascii")

    @property
    def sni(self) -> str:
        return self.host.rstrip(".")


def _target(url: str) -> _Target:
    parts = urlsplit(url)
    host = parts.hostname
    if host is None or parts.scheme not in _DEFAULT_PORT:
        raise _Unreachable("url")
    port = parts.port or _DEFAULT_PORT[parts.scheme]
    path = parts.path or "/"
    target = path + (f"?{parts.query}" if parts.query else "")
    return _Target(parts.scheme, host, port, target.encode("ascii"))


def _with_query_secret(target: _Target, name: str, secret: str) -> _Target:
    path, _, query = target.target.decode("ascii").partition("?")
    sent = f"{path}?{query_with_secret(query or None, name, secret)}"
    return replace(target, target=sent.encode("ascii"))


def _valid_location(base: str, location: str) -> str:
    """The redirect target, absolute, under the same URL rules as the request (rule 1)."""
    joined = urljoin(base, location)
    try:
        OutboundRequest(method="GET", url=joined, route_kind="key_test")
    except ValidationError:
        raise _Unreachable("location") from None
    return joined


@dataclass(frozen=True)
class _Answer:
    status: int
    headers: list[tuple[bytes, bytes]]
    body: bytes


def _header_values(headers: Sequence[tuple[bytes, bytes]], name: bytes) -> list[str]:
    return [v.decode("latin-1") for k, v in headers if k.lower() == name]


def _response(answer: _Answer) -> OutboundResponse:
    """The allow-listed headers, lower-cased, repeated values joined; ``location`` on 3xx only."""
    out: dict[str, str] = {}
    for name in sorted(RESPONSE_HEADER_ALLOWLIST):
        if name == "location" and not 300 <= answer.status < 400:
            continue
        values = _header_values(answer.headers, name.encode())
        if values:
            out[name] = ", ".join(values)
    # ``body`` is Base64Bytes: the model takes the base64 form and holds the decoded bytes.
    return OutboundResponse(status=answer.status, headers=out, body=base64.b64encode(answer.body))


class _Body:
    """The response body, decoded and capped while it is read (rule 9)."""

    def __init__(self, headers: Sequence[tuple[bytes, bytes]]) -> None:
        codings = [
            c.strip().lower()
            for v in _header_values(headers, b"content-encoding")
            for c in v.split(",")
            if c.strip() and c.strip().lower() != "identity"
        ]
        if len(codings) > 1 or (codings and codings[0] not in _CODINGS):
            raise _Unreachable("content-encoding")
        self._inflate = zlib.decompressobj(_CODINGS[codings[0]]) if codings else None
        self._out = bytearray()

    def _room(self) -> int:
        return MAX_RESPONSE_BODY_BYTES - len(self._out)

    def _add(self, data: bytes) -> None:
        if len(data) > self._room():
            raise _Unreachable("response-size")
        self._out += data

    def feed(self, chunk: bytes) -> None:
        if self._inflate is None:
            self._add(chunk)
            return
        if self._inflate.eof:
            if chunk:
                raise _Unreachable("content-encoding")  # data after the end: a second member
            return
        data = chunk
        while data:
            # One byte more than the room left, so going past the cap is seen, never buffered.
            self._add(self._inflate.decompress(data, self._room() + 1))
            data = self._inflate.unconsumed_tail
        if self._inflate.unused_data:
            raise _Unreachable("content-encoding")

    def finish(self) -> bytes:
        if self._inflate is not None:
            if not self._inflate.eof:
                raise _Unreachable("content-encoding")  # truncated
        return bytes(self._out)


def default_ssl_context() -> ssl.SSLContext:
    """Certificates always verified against the URL's host; TLS 1.2 at least."""
    context = httpcore.default_ssl_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@contextmanager
def _held(masking: MaskingFilter, values: Sequence[str]) -> Iterator[None]:
    with ExitStack() as stack:
        for value in values:
            stack.enter_context(masking.hold(value))
        yield


class EgressProxy:
    """``RunnerInternalV1.proxy_fetch`` over the address check, for ``mount_internal``.

    ``resolve``, ``network_backend`` and ``ssl_context`` are the three seams a test replaces: a DNS
    stub, a backend that records which address each connection was opened to, and a context that
    trusts a test authority. None of them can turn a check off.
    """

    def __init__(
        self,
        *,
        store: AllowlistStore,
        platform_networks: Sequence[IPNetwork],
        resolve: Resolver = system_resolver,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
        ssl_context: ssl.SSLContext | None = None,
        masking: MaskingFilter = internal_masking_filter,
    ) -> None:
        self._store = store
        self._platform = tuple(platform_networks)
        self._resolve = resolve
        self._backend = network_backend
        self._ssl = ssl_context if ssl_context is not None else default_ssl_context()
        self._masking = masking

    async def proxy_fetch(self, request: OutboundRequest) -> OutboundResponse:
        """Served on ``/internal/m10/v1/proxy_fetch``: the adapter has already checked the caller,
        the credential kind and the body, and bound the caller's context."""
        ctx = current_tenant_context.get()
        conn = current_connection.get()
        if ctx is None or conn is None:
            raise RuntimeError("proxy_fetch runs only inside the internal adapter's transaction")
        owner = ROUTE_KIND_CALLERS.get(request.route_kind)
        if owner is None or current_service.get() != owner[0]:
            raise ApiError("auth.forbidden", status=403)
        if ctx.credential not in owner[1]:
            # The owning caller under a kind its route kind does not take: the same answer the
            # adapter gives a kind the declaration does not admit.
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        allowlist = await self._store.for_fetch(
            conn, tenant_id=ctx.tenant_id, route_kind=request.route_kind
        )
        return await self.fetch(
            request, tenant_id=ctx.tenant_id, allowlist=allowlist, deadline=call_deadline.get()
        )

    async def fetch(
        self,
        request: OutboundRequest,
        *,
        tenant_id: str | None,
        allowlist: Allowlist,
        deadline: float | None = None,
    ) -> OutboundResponse:
        """The fetch itself, with the allowlist entries that apply to this tenant and route kind."""
        budget = float(FETCH_TIMEOUT_S)
        if deadline is not None:
            # Stop just before the call's deadline, so running out is this operation's own
            # egress.unreachable (rule 8) rather than the adapter's deadline error.
            budget = min(budget, deadline - time.time() - DEADLINE_MARGIN_S)
        kind = request.route_kind
        if kind in NO_REDIRECT_ROUTE_KINDS:
            # oaf-kernel#187: route kind ``oauth`` (the token refresh) is one POST to the endpoint
            # the caller named and follows no redirect, as ``oauth_exchange`` does: a 3xx is
            # ``egress.unreachable``, so the refresh token and the client secret reach no other
            # address, the same origin included.
            return await self.fetch_once(
                request.url,
                method=request.method,
                headers=request.headers,
                injected_headers={
                    k: v.get_secret_value() for k, v in request.injected_headers.items()
                },
                body=request.body,
                tenant_id=tenant_id,
                allowlist=allowlist,
                route_kind=kind,
                timeout_s=budget,
            )
        secrets = [
            v.get_secret_value()
            for v in (*request.injected_headers.values(), *request.injected_query.values())
        ]
        secrets += [quote(v.get_secret_value(), safe="") for v in request.injected_query.values()]
        with _held(self._masking, [s for s in secrets if s]):
            try:
                if budget <= 0:
                    raise _Unreachable("deadline")
                async with asyncio.timeout(budget):
                    return await self._follow(request, tenant_id, allowlist, kind)
            except AddressRefused as refused:
                logger.info("egress refused: route_kind=%s range=%s", kind, refused.refused_range)
            except _Unreachable as stop:
                logger.info("egress unreachable: route_kind=%s cause=%s", kind, stop.cause)
            except Exception as exc:  # every failure looks the same to the caller (R18)
                logger.info("egress unreachable: route_kind=%s cause=%s", kind, type(exc).__name__)
        raise unreachable()

    async def fetch_once(
        self,
        url: str,
        *,
        method: FetchMethod,
        headers: Mapping[str, str],
        injected_headers: Mapping[str, str],
        body: bytes | None,
        tenant_id: str | None,
        allowlist: Allowlist,
        route_kind: RouteKind,
        timeout_s: float = float(FETCH_TIMEOUT_S),
    ) -> OutboundResponse:
        """One hop and **no redirect at all** (mode ``oauth_exchange``, ruling R28, and
        ``proxy_fetch`` route kind ``oauth``, oaf-kernel#187): the address check, a connection to
        a checked address, and the answer. A 3xx is ``egress.unreachable``, so neither its
        ``Location`` nor anything it points at reaches the caller. Every refusal and failure is
        the one ``egress.unreachable``, logged with the route kind and a rule. ``timeout_s`` bounds
        the whole fetch (what is left of the call's deadline, for ``proxy_fetch``)."""
        with _held(self._masking, [v for v in injected_headers.values() if v]):
            try:
                if timeout_s <= 0:
                    raise _Unreachable("deadline")
                async with asyncio.timeout(min(timeout_s, float(FETCH_TIMEOUT_S))):
                    target = _target(url)
                    addresses = await check_address(
                        target.host,
                        target.port,
                        tenant_id=tenant_id,
                        route_kind=route_kind,
                        allowlist=allowlist,
                        platform_networks=self._platform,
                        resolve=self._resolve,
                    )
                    sent = [
                        (b"Host", target.host_header),
                        (b"Accept-Encoding", b"identity"),
                        *((k.encode("ascii"), v.encode("ascii")) for k, v in headers.items()),
                        *(
                            (k.encode("ascii"), v.encode("ascii"))
                            for k, v in injected_headers.items()
                        ),
                    ]
                    if body is not None or method in ("POST", "PUT", "PATCH"):
                        sent.append((b"Content-Length", str(len(body or b"")).encode()))
                    answer = await self._send(addresses, target, method, sent, body)
                    if 300 <= answer.status < 400:
                        raise _Unreachable("redirect")
                    return _response(answer)
            except AddressRefused as refused:
                logger.info(
                    "egress refused: route_kind=%s range=%s", route_kind, refused.refused_range
                )
            except _Unreachable as stop:
                logger.info("egress unreachable: route_kind=%s cause=%s", route_kind, stop.cause)
            except Exception as exc:  # every failure looks the same to the caller (R18)
                logger.info(
                    "egress unreachable: route_kind=%s cause=%s", route_kind, type(exc).__name__
                )
        raise unreachable()

    async def _follow(
        self,
        request: OutboundRequest,
        tenant_id: str | None,
        allowlist: Allowlist,
        kind: FetchRouteKind,
    ) -> OutboundResponse:
        url = request.url
        method = request.method
        body = request.body
        plain = [(k.encode("ascii"), v.encode("ascii")) for k, v in request.headers.items()]
        injected: list[tuple[bytes, bytes]] | None = [
            (k.encode("ascii"), v.get_secret_value().encode("ascii"))
            for k, v in request.injected_headers.items()
        ]
        for hop in range(MAX_REDIRECTS + 1):
            target = _target(url)
            if hop == 0:
                # oaf-kernel#42: on the first request only. ``url`` stays without the secret, so no
                # redirect, relative or absolute, is resolved against an address that holds it.
                for name, secret in request.injected_query.items():
                    target = _with_query_secret(target, name, secret.get_secret_value())
            addresses = await check_address(
                target.host,
                target.port,
                tenant_id=tenant_id,
                route_kind=kind,
                allowlist=allowlist,
                platform_networks=self._platform,
                resolve=self._resolve,
            )
            headers = [(b"Host", target.host_header), (b"Accept-Encoding", b"identity"), *plain]
            if injected is not None:
                headers.extend(injected)
            if body is not None or method in ("POST", "PUT", "PATCH"):
                headers.append((b"Content-Length", str(len(body or b"")).encode()))
            answer = await self._send(addresses, target, method, headers, body)

            if answer.status not in _REDIRECTS:
                return _response(answer)
            locations = _header_values(answer.headers, b"location")
            if not locations:
                return _response(answer)
            if len(locations) > 1:
                raise _Unreachable("location")
            next_url = _valid_location(url, locations[0])
            other_origin = _target(next_url).origin != target.origin
            if other_origin and answer.status in _KEEP_METHOD:
                # Never resend a body to another origin; the caller gets the 3xx, unresolved.
                return _response(answer)
            if hop == MAX_REDIRECTS:
                raise _Unreachable("redirects")
            if other_origin:
                injected = None  # dropped for every later hop, a hop back included
            if answer.status not in _KEEP_METHOD:
                method = "HEAD" if method == "HEAD" else "GET"
                body = None
            url = next_url
        raise _Unreachable("redirects")  # pragma: no cover - the loop returns or raises

    async def _send(
        self,
        addresses: Sequence[IPAddress],
        target: _Target,
        method: str,
        headers: list[tuple[bytes, bytes]],
        body: bytes | None,
    ) -> _Answer:
        """One hop, to the first checked address that accepts a connection."""
        last: Exception | None = None
        for address in addresses:
            try:
                return await self._send_to(address, target, method, headers, body)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc  # nothing was sent: the next checked address may be tried
        raise _Unreachable(type(last).__name__ if last is not None else "connect")

    async def _send_to(
        self,
        address: IPAddress,
        target: _Target,
        method: str,
        headers: list[tuple[bytes, bytes]],
        body: bytes | None,
    ) -> _Answer:
        url = httpcore.URL(
            scheme=target.scheme.encode(),
            host=str(address).encode("ascii"),
            port=target.port,
            target=target.target,
        )
        extensions = {
            "timeout": {
                "connect": float(CONNECT_TIMEOUT_S),
                "read": None,
                "write": None,
                "pool": None,
            },
            "sni_hostname": target.sni,
        }
        # A pool per hop and per address: its one connection is opened to this address alone.
        async with httpcore.AsyncConnectionPool(
            ssl_context=self._ssl,
            network_backend=self._backend,
            retries=0,
            max_connections=1,
            http1=True,
            http2=False,
        ) as pool:
            async with pool.stream(
                method, url, headers=headers, content=body, extensions=extensions
            ) as response:
                if not 200 <= response.status <= 599:
                    raise _Unreachable("status")
                size = sum(len(k) + len(v) for k, v in response.headers)
                if size > MAX_RESPONSE_HEADER_BYTES:
                    raise _Unreachable("response-headers")
                reader = _Body(response.headers)
                async for chunk in response.aiter_stream():
                    reader.feed(chunk)
                return _Answer(response.status, list(response.headers), reader.finish())
