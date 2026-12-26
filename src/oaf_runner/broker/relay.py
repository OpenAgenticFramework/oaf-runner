# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API relay on ``:8081`` (contract M10 section 3 *The broker*, amended 2026-11-03, P2-G4).

It gives a box the platform's public API without a route to any platform network. It forwards only
``/v1/…`` to the configured public API address (``OAF_PUBLIC_API_URL``), adds **no** credential, and
its upstream is never derived from the request: the box's ``Host`` and every forwarding header are
dropped and ``Host`` is set to the configured one. It strips every header only a platform service
may set (``OAF-On-Behalf-Of``, ``OAF-Service-Token``, the C50 runner-id header, any other
``OAF-*``), so the gateway sees an ordinary public client carrying the box's own run token. A
redirect goes back to the box, never followed. Only the response headers on the broker's allowlist
reach the box (``Set-Cookie``, ``Server`` and any header nobody listed are dropped), and the
gateway is asked for ``identity`` so a coded answer is not refused for a coding the box never chose.

**The upstream is one fixed, narrowly admitted platform address** (G13). The relay's destination is
the platform's own gateway, which sits on the installation's networks -- exactly the addresses the
tenant egress check refuses first, before any allowlist entry is read. So the relay does not use
that check; it has its own, which admits less:

* the destination is ``OAF_PUBLIC_API_URL``, fixed at start and never derived from a request;
* it is resolved on every call, and **every** address it resolves to must lie inside
  ``OAF_RELAY_GATEWAY_NETWORKS``, the operator's statement of where the gateway is -- a DNS answer
  or a setting that lands anywhere else (another platform service, an outside address, a box) is
  refused ``broker.upstream_refused``;
* loopback, link-local, metadata, unspecified, multicast and the other always-refused classes are
  refused whatever the gateway networks say, as the egress check refuses them, and an IPv6 form
  that embeds an IPv4 address is refused outright;
* the connection goes only to an address this check returned, so a second DNS answer cannot move
  it;
* a request must carry **exactly one bearer credential** -- the box's run token, which the gateway
  authenticates; a request with none is refused here and never reaches the gateway, so the relay is
  not an anonymous path from a box into the platform.

**One exception: M18's signed file links** (R27, oaf-runner for OpenAgenticFramework#651). A box
saves an output file with ``uploadFileContent`` and reads one with ``downloadFileContent`` on the
link ``createFile`` or ``createDownloadLink`` answered it under its run token. The link *is* the
credential, so the box sends it with no bearer. The relay admits a request without a credential
only when **all** of these hold, and refuses it ``broker.request_form_refused`` otherwise:

* the method is ``PUT`` or ``GET`` (the two methods a link is issued for);
* the path is exactly ``/v1/files/fil_<32 hex>/content``: no percent-escape, nothing after;
* the query is exactly the three parameters M18 writes -- ``link=lnk_<32 hex>``,
  ``secret=<43 URL-safe characters>`` and ``sig=<64 hex>`` -- each once, in any order, and nothing
  else;
* it carries **no** token header at all (``Authorization``, ``x-api-key``), so this is never a way
  to send some other credential past the one-bearer rule.

Nothing else is loosened: the request-form, broker-token, gateway-address and header rules all run
as for any other request. The relay checks the link's shape only; M18 redeems it (secret, row,
method, expiry, single use, size), so a guessed or altered link is ``file.link_invalid`` there.

Tenant-selected destinations never reach this code: ``/c/`` upstreams keep the egress check, and
the relay's destination is configuration only.

Refused 403 ``broker.request_form_refused``, before the body is read or the gateway contacted: the
request-form cases ``/c/`` refuses (``CONNECT``, absolute-form, anything outside ``/v1/``, ``..``
and encoded traversal, CR or LF in a header, oversize headers), and a request carrying a broker
token in any header, its path or its query, in any letter case.

**How a broker token is recognised** (worker ruling; the contract says what, not how). The relay
holds no token list: M01 keeps only hashes. Two checks, either refuses:

1. every value in a token header (``Authorization``, ``x-api-key``) is looked up through
   ``M01.resolve_broker_token`` with the box's source; an answer, or a refusal saying the token is
   bound elsewhere, means it is a broker token, and ``auth.broker_token_invalid`` passes. A value
   in the exact form M01 gives a run token (M01's *Bearer value format*), which is what the box
   should send, is not looked up: no broker token has that form, so M01 could only answer that it
   is none, once for every request (oaf-runner#24);
2. the path, the query and every header (name and value) are scanned for any broker token the
   broker has accepted for a run it still serves (``Broker.carries_known_token``: hashes only), in
   any letter case and after up to three rounds of percent-decoding.

If M01 cannot be asked, the request is refused 502 ``broker.upstream_unreachable``: fail closed.
Check 2 sees only tokens the broker holds a hash of, which is why ``broker`` is required here and
why ``start_box`` passes ``open_run`` the run's broker token: a relay built without the scan would
read a token in the path or the query as an ordinary string.

**Refusals share the broker's per-source budget** (ADR 0004 point 3, ``broker.ratelimit``): each
request reserves a unit before its tokens are looked up, kept only for a 4xx refusal of the box's
own, and a source with none left is answered 429 ``broker.rate_limited`` on either listener.

Stream timing is passed through unchanged; the accepted risk and what would invalidate it are
recorded in ``oaf_runner.broker.core``.
"""

import logging
import re
import ssl
from collections.abc import AsyncIterator, Sequence
from urllib.parse import urlsplit

import httpcore
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.errors import ApiError, preferred_language

from oaf_runner.broker.core import BoxRequest, BoxResponse, Broker, refusal
from oaf_runner.broker.ports import BrokerIdentity
from oaf_runner.broker.rules import (
    TOKEN_HEADERS,
    FormRefused,
    hash_token,
    norm,
    origin_form,
    presented_tokens,
    response_headers,
    strip_for_relay,
    traverses,
)
from oaf_runner.broker.upstream import Exchange, Target, UpstreamFailed, open_exchange
from oaf_runner.egress import address_check
from oaf_runner.egress.address_check import (
    IPAddress,
    IPNetwork,
    Resolver,
    effective_address,
    system_resolver,
)
from oaf_runner.egress.allowlist import host_spelling_is_ambiguous
from oaf_runner.egress.proxy import default_ssl_context

__all__ = ["RELAY_PREFIX", "ApiRelay"]

logger = logging.getLogger("oaf_runner.broker.relay")

RELAY_PREFIX = "/v1/"
_DEFAULT_PORT = {"http": 80, "https": 443}
# M01 refusals that still say "this is a broker token" (bound, but to another source).
_TOKEN_EXISTS = frozenset({"auth.broker_token_unbound"})
# M01's bearer format for a ``run`` credential, matched against the whole value. A broker token
# carries no kind prefix and no tenant part, so it never matches.
_RUN_TOKEN = re.compile(r"oafr_ten_[0-9a-f]{32}_[0-9a-f]{64}")
# M18's content route (uploadFileContent / downloadFileContent), matched against the raw path.
_FILE_CONTENT_PATH = re.compile(r"/v1/files/fil_[0-9a-f]{32}/content")
_FILE_LINK_METHODS = frozenset({"PUT", "GET"})
# The query M18 writes into a link (``urlencode({"link", "secret", "sig"})``), parameter by
# parameter: a link id, a ``token_urlsafe(32)`` secret and an HMAC-SHA256 hex signature.
_FILE_LINK_QUERY = {
    "link": re.compile(r"lnk_[0-9a-f]{32}"),
    "secret": re.compile(r"[A-Za-z0-9_-]{43}"),
    "sig": re.compile(r"[0-9a-f]{64}"),
}


class _Refused(Exception):
    def __init__(self, code: str, cause: str) -> None:
        super().__init__(code)
        self.code = code
        self.cause = cause


class ApiRelay:
    """The relay's request path. ``gateway_url`` is the public API address, fixed at start."""

    def __init__(
        self,
        *,
        gateway_url: str,
        identity: BrokerIdentity,
        broker: Broker,
        gateway_networks: Sequence[IPNetwork],
        resolve: Resolver = system_resolver,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        parts = urlsplit(gateway_url)
        if parts.scheme not in _DEFAULT_PORT or not parts.hostname or "@" in parts.netloc:
            raise ValueError("OAF_PUBLIC_API_URL is not an http or https URL with a host")
        if parts.query or parts.fragment:
            raise ValueError("OAF_PUBLIC_API_URL carries a query or a fragment")
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = parts.port or _DEFAULT_PORT[parts.scheme]
        self._prefix = parts.path.rstrip("/")
        if not gateway_networks:
            # An empty list would admit nothing, which fails safe -- but silently, as a relay that
            # refuses every event a box sends. A relay with nowhere to go is refused at start.
            raise ValueError("OAF_RELAY_GATEWAY_NETWORKS names no network")
        self._identity = identity
        self._broker = broker
        self._gateway_networks = tuple(gateway_networks)
        self._resolve = resolve
        self._backend = network_backend
        self._ssl = ssl_context if ssl_context is not None else default_ssl_context()

    def __repr__(self) -> str:
        return "ApiRelay()"

    @property
    def gateway_host(self) -> str:
        host = f"[{self._host}]" if ":" in self._host else self._host
        return host if self._port == _DEFAULT_PORT[self._scheme] else f"{host}:{self._port}"

    async def handle(self, request: BoxRequest) -> BoxResponse:
        language = preferred_language(
            next((v for n, v in request.headers if norm(n) == "accept-language"), None)
        )
        # One refusal budget per source across the broker and the relay (ADR 0004 point 3).
        limited = self._broker.admit(request, language)
        if limited is not None:
            return limited
        try:
            path, query = self._form(request)
            await self._no_broker_token(request, path, query)
            self._one_bearer(request, signed_file_link=_is_signed_file_link(request, path, query))
            body = await request.read_body()
            addresses = await self._gateway_addresses()
            target = Target(
                self._scheme,
                self._host,
                self._port,
                (self._prefix + request.target).encode("ascii"),
            )
            forwarded = strip_for_relay(request.headers)
            forwarded.append(("Accept-Encoding", "identity"))
            try:
                exchange = await open_exchange(
                    addresses=addresses,
                    target=target,
                    method=request.method,
                    headers=forwarded,
                    body=body if body or request.method in ("POST", "PUT", "PATCH") else None,
                    ssl_context=self._ssl,
                    network_backend=self._backend,
                )
            except UpstreamFailed as failed:
                raise _Refused("broker.upstream_unreachable", failed.cause) from None
        except _Refused as refused:
            logger.info("relay refused: code=%s cause=%s", refused.code, refused.cause)
            self._broker.settle(request, refused.code)
            return refusal(refused.code, language)
        except BaseException:
            self._broker.settle(request, None)
            raise
        self._broker.settle(request, None)
        # The broker's response-header allowlist, never a denylist: a header nobody listed is
        # dropped rather than passed.
        headers = tuple(response_headers(exchange.headers, ()))
        logger.info("relay call: status=%s", exchange.status)
        return BoxResponse(
            status=exchange.status,
            headers=headers,
            body=_stream(exchange),
            upstream_called=True,
            close=exchange.cut,  # released even when the body is never iterated
        )

    @staticmethod
    def _form(request: BoxRequest) -> tuple[str, str | None]:
        try:
            path, query = origin_form(request.method, request.target, request.headers)
        except FormRefused:
            raise _Refused("broker.request_form_refused", "form") from None
        if not path.startswith(RELAY_PREFIX) or traverses(path):
            raise _Refused("broker.request_form_refused", "path")
        return path, query

    @staticmethod
    def _one_bearer(request: BoxRequest, *, signed_file_link: bool = False) -> None:
        """Exactly one credential, as ``Authorization: Bearer``: the box's run token -- or, for an
        M18 signed file link only, none at all (the link is the credential)."""
        values = presented_tokens(request.headers)
        if signed_file_link and not values and not _token_headers(request):
            return
        bearer = [
            v
            for n, v in request.headers
            if norm(n) == "authorization" and v[:7].lower() == "bearer "
        ]
        if len(values) != 1 or len(bearer) != 1:
            raise _Refused("broker.request_form_refused", "credential")

    async def _gateway_addresses(self) -> list[IPAddress]:
        """The gateway's addresses, each inside the gateway networks and none always refused."""
        if host_spelling_is_ambiguous(self._host):
            raise _Refused("broker.upstream_refused", "gateway-address:numeric-host")
        addresses = await self._resolve(self._host)
        if not addresses:
            raise _Refused("broker.upstream_refused", "gateway-address:unresolved")
        # Read through the module, as start-up does, so this is the list the egress check uses.
        always = address_check.ALWAYS_REFUSED
        for address in addresses:
            readings = effective_address(address)
            for reading in readings:
                for network in always:
                    if reading.version == network.version and reading in network:
                        raise _Refused("broker.upstream_refused", f"gateway-address:{network}")
            # An address embedding another (IPv4-mapped, NAT64, 6to4, Teredo) is refused outright:
            # the gateway is named by one plain address, and two readings of one address are two
            # destinations to argue about.
            if len(readings) > 1 or not any(
                address.version == network.version and address in network
                for network in self._gateway_networks
            ):
                raise _Refused("broker.upstream_refused", "gateway-address:outside-gateway")
        return addresses

    async def _no_broker_token(self, request: BoxRequest, path: str, query: str | None) -> None:
        texts: Sequence[str] = [path, query or "", *(f"{n}: {v}" for n, v in request.headers)]
        if any(self._broker.carries_known_token(text) for text in texts):
            raise _Refused("broker.request_form_refused", "broker-token")
        source = BrokerBinding(box_address=request.source)
        for value in presented_tokens(request.headers):
            if _RUN_TOKEN.fullmatch(value):
                continue  # the run token the box should send: the gateway authenticates it
            try:
                await self._identity.resolve_broker_token(hash_token(value), source)
            except ApiError as error:
                if error.code in _TOKEN_EXISTS:
                    raise _Refused("broker.request_form_refused", "broker-token") from None
                continue  # not a broker token: the gateway answers for it
            except Exception as exc:
                raise _Refused("broker.upstream_unreachable", f"m01:{type(exc).__name__}") from None
            raise _Refused("broker.request_form_refused", "broker-token")


def _token_headers(request: BoxRequest) -> bool:
    """Whether any token header is present at all, even an empty one."""
    return any(norm(n) in TOKEN_HEADERS for n, _ in request.headers)


def _is_signed_file_link(request: BoxRequest, path: str, query: str | None) -> bool:
    """Whether the request is exactly an M18 signed-link ``PUT`` or ``GET`` of a file's content:
    the fixed route, and a query of the three link parameters, each once and nothing else."""
    if request.method not in _FILE_LINK_METHODS or not _FILE_CONTENT_PATH.fullmatch(path):
        return False
    if not query:
        return False
    seen: set[str] = set()
    for pair in query.split("&"):
        name, sep, value = pair.partition("=")
        pattern = _FILE_LINK_QUERY.get(name)
        if not sep or pattern is None or name in seen or not pattern.fullmatch(value):
            return False
        seen.add(name)
    return seen == set(_FILE_LINK_QUERY)


async def _stream(exchange: Exchange) -> AsyncIterator[bytes]:
    try:
        async for chunk in exchange.chunks():
            yield chunk
    finally:
        await exchange.cut()
