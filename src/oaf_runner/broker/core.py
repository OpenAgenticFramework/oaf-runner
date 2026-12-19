# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's request path (contract M10 section 3 *The broker*; ADR 0019; rulings R1, R2, R3,
R18, R22).

One box request, one answer:

1. **Refusals, in the section 3 order, each before the body is read or any upstream contacted:**
   token (401 ``broker.token_invalid``: missing, two different values, forged, unbound or revoked)
   -> run ended (401 ``broker.run_ended``) -> source (403 ``broker.source_mismatch``) -> request
   form (403 ``broker.request_form_refused``) -> destination binding (403
   ``broker.destination_not_bound``, then 403 ``broker.connection_not_assigned`` when M05 answers
   ``connection.not_assigned``) -> path and method (403 ``broker.path_refused``) -> on a
   connection route, a connection the run has marked (409 ``broker.connection_needs_attention``,
   oaf-runner#5, item 9) -> on a ``git-receive-pack``, any ``Content-Encoding`` (403
   ``broker.request_form_refused``) -> the
   upstream address (403 ``broker.upstream_refused``) -> on a ``git-receive-pack``, the push ref
   check (403 ``broker.git_ref_refused``), and only its pkt-line command list -> on a provider
   route, max spend (403 ``broker.max_spend_reached``, ``broker.spend``, P3-5e: the run's running
   cost has reached its ``max_spend`` or is unknown -- before the body is read -- and, once the
   body is read, the call's reserved maximum would pass it; a total M04 cannot answer is 502
   ``broker.upstream_unreachable``) -> on a provider route (``broker.steps``, oaf-runner#64), any
   call of a run opened without model limits (403
   ``broker.destination_not_bound``), a model call naming a model the run does not pin (403
   ``broker.model_not_pinned``), and one past its ``max_steps``, counted from
   ``BoxSpec.model_calls_used`` (403 ``broker.max_steps_reached``, oaf-kernel#179). These two and
   the push ref check are the refusals that read a body, with, on an MCP route
   (``broker.mcp``, oaf-runner#85), the JSON-RPC check: an encoded, unparseable or batched body is
   403 ``broker.request_form_refused`` and a ``tools/call`` of a tool the run does not pin, or any
   method contract M10 does not admit, 403 ``broker.path_refused``.
   Each carries its section 5 status and the catalogue's ``oaf-broker:`` message in the kernel
   error shape. Every one of them comes before the route's secret is fetched.
0. **The refusal limit** (ADR 0004 point 3, G55): a source that has spent its refusal budget is
   answered 429 ``broker.rate_limited`` before anything else, its token unread
   (``broker.ratelimit``). Every 4xx refusal below spends from its source's budget.
2. **The token** is looked up through ``M01.resolve_broker_token``, whose positive answers are kept
   at most 60 s by ``(token hash, source)`` (``broker.tokens``). The run credential it resolves to
   is then checked live through ``M01.is_credential_live`` on every call, cached or not; a dead one
   answers ``broker.run_ended`` on every route and drops the run's cache entries.
3. **The route**: the run's bindings (``open_run``, from ``BoxSpec.routes``) name the route's
   provider or connection, which must also be in the grant. A provider route's upstream comes from
   ``M04.get_provider_route`` and its key from ``M03.credential_for_broker_provider``, both per
   request and under the run's own credential, built from the grant's run credential hash. A
   connection route (slice 2, S10-3) is named ``<connection_id>.<template>``; its upstream is the
   template's ``UpstreamRoute`` from ``ConnectionRoutes`` (M05's ``route_specs``) and its secret
   comes from ``M03.credential_for_broker``. It admits only its exact ``(method, path, query)``
   entries (``UpstreamRoute.admits``), and one with no entries admits nothing. M05 and M03 are
   asked on **every** request and neither answer is kept: M05's removal of an assignment depends
   on it (OpenAgenticFramework#671). M03 may answer ``connection.not_assigned`` too (an assignment
   removed since M05's answer): 403 ``broker.connection_not_assigned``, nothing sent upstream.
4. **Stripping and injection**: every credential header, the broker token wherever it appears,
   the route's injection header and every ``OAF-*`` header are removed, case-insensitively and with
   duplicates; the key is then set once (replaces, never appends), encoded as the route says
   (``raw``, or ``Basic base64("x-access-token:<secret>")`` on ``github_git``). A connection route
   forwards only the request headers in ``rules.CONNECTION_REQUEST_HEADERS`` (``Git-Protocol``,
   ``Content-Type``, ``Accept`` and a few more), whatever else the box sends.
5. **The upstream** passes the address check on every call (resolved once, connected only to a
   checked address); a redirect is returned, never followed; the response headers pass the
   allowlist; the injected value and the broker token are redacted from headers and body, plain
   and in each reversible encoding ``rules.encoded_forms`` names, in any letter case (on every
   route kind also every form the kernel's ``injected_secret_forms`` names:
   ``base64("x-access-token:<secret>")``, its ``Basic`` header and ``Bearer <secret>``), across
   chunk boundaries and over every content type, pack data included; a response header whose name
   carries one is dropped; the body is streamed chunk by chunk.
6. **Request bodies.** A provider route's body is read whole (``MAX_BODY_BYTES``), and so is an
   MCP route's, checked before its server's secret is fetched. A connection
   route's body is **streamed** to the upstream as it arrives, never collected
   (``MAX_CONNECTION_BODY_BYTES``, a declared ``Content-Length`` above it refused before the body is
   read, a stream that passes it cut so the upstream never sees a complete request).
7. **Drain**: ``drain_run`` (``stop_box``) refuses the run's new calls, waits at most 10 seconds for
   the in-flight ones, then cuts the rest, and writes the usage of every call it waited for or cut
   before it returns -- each write stored, refused or given up after its bounded attempts
   (:data:`USAGE_WRITE_BOUND_S`), never abandoned while still in flight: M9 revokes the run
   credential the record is written under right after ``stop_box`` answers.
8. **Usage of record** (P2-G24, ``broker.usage``): every provider-route call that may have
   reached the provider (a connection was opened, whether or not an answer came) gets one
   ``M04.record_usage`` row, under the run's credential, with the grant's ``version_ref`` and a
   ``call_id`` minted once per call; one with no answer is ``status="error"`` with every count
   ``None`` (M04: unknown is ``None``, never estimated). It is written once however the call
   ends (read to the end, closed by the box, cut by the drain, failed after sending): every
   path goes through one task per call, so two paths finishing the same call write one row. A
   write that fails in transit is retried once with the same record, so the same ``call_id``
   and idempotency key, and M04 stores it once; a refusal is not retried. A connection route is
   not an LLM call and records nothing. The ``estimated_cost`` of each row M04 stores goes into
   the run's running cost (``broker.spend``, P3-5e).
9. **A 401 on a connection route** (amended 2026-11-20, oaf-runner#5). What it means is the
   route's ``UpstreamRoute.auth``. On ``api_key`` it is an ordinary answer. On ``oauth`` the body
   (at most ``OAUTH_RETRY_BODY_MAX_BYTES``, buffered once the secret is fetched) is kept for one
   retry, and the broker asks ``M05.request_token_refresh`` (``ConnectionAttention``, under the
   run's own credential) **once per connection per run**, the budget spent whatever the answer:
   ``refreshed`` re-reads the credential from M03 and sends the one request again; a body over
   the cap was streamed, so its 401 is the answer and nothing is marked. ``failed`` answers 409
   ``broker.connection_needs_attention`` and reports nothing (M05 marked it ``refresh_failed``).
   ``already_asked``, a 401 on the retry, or any 401 once the budget is spent marks the
   connection ``revoked`` through ``M05.report_connection_needs_attention`` once and answers 409.
   Both 409 paths mark the connection for the run: every later request on any of its routes is
   refused right after the path and method check, before the body is read or anything is sent.
   The 409 carries no upstream body or header, and the retry's answer is redacted of every form
   of the old credential and the new one. An M05 that cannot be reached, or a broker built
   without one, is a refused refresh, so the broker fails closed and asks no more. The marks live
   in the broker process (a later box of the run keeps them); M05's ``last_refresh_run`` is the
   bound across processes.

**Accepted risk: stream timing** (ruled on oaf-runner#31). Neither the relay nor the
broker re-times a streamed answer, so an upstream could signal through the gaps between chunks.
That is accepted because the observer is the one party that already holds the key: one tenant per
connection, the upstream chosen by the operator, and the provider is the issuer of the credential
the broker injects. **It stops being acceptable** if the broker or the relay ever multiplexes more
than one tenant over a shared upstream connection, or forwards to an upstream a tenant selects per
request: then a timing channel crosses a tenant boundary and has to be closed, not recorded.

What is logged: the refusal code and the route kind, the refused range for an address refusal, the
upstream status for an answered call. Never a path, a header value, a body, a token or a secret.

Worker rulings (the contracts are silent on each; none loosens a refusal):

- **M01's codes.** ``resolve_broker_token`` refuses with ``auth.broker_token_invalid`` or
  ``auth.broker_token_unbound`` (M01 section 5). Section 3 here requires a token with **no
  recorded binding** to be indistinguishable from a forged one, which only holds if M01 answers it
  ``auth.broker_token_invalid``; so ``auth.broker_token_unbound`` ("not bound to this box") is read
  as the token being bound to another source, ``broker.source_mismatch``. Every other refusal,
  ``tenant.suspended`` and ``tenant.deleted`` included, answers ``broker.token_invalid``.
- **A lookup that fails** (M01, M03 or M04 unreachable) answers 502 ``broker.upstream_unreachable``
  and forwards nothing.
- **A SigV4 provider** (Bedrock, P3-5e) is signed by the broker (``broker.sigv4``): the request
  the box sent unsigned is cut down to the headers AWS needs, signed under the provider's access
  key pair from M03 and sent to the regional host M04 names. The pair never reaches the box and is
  redacted from the answer like any injected secret. A ``sign_sigv4`` route on any protocol but
  ``bedrock_converse`` answers ``broker.destination_not_bound``.
- **A refused base URL** (not ``http`` or ``https``, user information, no host) answers
  ``broker.upstream_refused``: it names no address the check could admit.

**A system box's free routes** (amended 2026-11-20, OpenAgenticFramework#379, ruling P4S-41;
oaf-orchestrator#6 item 5). ``open_run(credential_free_hosts=...)`` names the hosts of a
``kind="system"`` box's ``BoxSpec.credential_free_hosts`` (``start_box`` admitted them with the
kernel's ``credential_free_hosts_admitted``); each becomes the route ``free.<host>`` to
``https://<host>`` with nothing injected, and on those routes alone the broker applies section 3
*A system box's free routes*: ``GET`` only (403 ``broker.path_refused``, before anything else);
the first hop through the address check like any route (403 ``broker.upstream_refused``); at most
``FREE_ROUTE_MAX_RESPONSE_BYTES`` of body per hop, a larger declared ``Content-Length`` refused
before the body is read (502 ``broker.response_too_large``); ``FREE_ROUTE_TIMEOUT_S`` for the whole
exchange, every hop included (504 ``broker.upstream_timeout``); and up to
``FREE_ROUTE_MAX_REDIRECTS`` redirects followed, each ``Location`` checked with the kernel's
``free_route_redirect_target`` and then through the address check before it is contacted (502
``broker.redirect_refused`` otherwise, the hop never contacted). The answer is read whole before
any of it reaches the box, so a refused body never arrives in part. The refusal is logged with its
code and the hops followed, never a URL. An agent box's free routes (its engine spec's
``allowed_hosts``) keep the rules above: one hop, a redirect returned and never followed.
"""

import asyncio
import contextlib
import dataclasses
import json
import logging
import re
import ssl
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from email.utils import make_msgid
from typing import Literal
from urllib.parse import parse_qsl, unquote, urlsplit

import httpcore
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m04_providers import (
    HeaderInjection,
    ModelPrice,
    NoInjection,
    SigV4Injection,
    UsageRecordIn,
)
from oaf_kernel.contracts.m09_orchestrator import HostAccessAnswer, WebAccessMode
from oaf_kernel.contracts.m10_runner import (
    ERROR_CODES,
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_REDIRECT_STATUSES,
    FREE_ROUTE_TIMEOUT_S,
    MAIL_MAX_FETCH_BYTES,
    MAIL_MAX_SEND_BODY_BYTES,
    MAIL_SESSION_S,
    OAUTH_RETRY_BODY_MAX_BYTES,
    MailRoute,
    RouteBinding,
    credential_free_hosts_admitted,
    encode_injection,
    free_route_host,
    free_route_redirect_target,
    injected_secret_forms,
    mail_endpoint_admitted,
    mail_secret_forms,
    query_with_secret,
)
from oaf_kernel.errors import ApiError, error_body, preferred_language
from oaf_kernel.ids import new_id
from oaf_kernel.mail_routes import (
    MailCapExceeded,
    MailRequestInvalid,
    MailSend,
    build_message,
    parse_send_body,
    sender_valid,
)
from pydantic import SecretStr

from oaf_runner.broker.credential_free import FREE_ROUTE_PREFIX, MAX_FREE_ROUTES, free_host
from oaf_runner.broker.git_receive import RefRefused, check_receive_pack, is_receive_pack
from oaf_runner.broker.journal import MemoryJournal, SpendJournal
from oaf_runner.broker.mail import (
    MailAnswer,
    MailGate,
    MailOpener,
    MailTooLarge,
    MailUnreachable,
    default_opener,
    plan_mail_request,
    redact_answer,
    run_imap,
    run_smtp,
)
from oaf_runner.broker.mcp import (
    MCP_METHODS,
    McpCallRefused,
    McpServerRoutes,
    check_mcp_call,
    is_mcp_route,
    is_mcp_tool,
)
from oaf_runner.broker.ports import (
    AllowlistSource,
    BrokerIdentity,
    BrokerVault,
    ConnectionAttention,
    ConnectionRoutes,
    CredentialFreeRoutes,
    HostAccess,
    PriceSource,
    ProviderRoutes,
    RouteKind,
    RunSpendSource,
    UpstreamRoute,
    UsageRecorder,
    no_allowlist,
)
from oaf_runner.broker.ratelimit import RefusalLimiter, Source, counts_as_refusal
from oaf_runner.broker.rules import (
    CONNECTION_REQUEST_HEADERS,
    EchoSurvived,
    FormRefused,
    Header,
    HiddenForms,
    Redactor,
    SecretDigest,
    Unscannable,
    body_charset,
    carries,
    hash_token,
    norm,
    origin_form,
    presented_tokens,
    response_headers,
    secret_digests,
    strip_for_upstream,
    traverses,
)
from oaf_runner.broker.sigv4 import AwsKey, forwardable, sign_sigv4
from oaf_runner.broker.spend import (
    Outcome,
    Recorded,
    Reservation,
    RunSpend,
    SpendRefused,
    SpendUnknown,
    ceiling,
    max_cost,
    output_bound,
)
from oaf_runner.broker.steps import ModelCall, ModelLimits, model_call, per_input_count
from oaf_runner.broker.tokens import REVOCATION_FRESHNESS_S, TokenCache
from oaf_runner.broker.upstream import Body, Exchange, Target, UpstreamFailed, open_exchange
from oaf_runner.broker.usage import AWS_EVENT_STREAM, UsageMeter
from oaf_runner.egress.address_check import (
    AddressRefused,
    IPAddress,
    IPNetwork,
    Resolver,
    check_address,
    system_resolver,
)
from oaf_runner.egress.proxy import default_ssl_context

__all__ = [
    "DRAIN_TIMEOUT_S",
    "MAX_BODY_BYTES",
    "MAX_CONNECTION_BODY_BYTES",
    "PRICE_TTL_S",
    "USAGE_ATTEMPTS",
    "USAGE_ATTEMPT_TIMEOUT_S",
    "USAGE_WRITE_BOUND_S",
    "BodyReader",
    "BodyStream",
    "BoxRequest",
    "BoxResponse",
    "Broker",
    "refusal",
    "token_digest_of",
]

logger = logging.getLogger("oaf_runner.broker")

#: OpenAgenticFramework#55: how often the broker asks M09 about one site of one run, at most. The
#: box may send its request again as often as it likes; between asks it hears what M09 last said.
HOST_ASK_INTERVAL_S = 5.0
#: M09's answers to ``ask_host`` that mean the run (or this attempt) is gone, not that M09 failed.
_RUN_GONE = frozenset({"run.ended", "run.not_found", "run_operation.stale_fencing"})
logging.getLogger("httpcore").setLevel(logging.WARNING)  # its trace names addresses and headers

DRAIN_TIMEOUT_S = 10.0  # section 2 *Boxes*: stop_box drains in-flight calls for at most this
# One write and one retry of the same record (same ``call_id``) when the first is lost in transit,
# each attempt bounded, so a write ends -- stored, refused or given up -- within
# ``USAGE_WRITE_BOUND_S``. The drain waits for that end, never less (worker ruling: the contract
# bounds the drain, not the write that follows it; M9 revokes the run credential only after
# ``stop_box`` answers, so a write the drain waited for is never under a revoked credential).
USAGE_ATTEMPTS = 2
USAGE_ATTEMPT_TIMEOUT_S = 4.0
USAGE_WRITE_BOUND_S = USAGE_ATTEMPTS * USAGE_ATTEMPT_TIMEOUT_S
# oaf-runner#74: how long a limited run holds M04's price of one (provider, model). Short, so a
# price change reaches running runs within a minute; per run, so no tenant's answer serves another.
PRICE_TTL_S = 60.0
MAX_BODY_BYTES = 32 * 1024 * 1024  # a request body above this is refused, not forwarded
# A connection route's body is streamed (a push carries a pack), so its ceiling is the size of a
# push, not of a JSON call. Above any workspace an installation is likely to allow (M10 *Workspace*:
# the pushed objects come from the box's /w), and a bound, so a box cannot hold an upstream
# request open with an endless body.
MAX_CONNECTION_BODY_BYTES = 1024 * 1024 * 1024
# RFC 6750 b64token characters, lower-cased: a broker token is a run of these.
_TOKEN_CHARS = re.compile(r"[a-z0-9._~+/=-]+")
# A route name, or a connection route's ``<connection_id>.<template>`` (S10-3): one dot at most, so
# no name is ``.`` or ``..``. Or a credential-free route, ``free.<host>`` (oaf-box#26): lowercase
# labels only, each starting and ending with a letter or digit, so no ``..`` segment can form;
# the name is then routed only if the run was opened with exactly that name.
_ROUTE = re.compile(
    r"/c/(free(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,127}"
    r"|[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?)(/[^?]*)?"
)
_DEFAULT_PORT = {"http": 80, "https": 443}
# M01's refusal codes the broker reads as a source mismatch (see the worker ruling above).
_SOURCE_CODES = frozenset({"auth.broker_token_unbound"})

BodyReader = Callable[[], Awaitable[bytes]]
BodyStream = Callable[[], AsyncIterator[bytes]]


@dataclass(eq=False)
class BoxRequest:
    """One request from a box: the method and request-target exactly as on the wire, the headers in
    order with duplicates kept, the connection's source address, and the body, read only through
    ``read_body`` (whole) or ``stream_body`` (as it arrives), once, and only once every refusal
    that comes before the body has passed. Without ``stream_body`` a stream is ``read_body``'s
    answer in one piece."""

    method: str
    target: str = field(repr=False)
    source: str
    # The broker's own address the request arrived on: per run's network (``server.Listener``).
    listener: str = ""
    headers: Sequence[Header] = field(default=(), repr=False)
    read_body: BodyReader = field(default=lambda: _no_body(), repr=False)
    stream_body: BodyStream | None = field(default=None, repr=False)


async def _no_body() -> bytes:
    return b""


async def _one(chunk: bytes) -> AsyncIterator[bytes]:
    yield chunk


@dataclass(eq=False)
class BoxResponse:
    """What the box gets back: a refusal (``code`` set) or the upstream's answer, filtered, redacted
    and streamed. ``body`` must be consumed or closed by the task that called ``handle``."""

    status: int
    headers: tuple[Header, ...] = field(repr=False)
    body: AsyncIterator[bytes] = field(repr=False)
    code: str | None = None
    upstream_called: bool = False
    close: Callable[[], Awaitable[None]] | None = field(default=None, repr=False)

    async def aclose(self) -> None:
        """Release what the answer holds (the upstream connection, the in-flight slot), whether
        or not its body was ever read; idempotent. The listener calls it after every answer."""
        closer = getattr(self.body, "aclose", None)
        if closer is not None:
            await closer()
        if self.close is not None:
            await self.close()


def refusal(code: str, language: str, *, retry_after: int | None = None) -> BoxResponse:
    """A refusal in the kernel error shape, with the catalogue's message in ``language``."""
    body = json.dumps(error_body(code, language=language, request_id=new_id("req"))).encode()
    headers: tuple[Header, ...] = (("content-type", "application/json"),)
    if retry_after is not None:
        headers += (("retry-after", str(retry_after)),)
    return BoxResponse(status=ERROR_CODES[code], headers=headers, body=_one(body), code=code)


class _TooLarge(Exception):
    """A streamed body passed its route's ceiling."""


@dataclass(eq=False)
class _Meter:
    limit: int
    read: int = 0
    exceeded: bool = False


async def _bounded(source: AsyncIterator[bytes], meter: _Meter) -> AsyncIterator[bytes]:
    async for chunk in source:
        meter.read += len(chunk)
        if meter.read > meter.limit:
            meter.exceeded = True
            raise _TooLarge
        yield chunk


async def _whole(read: BodyReader) -> AsyncIterator[bytes]:
    data = await read()
    if data:
        yield data


class _Refused(Exception):
    def __init__(self, code: str, route_kind: str | None = None, detail: str | None = None):
        super().__init__(code)
        self.code = code
        self.route_kind = route_kind
        self.detail = detail  # a refused range or a cause: a rule, never a value


@dataclass(eq=False)
class _Call:
    exchange: Exchange | None = None
    cut: bool = False
    done: asyncio.Event = field(default_factory=asyncio.Event)
    stop: asyncio.Event = field(default_factory=asyncio.Event)  # set by the drain's deadline
    # A provider call sent upstream: its usage, the run credential it is written under, and the
    # one task that writes it (``Broker._record``), however many paths finish the call.
    usage: UsageMeter | None = field(default=None, repr=False)
    ctx: TenantContext | None = field(default=None, repr=False)
    recording: "asyncio.Task[None] | None" = field(default=None, repr=False)
    # The run's running cost (``broker.spend``), which the call's recorded cost is added to.
    spend: RunSpend | None = field(default=None, repr=False)
    # Its reservation against the run's max spend, settled by the usage write or released.
    reservation: Reservation | None = field(default=None, repr=False)


@dataclass(eq=False)
class _Run:
    routes: dict[str, RouteBinding | None]  # route name -> binding; None for credential_free
    calls: set[_Call] = field(default_factory=set)
    tokens: set[tuple[int, str]] = field(default_factory=set)  # (length, sha256 of lower-case)
    closed: bool = False
    # OpenAgenticFramework#55: the run's web access mode (``BoxSpec.web_access``) and the fencing
    # the broker asks M9 and reports to it with. Replaced by every open, like the routes.
    web_access: WebAccessMode = "listed_only"
    fencing: int | None = None
    # The hosts already reported to M9 as refused, so each is reported once (at most 64, as M9
    # keeps no more). Kept across opens: M9's record is the run's, not the attempt's.
    reported: set[str] = field(default_factory=set)
    # An ``ask`` run's sites (M10 point 3): what M09 last answered per host, when it last said
    # ``pending``, and one lock per host so one ask at a time reaches M09. ``attempt`` counts the
    # opens, so an answer that arrives after the run was opened again binds nothing.
    asked: dict[str, HostAccessAnswer] = field(default_factory=dict)
    asked_at: dict[str, float] = field(default_factory=dict)
    ask_locks: dict[str, asyncio.Lock] = field(default_factory=dict)
    # Hosts whose last ask failed (M09 unreachable): answered so until the next ask is due.
    unreachable: set[str] = field(default_factory=set)
    attempt: int = 0
    # Every secret of the run, as digests of each encoded form (``rules.secret_digests``): way 3
    # secrets the runner injected into the box, and every secret this broker fetched for one of
    # the run's calls. Only for keeping them out of usage rows; never a value. Cleared at drain.
    secrets: set[SecretDigest] = field(default_factory=set)
    seen: set[str] = field(default_factory=set)  # sha256 of each value already in ``secrets``
    # The run's pinned models and max_steps (``broker.steps``), from its engine spec; None for a
    # box that runs no frozen definition. ``steps`` counts the run's model calls: it starts at the
    # limits' ``model_calls_used`` (the earlier boxes') and grows by each one forwarded here.
    limits: ModelLimits | None = None
    steps: int = 0
    # oaf-runner#94: the long-lived run's current input ``steps`` counts for (0: none). Moved only
    # by M9's word: ``BoxSpec.input_seq`` at an open, or ``begin_input``; never by the box.
    input_seq: int = 0
    # P3-5e (``broker.spend``): the running cost of the run's recorded provider calls, against
    # the limits' ``max_spend``. Kept when the run is opened again, as ``steps`` is.
    spend: RunSpend = field(default_factory=RunSpend)
    # oaf-runner#74: M04's prices this run was answered, (provider id, model) -> (expiry on the
    # monotonic clock, price or None), held for ``PRICE_TTL_S``. Only a limited run is priced.
    prices: dict[tuple[str, str], tuple[float, ModelPrice | None]] = field(default_factory=dict)
    # oaf-runner#77: the run's pinned MCP servers, each a route named by its id (``broker.mcp``).
    mcp: frozenset[str] = frozenset()
    # oaf-runner#85: the run's pinned MCP tool ids, ``mcps_<hex>.<segment>``: the only tools a
    # ``tools/call`` to one of those servers may name.
    mcp_tools: frozenset[str] = frozenset()
    # OpenAgenticFramework#379: a system box's ``BoxSpec.credential_free_hosts``, whose
    # ``free.<host>`` routes carry the caps of section 3 *A system box's free routes*.
    system_hosts: tuple[str, ...] = ()
    # oaf-runner#5, the 401 rule: the connections whose one refresh this run has spent at this
    # broker, and those it has marked. A marked connection's every later call is refused 409
    # before anything is forwarded. Kept when the run is opened again (its next box), as
    # ``steps`` is; M05's ``last_refresh_run`` is the bound across broker processes.
    refresh_spent: set[str] = field(default_factory=set)
    marked: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class RunState:
    """One attempt's view of a run, as ``Broker.run_state`` reads it (no value, only digests)."""

    routes: dict[str, RouteBinding | None]
    mcp: frozenset[str]
    mcp_tools: frozenset[str]
    system_hosts: tuple[str, ...]
    limits: ModelLimits | None


def _target(base_url: str, rest: str, query: str | None, *, exact: bool = False) -> Target:
    parts = urlsplit(base_url)
    if parts.scheme not in _DEFAULT_PORT or not parts.hostname or "@" in parts.netloc:
        raise _Refused("broker.upstream_refused", detail="base-url")
    if (parts.query and not exact) or parts.fragment:
        raise _Refused("broker.upstream_refused", detail="base-url")
    try:
        port = parts.port or _DEFAULT_PORT[parts.scheme]
    except ValueError:
        raise _Refused("broker.upstream_refused", detail="base-url") from None
    if exact:
        # An MCP route's registered endpoint, sent to as registered, its own query included
        # (oaf-runner#77). A query from the box never gets here: ``_path`` refuses it.
        if query is not None:
            raise _Refused("broker.path_refused", "mcp")
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    else:
        target = parts.path.rstrip("/") + rest + (f"?{query}" if query is not None else "")
    try:
        encoded = target.encode("ascii")
    except UnicodeEncodeError:
        raise _Refused("broker.upstream_refused", detail="base-url") from None
    return Target(parts.scheme, parts.hostname, port, encoded)


class Broker:
    """The broker's request path. One instance serves every run on the machine.

    ``resolve``, ``network_backend`` and ``ssl_context`` are the seams a test replaces (a DNS stub,
    a backend that records which address each connection was opened to, a context trusting a test
    authority); none of them can turn a check off.
    """

    def __init__(
        self,
        *,
        identity: BrokerIdentity,
        vault: BrokerVault,
        providers: ProviderRoutes,
        connections: ConnectionRoutes | None = None,
        attention: ConnectionAttention | None = None,
        credential_free: CredentialFreeRoutes | None = None,
        allowlist: AllowlistSource = no_allowlist,
        platform_networks: Sequence[IPNetwork] = (),
        resolve: Resolver = system_resolver,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
        ssl_context: ssl.SSLContext | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_connection_body_bytes: int = MAX_CONNECTION_BODY_BYTES,
        token_cache: TokenCache | None = None,
        refusal_limiter: RefusalLimiter | None = None,
        usage: UsageRecorder | None = None,
        usage_attempt_timeout_s: float = USAGE_ATTEMPT_TIMEOUT_S,
        spend: RunSpendSource | None = None,
        prices: PriceSource | None = None,
        journal: SpendJournal | None = None,
        price_ttl_s: float = PRICE_TTL_S,
        mcp: McpServerRoutes | None = None,
        free_route_max_bytes: int = FREE_ROUTE_MAX_RESPONSE_BYTES,
        free_route_timeout_s: float = FREE_ROUTE_TIMEOUT_S,
        free_route_max_redirects: int = FREE_ROUTE_MAX_REDIRECTS,
        mail_opener: MailOpener | None = None,
        mail_gate: MailGate | None = None,
        mail_max_fetch_bytes: int = MAIL_MAX_FETCH_BYTES,
        mail_session_s: float = MAIL_SESSION_S,
        host_access: HostAccess | None = None,
        host_ask_interval_s: float = HOST_ASK_INTERVAL_S,
    ) -> None:
        # OpenAgenticFramework#55: M09, asked about a site an ``ask`` run has not bound and told
        # about one the broker refused. None: nobody is asked or told (a broker without M09).
        self._host_access = host_access
        self._host_ask_interval_s = host_ask_interval_s
        # A system box's free routes (OpenAgenticFramework#379): the caps are the broker's own. A
        # test may lower one so it need not send 25 MiB or wait 30 s; nothing may raise one.
        if not (
            0 < free_route_max_bytes <= FREE_ROUTE_MAX_RESPONSE_BYTES
            and 0 < free_route_timeout_s <= FREE_ROUTE_TIMEOUT_S
            and 0 <= free_route_max_redirects <= FREE_ROUTE_MAX_REDIRECTS
        ):
            raise ValueError("a free route's caps may be lowered, never raised")
        self.free_route_max_bytes = free_route_max_bytes
        self.free_route_timeout_s = free_route_timeout_s
        self.free_route_max_redirects = free_route_max_redirects
        # Mail routes (OpenAgenticFramework#382, #668): the caps may be lowered by a test, never
        # raised; the opener is the seam a test points at a local mail server.
        if not (
            0 < mail_max_fetch_bytes <= MAIL_MAX_FETCH_BYTES
            and 0 < mail_session_s <= MAIL_SESSION_S
        ):
            raise ValueError("a mail route's caps may be lowered, never raised")
        self._mail_opener: MailOpener = mail_opener if mail_opener is not None else default_opener
        self._mail_gate = mail_gate if mail_gate is not None else MailGate()
        self._mail_max_fetch = mail_max_fetch_bytes
        self._mail_session_s = mail_session_s
        self._identity = identity
        self._vault = vault
        self._providers = providers
        self._connections = connections
        # M05's refresh and mark for the 401 rule (oaf-runner#5). Without it an ``oauth`` route's
        # 401 is a refused refresh: 409 and the connection marked for the run, never a retry.
        self._attention = attention
        self._credential_free = credential_free
        self._allowlist = allowlist
        self._platform = tuple(platform_networks)
        self._resolve = resolve
        self._backend = network_backend
        self._ssl = ssl_context if ssl_context is not None else default_ssl_context()
        self._max_body = max_body_bytes
        self._max_connection_body = max_connection_body_bytes
        self._runs: dict[tuple[str, str], _Run] = {}
        # Fail safe by default: answers only while revocations are being read (``broker.tokens``).
        self.token_cache = (
            token_cache
            if token_cache is not None
            else TokenCache(fresh_within_s=REVOCATION_FRESHNESS_S)
        )
        self.refusal_limiter = refusal_limiter if refusal_limiter is not None else RefusalLimiter()
        # None only where nothing records (tests of other parts): the broker process passes M04.
        self._usage = usage
        self._usage_attempt_timeout = usage_attempt_timeout_s
        # M04's ``get_run_spend``: where a run's running cost starts. Without it a run with a
        # ``max_spend`` gets no provider call (its total cannot be known), never an unlimited one.
        self._spend = spend
        # M04's ``get_prices``: what a limited run's call may cost at most. Without it every model
        # call of a run with a ``max_spend`` is refused, never forwarded unpriced.
        self._prices = prices
        self._price_ttl = price_ttl_s
        # M05's registered endpoint of a pinned MCP server (``broker.mcp``, oaf-runner#77). Without
        # it every MCP route answers ``broker.destination_not_bound``, never an unchecked upstream.
        self._mcp = mcp
        # Where a limited run's reservations are made durable before its calls are forwarded
        # (``broker.journal``, oaf-runner#74). The broker process passes a ``FileJournal``; the
        # default keeps them in memory only, for a broker built in a test.
        self._journal: SpendJournal = journal if journal is not None else MemoryJournal()
        self._recordings: set[asyncio.Task[None]] = set()
        # Usage rows given up on (refused, or every attempt failed): counted and logged, never
        # with anything from the row.
        self.usage_writes_lost = 0

    def __repr__(self) -> str:
        return f"Broker(runs={len(self._runs)})"

    # --- the run's routes, given by start_box ---------------------------------------------------

    def open_run(
        self,
        tenant_id: str,
        run_id: str,
        routes: Iterable[RouteBinding] = (),
        credential_free: Iterable[str] = (),
        broker_token: SecretStr | None = None,
        token_digest: tuple[int, str] | None = None,
        injected_digests: Iterable[SecretDigest] = (),
        model_limits: ModelLimits | None = None,
        mcp_servers: Iterable[str] = (),
        mcp_tools: Iterable[str] = (),
        credential_free_hosts: Sequence[str] = (),
        web_access: WebAccessMode = "listed_only",
        fencing: int | None = None,
    ) -> None:
        """The run's bound routes (``BoxSpec.routes``), its ``credential_free`` route names and
        its pinned MCP servers' route names (``mcps_<hex>``, oaf-runner#77), with the pinned MCP
        tool ids (``mcps_<hex>.<segment>``, oaf-runner#85), each on one of those servers.

        ``broker_token`` is the token ``start_box`` got from M1 for this run: only its hash is
        kept, so the API relay refuses it from the box's first request rather than from the
        first one the broker happens to see at ``/c/``. ``token_digest`` is the same thing already
        hashed (:func:`token_digest`), which is how the runner's control call carries it: the
        value itself never crosses to the broker process before the box presents it.

        ``model_limits`` are the run's pinned models and ``max_steps`` (oaf-runner#64), from the
        engine spec M9 built, with ``model_calls_used`` where the run's step count starts
        (oaf-kernel#179), and its ``max_spend`` (P3-5e). Opening the run again keeps the larger
        of the count it holds and ``model_calls_used``, and the running cost it holds: a retried
        open is the same run, and its steps were already taken and its money spent.

        ``credential_free_hosts`` is a system box's ``BoxSpec.credential_free_hosts``
        (OpenAgenticFramework#379): each host's ``free.<host>`` route is opened with the caps of
        section 3 *A system box's free routes* (see the module docstring)."""
        hosts = tuple(credential_free_hosts)
        if not credential_free_hosts_admitted("system", hosts):
            raise ValueError("a system box's credential-free host is a plain lowercase DNS name")
        table: dict[str, RouteBinding | None] = {b.route: b for b in routes}
        table.update({name: None for name in credential_free})
        table.update({f"free.{host}": None for host in hosts})
        servers = frozenset(mcp_servers)
        if not all(is_mcp_route(s) for s in servers) or servers & table.keys():
            raise ValueError("an MCP route is mcps_<32 hex>, and no other route's name")
        tools = frozenset(mcp_tools)
        if not all(is_mcp_tool(t) and t.partition(".")[0] in servers for t in tools):
            raise ValueError("an MCP tool is mcps_<32 hex>.<segment> on a pinned server")
        run = self._runs.get((tenant_id, run_id))
        if run is not None:
            run.routes = table
            run.mcp = servers
            run.mcp_tools = tools
            run.system_hosts = hosts
            run.closed = False
            run.web_access, run.fencing = web_access, fencing
            run.attempt += 1
        else:
            run = self._runs[(tenant_id, run_id)] = _Run(
                table,
                mcp=servers,
                mcp_tools=tools,
                system_hosts=hosts,
                web_access=web_access,
                fencing=fencing,
            )
            # oaf-runner#74: reservations whose row's outcome stayed unknown -- in this process,
            # or in flight when an earlier broker process ended -- count on top of M04's total.
            run.spend.journal = self._journal
            run.spend.key = (tenant_id, run_id)
            run.spend.uncertain = self._journal.carried(tenant_id, run_id)
        if broker_token is not None:
            run.tokens.add(token_digest_of(broker_token.get_secret_value()))
        if token_digest is not None:
            run.tokens.add(token_digest)
        # Way 3 (the runner's ``start_box``): digests of each secret it wrote into the box.
        run.secrets.update(injected_digests)
        if model_limits is not None:
            run.limits = model_limits
            run.steps, run.input_seq = per_input_count(
                run.steps, run.input_seq, model_limits.model_calls_used, model_limits.input_seq
            )
            run.spend.limit(model_limits.max_spend)

    def begin_input(
        self, tenant_id: str, run_id: str, input_seq: int, model_calls_used: int
    ) -> bool:
        """M9 says the long-lived run started input ``input_seq``, which has used
        ``model_calls_used`` calls (M10 ``begin_input``, oaf-runner#94): applied by the same rule
        as an open (:func:`per_input_count`). Reached only through the runner's control channel,
        never from a box's request. ``False`` when the broker holds no such run (nothing to do: its
        next open carries M9's count)."""
        if type(input_seq) is not int or input_seq < 1:
            raise ValueError("input_seq is at least 1")
        if type(model_calls_used) is not int or model_calls_used < 0:
            raise ValueError("model_calls_used is a non-negative int")
        run = self._runs.get((tenant_id, run_id))
        if run is None or run.limits is None or run.limits.any_model:
            # No such run here, or a diagnostic or system box, which has no inputs: its own bound
            # is never moved by an input's word.
            return False
        run.steps, run.input_seq = per_input_count(
            run.steps, run.input_seq, model_calls_used, input_seq
        )
        return True

    def run_state(self, tenant_id: str, run_id: str) -> "RunState | None":
        """What one start attempt's open replaces on the run (its routes, MCP servers and tools,
        system hosts and limits), so ``RunListeners`` can put an attempt's back when a replacement
        that superseded it fails to start (oaf-runner#110). ``None``: no such run. Token digests
        are not part of it: an open only adds one, and the run keeps learning others (a token
        first seen on a request), so a rollback removes the failed attempt's digest instead."""
        run = self._runs.get((tenant_id, run_id))
        if run is None:
            return None
        return RunState(
            routes=dict(run.routes),
            mcp=run.mcp,
            mcp_tools=run.mcp_tools,
            system_hosts=run.system_hosts,
            limits=run.limits,
        )

    def restore_run_state(
        self,
        tenant_id: str,
        run_id: str,
        state: "RunState",
        *,
        drop_tokens: Iterable[tuple[int, str]] = (),
    ) -> None:
        """Put back what ``run_state`` read, and forget ``drop_tokens`` -- the failed attempt's own
        digest -- and nothing else of the run's token digests: any learned since the snapshot (the
        live box's token seen on a request, a rotation) stay. The run's counts (steps, spend,
        refreshes) are not touched: they are the run's, not an attempt's, and only ever grow. The
        run's cached lookups are dropped, so nothing resolved for the failed attempt is answered
        from the cache."""
        run = self._runs.get((tenant_id, run_id))
        if run is None:
            return
        run.routes = dict(state.routes)
        run.mcp = state.mcp
        run.mcp_tools = state.mcp_tools
        run.system_hosts = state.system_hosts
        run.limits = state.limits
        run.tokens.difference_update(drop_tokens)
        self.token_cache.drop_run(tenant_id, run_id)

    def close_run(self, tenant_id: str, run_id: str) -> None:
        """Forget the run: its routes, the token hashes the relay scans for, its cached lookups."""
        self._runs.pop((tenant_id, run_id), None)
        self.token_cache.drop_run(tenant_id, run_id)
        self._mail_gate.forget((tenant_id, run_id))

    def tokens_revoked(self, tenant_id: str, run_id: str) -> int:
        """``identity.broker_token.revoked`` (section 4 *Consumed*): drop the run's cached token
        lookups, so its next call asks M01 again. Returns how many entries went."""
        return self.token_cache.drop_run(tenant_id, run_id)

    def revocations_read(self, started_at: float) -> None:
        """The revocation consumer finished a successful read that started at ``started_at``
        (``token_cache.now()``): the cache may answer for ``REVOCATION_FRESHNESS_S`` after it."""
        self.token_cache.mark_fresh(started_at)

    def admit(self, request: BoxRequest, language: str) -> BoxResponse | None:
        """Take one unit of the request's source budget, or the 429 when there is none. Every
        admitted request is ``settle``d once. The API relay calls both too."""
        wait = self.refusal_limiter.take(_source_key(request))
        if wait is None:
            return None
        logger.info("broker refused: code=broker.rate_limited route_kind=-")
        return refusal("broker.rate_limited", language, retry_after=wait)

    def settle(self, request: BoxRequest, code: str | None) -> None:
        """Keep the unit for a refusal of the box's own; give it back for anything else."""
        if code is None or not counts_as_refusal(code, ERROR_CODES[code]):
            self.refusal_limiter.refund(_source_key(request))

    async def drain_run(self, tenant_id: str, run_id: str, timeout: float = DRAIN_TIMEOUT_S) -> int:
        """``stop_box``'s drain: refuse the run's new calls (``broker.run_ended``), wait at most
        ``timeout`` seconds, and never more than ``DRAIN_TIMEOUT_S``, for those in flight, then cut
        the rest. Returns how many were in flight when it was called."""
        timeout = min(timeout, DRAIN_TIMEOUT_S)  # section 2: stop_box drains for at most 10 s
        self.token_cache.drop_run(tenant_id, run_id)
        run = self._runs.get((tenant_id, run_id))
        if run is None:
            return 0
        run.closed = True
        calls = list(run.calls)
        if calls:
            waiters = [asyncio.ensure_future(c.done.wait()) for c in calls]
            _, pending = await asyncio.wait(waiters, timeout=timeout)
            for waiter in pending:
                waiter.cancel()
            for call in calls:
                if not call.done.is_set():
                    call.cut = True
                    call.stop.set()  # a call still waiting for the upstream's head ends too
                    if call.exchange is not None:
                        await call.exchange.cut()
            # Section 2: "writing their usage either way" -- before stop_box answers, while the
            # run credential the rows are written under is still live.
            # Not abandoned on a clock of its own: each write ends, stored or given up, within
            # its attempts' bound, and the drain returns only after every one has.
            await asyncio.gather(*(self._record(call) for call in calls))
        run.secrets.clear()  # every row of the run is written: nothing more to mask against
        run.seen.clear()
        return len(calls)

    def carries_known_token(self, text: str) -> bool:
        """Whether ``text`` holds, in any letter case and after up to three rounds of
        percent-decoding, a broker token this broker has accepted for a run it still serves. Only
        hashes are kept, never a value. For the API relay."""
        known = {t for run in self._runs.values() for t in run.tokens}
        if not known:
            return False
        lengths = {length for length, _ in known}
        digests = {digest for _, digest in known}
        shortest = min(lengths)
        current = text
        for _ in range(4):
            # Only runs of token characters are looked at, and only windows of a known length.
            for piece in _TOKEN_CHARS.findall(current.lower()):
                if len(piece) < shortest:
                    continue
                for length in lengths:
                    for start in range(len(piece) - length + 1):
                        if hash_token(piece[start : start + length]) in digests:
                            return True
            decoded = unquote(current.replace("+", " "))
            if decoded == current:
                return False
            current = decoded
        return True

    def stored_token_material(self) -> list[str]:
        """What the broker keeps that derives from a broker token: hashes only."""
        runs = self._runs.values()
        digests = [f"{length}:{digest}" for run in runs for length, digest in run.tokens]
        return digests + self.token_cache.keys()

    # --- the request path -----------------------------------------------------------------------

    async def handle(self, request: BoxRequest) -> BoxResponse:
        started = time.monotonic()
        language = preferred_language(_first(request.headers, "accept-language"))
        limited = self.admit(request, language)
        if limited is not None:
            return limited
        call: _Call | None = None
        run: _Run | None = None
        try:
            token, grant = await self._token(request)
            run = self._runs.get((grant.tenant_id, grant.run_id))
            if run is not None:
                call = _Call()
                run.calls.add(call)
                run.tokens.add(token_digest_of(token))
            ctx = _run_context(grant)
            if run is not None and run.closed:
                raise _Refused("broker.run_ended")
            if not await self._live(ctx):
                # Section 3: a dead run credential drops the cache entry, for every token of it.
                self.token_cache.drop_run(grant.tenant_id, grant.run_id)
                raise _Refused("broker.run_ended")
            name, rest, query = self._form(request, token)
            kind, binding, resolved, protocol, region = await self._destination(
                ctx, grant, run, name
            )
            if isinstance(resolved, MailRoute):
                # Section 3 *Mail routes*: the rest of the order is the mail route's own.
                assert binding is not None and binding.connection_id is not None
                answer = await self._mail(
                    request, run, call, ctx, grant, binding, resolved, rest, query
                )
                self.settle(request, None)
                await self._end_call(run, call)
                return answer
            route = resolved
            if (
                kind == "credential_free"
                and run is not None
                and free_route_host(name, run.system_hosts) is not None
            ):
                answer = await self._system_free(
                    request, run, call, route, rest, query, token, grant.tenant_id
                )
                self.settle(request, None)
                await self._end_call(run, call)
                return answer
            self._path(route, request.method, rest, query, kind)
            connection_id = binding.connection_id if binding is not None else None
            # oaf-runner#5: right after path and method, before the body or the upstream.
            self._unmarked(run, connection_id, kind)
            in_query = route.inject_encoding == "query"
            # A key in the query is a fixed key: no refresh renews it, so its 401 is the answer.
            oauth = (
                kind == "connection"
                and route.auth == "oauth"
                and connection_id is not None
                and not in_query
            )
            push = kind == "connection" and is_receive_pack(request.method, rest)
            declared = self._body_form(request, kind, push)
            target = _target(route.base_url, rest, query, exact=kind == "mcp")
            addresses = await self._address(target, grant.tenant_id, kind)
            if kind == "provider" and run is not None:
                # P3-5e: a run at its limit, or whose spend is unknown, is refused before the key
                # and the body; the call's own reservation follows once the body is read.
                await self._spend_check(ctx, grant, run)
            meter: _Meter | None = None
            body: Body
            if kind == "connection":
                # Streamed, never collected (S10-3): a pack can be large.
                meter = _Meter(self._max_connection_body)
                body = await self._stream_body(request, declared, meter, push, grant.run_id)
            elif kind == "mcp":
                # oaf-runner#85: the JSON-RPC request is read and checked against the run's pinned
                # tools before the server's secret is fetched; the bytes checked are the bytes sent.
                body = await self._whole_body(request, kind)
                self._mcp_call(run, name, body)
            aws: AwsKey | None = None
            secret: str | None = None
            if region is not None:
                aws = await self._aws_key(ctx, grant, binding)
            else:
                secret = await self._secret(ctx, grant, binding, route, kind, name)
            # oaf-runner#5: an ``oauth`` route's body of at most 64 KiB is buffered, after the
            # secret (every refusal before it still leaves the body unread), so a 401 can be
            # retried once with it; a larger one is streamed as read and never retried.
            retryable = False
            if oauth and meter is not None:
                body, retryable = await self._retry_buffer(body)
            asked: ModelCall | None = None
            if kind not in ("connection", "mcp"):
                body = await self._whole_body(request, kind)
                if kind == "provider" and run is not None:
                    # oaf-runner#64: the model and the step are checked on the body before
                    # anything is forwarded. After the key fetch, so the refusals that come before
                    # the body (a deleted or unbound key) still leave it unread.
                    reservation = await self._reserve(
                        ctx, grant, run, binding, protocol, request.method, rest, body
                    )
                    if call is not None:
                        call.spend, call.reservation = run.spend, reservation
                    try:
                        asked = self._model_limits(
                            run, binding, protocol, request.method, rest, body
                        )
                    except _Refused:
                        run.spend.release(reservation)
                        raise
                if not body and request.method not in ("POST", "PUT", "PATCH"):
                    body = None
            if in_query:
                # oaf-kernel#42: the service takes its key only as a query parameter. It is added
                # after every check of the box's own query, and is written into no header.
                assert secret is not None and route.inject_header is not None
                target = _target(
                    route.base_url, rest, query_with_secret(query, route.inject_header, secret)
                )
            injected = (
                encode_injection(route, secret) if secret is not None and not in_query else None
            )
            forwarded = strip_for_upstream(request.headers, route.inject_header, [token])
            if kind == "connection":
                forwarded = [(n, v) for n, v in forwarded if norm(n) in CONNECTION_REQUEST_HEADERS]
            if aws is not None:
                # ADR 0001 rule 8: only what AWS needs, then signed whole (``broker.sigv4``).
                forwarded = [
                    (n, v) for n, v in forwardable(forwarded) if norm(n) != "accept-encoding"
                ]
            forwarded.append(("Accept-Encoding", "identity"))
            if injected is not None:
                assert route.inject_header is not None
                forwarded.append((route.inject_header, injected))
            signature: list[tuple[str, str]] = []
            if aws is not None:
                assert region is not None
                signature = sign_sigv4(
                    method=request.method,
                    host=target.host_header.decode("ascii"),
                    target=target.target.decode("ascii"),
                    headers=forwarded,
                    body=body if isinstance(body, bytes) else b"",
                    key=aws,
                    region=region,
                )
                forwarded.extend(signature)
            if call is not None and call.cut:
                raise _Refused("broker.run_ended", kind)
            exposed = {injected, secret, token}
            if secret:
                # S10-3's forms on every route kind (oaf-runner#63): a provider upstream that
                # echoes its request credentials is redacted of the same forms a connection's is.
                exposed.update(injected_secret_forms(secret))
            if aws is not None:
                # The key pair, plain and in S10-3's forms, and the header carrying the signature.
                for part in aws.values():
                    exposed.add(part)
                    exposed.update(injected_secret_forms(part))
                exposed.update(v for n, v in signature if norm(n) == "authorization")
            hidden = sorted({s for s in exposed if s}, key=len, reverse=True)
            forms = HiddenForms(hidden)  # once per call, for the headers, the body and the row
            if run is not None:
                for value in hidden:
                    marker = hash_token(value)
                    if marker not in run.seen:  # the encoded forms are worked out once a run
                        run.seen.add(marker)
                        run.secrets.update(secret_digests(value))
            if kind == "provider" and call is not None and binding is not None:
                # Before the request leaves: a call cut while waiting for the head still reached
                # the provider, so it still gets its row.
                assert binding.provider_id is not None
                call.ctx = ctx
                call.spend = run.spend if run is not None else None
                call.usage = UsageMeter.start(
                    call_id=new_id("call"),
                    run_id=grant.run_id,
                    version_ref=grant.version_ref,
                    provider_id=binding.provider_id,
                    body=body if isinstance(body, bytes) else None,
                    headers=request.headers,
                    hidden=hidden,
                    digests=run.secrets if run is not None else None,
                    # Bedrock names its model in the path, not the body (``broker.steps``).
                    model=asked.model if asked is not None and region is not None else None,
                    forms=forms,
                )
                call.usage.started = started
            # Checked again right before sending (review round 1): another call of the run may
            # have marked the connection while this one awaited its secret or its body.
            self._unmarked(run, connection_id, kind)
            exchange = await self._send(
                addresses, target, request.method, forwarded, body, declared, kind, call, meter
            )
            if oauth and exchange.status == 401:
                # The 401 rule (amended 2026-11-20, oaf-runner#5). Whatever is answered, the
                # first credential's every form stays hidden in what the box gets back.
                assert run is not None and connection_id is not None and secret is not None
                outcome = await self._on_oauth_401(ctx, run, connection_id, retryable)
                if outcome != "answer":
                    await exchange.cut()  # the upstream's 401 never reaches the box
                    if outcome == "refuse" or connection_id in run.marked:
                        # A mark made by another call of the run while this one waited on its
                        # refresh stops the retry too.
                        raise _Refused("broker.connection_needs_attention", kind, "refused")
                    secret = await self._secret(ctx, grant, binding, route, kind, name)
                    assert secret is not None and route.inject_header is not None
                    injected = encode_injection(route, secret)
                    header = norm(route.inject_header)
                    forwarded = [(n, v) for n, v in forwarded if norm(n) != header]
                    forwarded.append((route.inject_header, injected))
                    renewed = {injected, secret, *injected_secret_forms(secret)}
                    hidden = sorted({*hidden, *(v for v in renewed if v)}, key=len, reverse=True)
                    forms = HiddenForms(hidden)
                    for value in renewed:
                        marker = hash_token(value)
                        if value and marker not in run.seen:
                            run.seen.add(marker)
                            run.secrets.update(secret_digests(value))
                    if call is not None and call.cut:
                        raise _Refused("broker.run_ended", kind)
                    self._unmarked(run, connection_id, kind)  # marked during the secret's re-read
                    exchange = await self._send(
                        addresses, target, request.method, forwarded, body, declared, kind, call
                    )
                    if exchange.status == 401:
                        await exchange.cut()
                        await self._report_revoked(ctx, run, connection_id)
                        raise _Refused("broker.connection_needs_attention", kind, "revoked")
        except _Refused as refused:
            _log_refusal(refused)
            self.settle(request, refused.code)
            # A call that reached the provider and then failed (or was cut) before an answer may
            # still be charged: its row is written, status error, counts unknown. Every other
            # refusal comes before any meter exists, and this writes nothing for it.
            await self._end_call(run, call)
            return refusal(refused.code, language)
        except BaseException:
            # A cancelled listener task (the box hung up, shutdown) after the request went out:
            # the write starts here, synchronously, and the call stays in flight -- so a drain
            # still waits for it -- until the write ends. Then the cancellation goes on.
            self.settle(request, None)
            self._close_call(run, call)
            raise
        self.settle(request, None)

        if call is not None:
            call.exchange = exchange
            if call.usage is not None:
                call.usage.answered(exchange.status, exchange.headers)
            if call.cut:
                await exchange.cut()
        try:
            # oaf-runner#63 round 1: a header in which a hidden form survives redaction, or a body
            # in a charset the redactor cannot match in, refuses the whole answer.
            headers = tuple(response_headers(exchange.headers, hidden, forms))
            charset = body_charset(exchange.headers)
        except (EchoSurvived, Unscannable) as failed:
            detail = "echo-survived" if isinstance(failed, EchoSurvived) else "charset"
            _log_refusal(_Refused("broker.upstream_unreachable", kind, detail))
            try:
                await exchange.cut()
            finally:
                await self._end_call(run, call)
            return refusal("broker.upstream_unreachable", language)
        logger.info("broker call: route_kind=%s status=%s", kind, exchange.status)

        async def close() -> None:
            try:
                await exchange.cut()
            finally:
                await self._end_call(run, call)

        return BoxResponse(
            status=exchange.status,
            headers=headers,
            body=self._stream(exchange, hidden, run, call, charset, kind, forms),
            upstream_called=True,
            close=close,
        )

    async def _mail(
        self,
        request: BoxRequest,
        run: _Run | None,
        call: _Call | None,
        ctx: TenantContext,
        grant: BrokerGrant,
        binding: RouteBinding,
        route: MailRoute,
        rest: str,
        query: str | None,
    ) -> BoxResponse:
        """One mail request (section 3 *Mail routes*), after the destination step. The order: path
        and method (403 ``broker.path_refused``) -> a connection the run marked (409) -> the
        mailbox against the route's list (403 ``broker.path_refused``) -> the values and, on a
        send, the body (403 ``broker.mail_request_invalid``, 413 ``broker.mail_cap_exceeded`` on the
        body cap) -> the endpoint pair (403 ``broker.upstream_refused``) -> the run's mail limits
        (429 ``broker.rate_limited``) -> the address check (403 ``broker.upstream_refused``) -> the
        secret (M03, per request) -> the message built and its cap -> one upstream session. Every
        refusal before the session contacts nothing."""
        kind: RouteKind = "mail"
        connection_id = binding.connection_id
        assert connection_id is not None
        pairs = parse_qsl(query or "", keep_blank_values=True)
        if not route.admits(request.method, rest, pairs):
            raise _Refused("broker.path_refused", kind)
        self._unmarked(run, connection_id, kind)
        if not route.mailbox_listed(rest):
            raise _Refused("broker.path_refused", kind, "mailbox")
        try:
            plan = plan_mail_request(route, request.method, rest, pairs)
        except MailRequestInvalid:
            raise _Refused("broker.mail_request_invalid", kind, "value") from None
        send: MailSend | None = None
        if plan.op == "send":
            send = await self._mail_send_body(request, route)
        elif _has_body(request.headers):
            raise _Refused("broker.mail_request_invalid", kind, "body")
        if not mail_endpoint_admitted(route.protocol, route.port, route.tls):
            raise _Refused("broker.upstream_refused", kind, "endpoint")
        key = (grant.tenant_id, grant.run_id)
        if not self._mail_gate.enter(key):
            raise _Refused("broker.rate_limited", kind, "mail-limit")
        try:
            addresses = await self._mail_address(route, grant.tenant_id)
            username, password = await self._mail_secret(ctx, connection_id, route)
            forms = mail_secret_forms(username, password)
            if run is not None:
                for value in forms:
                    marker = hash_token(value)
                    if marker not in run.seen:
                        run.seen.add(marker)
                        run.secrets.update(secret_digests(value))
            if send is not None:
                sender = route.sender if route.sender is not None else username
                if not sender_valid(sender):
                    raise _Refused("broker.mail_request_invalid", kind, "sender")
                given = dict(send.headers)
                message_id = given.get("Message-ID") or make_msgid(domain=sender.rpartition("@")[2])
                if "Message-ID" not in given:
                    send = dataclasses.replace(
                        send, headers=(*send.headers, ("Message-ID", message_id))
                    )
                try:
                    message = build_message(send, sender)
                except MailCapExceeded:
                    raise _Refused("broker.mail_cap_exceeded", kind, "sent-message") from None
                except (MailRequestInvalid, ValueError):
                    # A body ``from`` other than the sender, or a value the message writer
                    # refuses: outside the grammar either way, and nothing has been sent.
                    raise _Refused("broker.mail_request_invalid", kind, "message") from None
                session = run_smtp(
                    route,
                    username,
                    password,
                    sender,
                    send.recipients,
                    message,
                    message_id,
                    opener=self._mail_opener,
                    addresses=addresses,
                    context=self._ssl,
                )
            else:
                session = run_imap(
                    plan,
                    route,
                    username,
                    password,
                    opener=self._mail_opener,
                    addresses=addresses,
                    context=self._ssl,
                    max_fetch_bytes=self._mail_max_fetch,
                )
            answer = await self._mail_session(session, call)
        finally:
            self._mail_gate.leave(key)
        answer = redact_answer(answer, forms)
        logger.info("broker call: route_kind=mail status=%s", answer.status)
        return BoxResponse(
            status=answer.status,
            headers=(("content-type", answer.content_type),),
            body=_one(answer.body),
            upstream_called=True,
        )

    async def _mail_send_body(self, request: BoxRequest, route: MailRoute) -> MailSend:
        """The send's JSON body: ``application/json``, at most ``MAIL_MAX_SEND_BODY_BYTES`` (a
        declared length over it refused before a byte is read), then the grammar."""
        kind: RouteKind = "mail"
        content_type = (_first(request.headers, "content-type") or "").split(";")[0].strip()
        if content_type.lower() != "application/json":
            raise _Refused("broker.mail_request_invalid", kind, "content-type")
        if any(norm(n) == "content-encoding" for n, _ in request.headers):
            raise _Refused("broker.mail_request_invalid", kind, "content-encoding")
        declared = _declared_length(request.headers)
        if declared is not None and declared > MAIL_MAX_SEND_BODY_BYTES:
            raise _Refused("broker.mail_cap_exceeded", kind, "send-body")
        meter = _Meter(MAIL_MAX_SEND_BODY_BYTES)
        source = request.stream_body() if request.stream_body is not None else None
        body = bytearray()
        try:
            async for chunk in _bounded(
                source if source is not None else _whole(request.read_body), meter
            ):
                body += chunk
        except _TooLarge:
            raise _Refused("broker.mail_cap_exceeded", kind, "send-body") from None
        try:
            return parse_send_body(bytes(body), route.sender)
        except MailRequestInvalid:
            raise _Refused("broker.mail_request_invalid", kind, "send-body") from None

    async def _mail_address(self, route: MailRoute, tenant_id: str) -> list[str]:
        """Section 2's address check on the connection's mail host, route kind ``mail``: a host
        resolving to a private, loopback, metadata or platform address needs an allowlist entry
        for this tenant and kind."""
        try:
            allowlist = await self._allowlist(tenant_id, "mail")
            checked = await check_address(
                route.host,
                route.port,
                tenant_id=tenant_id,
                route_kind="mail",
                allowlist=allowlist,
                platform_networks=self._platform,
                resolve=self._resolve,
            )
        except AddressRefused as refused:
            raise _Refused("broker.upstream_refused", "mail", refused.refused_range) from None
        return [str(address) for address in checked]

    async def _mail_secret(
        self, ctx: TenantContext, connection_id: str, route: MailRoute
    ) -> tuple[str, str]:
        """The user name and password for this request from ``M03.credential_for_broker``, never
        kept. ``username`` ``None`` on the route means the secret's own ``username`` field
        (amended 2026-12-02, OpenAgenticFramework#668)."""
        try:
            value = await self._vault.credential_for_broker(ctx, connection_id)
        except ApiError as error:
            raise _Refused(_refusal_code(error), "mail") from None
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", "mail", type(exc).__name__) from None
        password = value.fields.get(route.secret_field)
        if password is None or not password.get_secret_value():
            raise _Refused("broker.destination_not_bound", "mail")
        username = route.username
        if username is None:
            stored = value.fields.get("username")
            username = stored.get_secret_value() if stored is not None else ""
        if not username or any(c in username for c in "\r\n\0"):
            raise _Refused("broker.destination_not_bound", "mail", "username")
        return username, password.get_secret_value()

    async def _mail_session(
        self, session: "Awaitable[MailAnswer]", call: _Call | None
    ) -> MailAnswer:
        """The upstream session, bounded by the session cap and cut by the run's drain."""
        task = asyncio.ensure_future(session)
        waiters: set[asyncio.Future[object]] = {task}  # type: ignore[arg-type]
        stop: asyncio.Task[bool] | None = None
        if call is not None:
            stop = asyncio.ensure_future(call.stop.wait())
            waiters.add(stop)  # type: ignore[arg-type]
        try:
            done, _ = await asyncio.wait(
                waiters, timeout=self._mail_session_s, return_when=asyncio.FIRST_COMPLETED
            )
            if task not in done:
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
                if stop is not None and stop in done:
                    raise _Refused("broker.run_ended", "mail", "drained")
                raise _Refused("broker.upstream_unreachable", "mail", "session-cap")
            try:
                return task.result()
            except MailTooLarge:
                raise _Refused("broker.mail_cap_exceeded", "mail", "fetched-message") from None
            except MailUnreachable as failed:
                raise _Refused("broker.upstream_unreachable", "mail", failed.cause) from None
            except Exception as failed:
                # Anything a hostile or broken server provokes in parsing is that server's
                # failure, answered as one and never as the broker's own error.
                cause = type(failed).__name__
                raise _Refused("broker.upstream_unreachable", "mail", cause) from None
        finally:
            if stop is not None:
                stop.cancel()
            if not task.done():
                task.cancel()

    async def _send(
        self,
        addresses: list[IPAddress],
        target: Target,
        method: str,
        forwarded: list[Header],
        body: Body,
        declared: int | None,
        kind: RouteKind,
        call: _Call | None,
        meter: "_Meter | None" = None,
    ) -> Exchange:
        try:
            return await open_exchange(
                addresses=addresses,
                target=target,
                method=method,
                headers=forwarded,
                body=body,
                body_length=declared if kind == "connection" else None,
                ssl_context=self._ssl,
                network_backend=self._backend,
                cancel=call.stop if call is not None else None,
            )
        except UpstreamFailed as failed:
            if not failed.sent and call is not None:
                call.usage = None  # no connection was ever opened: nothing reached it
            if meter is not None and meter.exceeded:
                raise _Refused("broker.request_form_refused", kind, "body-size") from None
            if failed.cause == "cut":
                raise _Refused("broker.run_ended", kind, "drained") from None
            raise _Refused("broker.upstream_unreachable", kind, failed.cause) from None

    @staticmethod
    def _unmarked(run: _Run | None, connection_id: str | None, kind: RouteKind) -> None:
        """Refuse a call on a connection this run has marked (the 401 rule, oaf-runner#5)."""
        if run is not None and connection_id is not None and connection_id in run.marked:
            raise _Refused("broker.connection_needs_attention", kind, "marked")

    @staticmethod
    async def _retry_buffer(body: Body) -> tuple[Body, bool]:
        """An ``oauth`` route's body (oaf-runner#5): whole bytes and ``True`` when it is at most
        ``OAUTH_RETRY_BODY_MAX_BYTES``, so it can be sent twice; otherwise the bytes read so far
        and the rest still unread, as one stream sent once, and ``False``."""
        if body is None or isinstance(body, bytes):
            return body, True
        source = aiter(body)
        read: list[bytes] = []
        size = 0
        try:
            while size <= OAUTH_RETRY_BODY_MAX_BYTES:
                try:
                    chunk = await anext(source)
                except StopAsyncIteration:
                    return b"".join(read), True
                read.append(chunk)
                size += len(chunk)
        except _TooLarge:
            raise _Refused("broker.request_form_refused", "connection", "body-size") from None

        async def rest() -> AsyncIterator[bytes]:
            for chunk in read:
                yield chunk
            async for chunk in source:
                yield chunk

        return rest(), False

    async def _on_oauth_401(
        self, ctx: TenantContext, run: _Run, connection_id: str, retryable: bool
    ) -> Literal["retry", "answer", "refuse"]:
        """One 401 on an ``oauth`` route (oaf-runner#5): ``retry`` the request once, return the
        401 as the ``answer`` (a body too large to retry, after a refresh), or ``refuse`` it 409,
        the connection then marked for the run. One refresh per connection per run, spent
        whatever M05 answers; an M05 that cannot be reached is a refused refresh."""
        if connection_id in run.refresh_spent:
            await self._report_revoked(ctx, run, connection_id)
            return "refuse"
        run.refresh_spent.add(connection_id)  # spent before the await, whatever the answer
        if self._attention is None:
            run.marked.add(connection_id)
            return "refuse"
        try:
            answer = await self._attention.request_token_refresh(ctx, connection_id)
        except Exception as exc:
            logger.warning("broker token refresh failed: cause=%s", type(exc).__name__)
            run.marked.add(connection_id)  # fail closed, and ask no more
            return "refuse"
        if answer.outcome == "refreshed":
            return "retry" if retryable else "answer"
        if answer.outcome == "already_asked":
            await self._report_revoked(ctx, run, connection_id)
            return "refuse"
        run.marked.add(connection_id)  # failed: M05 marked it refresh_failed; report nothing
        return "refuse"

    async def _report_revoked(self, ctx: TenantContext, run: _Run, connection_id: str) -> None:
        """Mark the connection for the run, then report ``revoked`` to M05 once. The run's mark
        stands whatever the report does: nothing more is forwarded or asked."""
        if connection_id in run.marked:
            return
        run.marked.add(connection_id)
        if self._attention is None:
            return
        try:
            await self._attention.report_connection_needs_attention(ctx, connection_id)
        except Exception as exc:
            logger.warning("broker needs-attention report failed: cause=%s", type(exc).__name__)

    async def _stream(
        self,
        exchange: Exchange,
        hidden: list[str],
        run: _Run | None,
        call: _Call | None,
        charset: str | None = None,
        kind: str = "-",
        forms: HiddenForms | None = None,
    ) -> AsyncIterator[bytes]:
        # P3-5e (review round 1): AWS's binary event stream is framed with lengths and CRCs, so it
        # is never byte-redacted: a secret found in it cuts the answer instead.
        framed = any(
            norm(n) == "content-type" and v.split(";")[0].strip().lower() == AWS_EVENT_STREAM
            for n, v in exchange.headers
        )
        redactor = Redactor(hidden, charset, forms, refuse_on_match=framed)
        usage = call.usage if call is not None else None
        try:
            async for chunk in exchange.chunks():
                out = redactor.feed(chunk)
                if out:
                    if usage is not None:
                        usage.feed(out)  # redacted: a secret echoed upstream never reaches a row
                    yield out
            rest = redactor.finish()
            if rest:
                if usage is not None:
                    usage.feed(rest)
                yield rest
            if usage is not None and not (call is not None and call.cut):
                usage.finished()
        except EchoSurvived:
            # Cut, not ended: the listener drops the connection without the final chunk, so the
            # box reads a truncated answer, never one that looks whole.
            _log_refusal(_Refused("broker.upstream_unreachable", kind, "echo-survived"))
            raise
        finally:
            try:
                await exchange.cut()
            finally:
                await self._end_call(run, call)

    async def _system_free(
        self,
        request: BoxRequest,
        run: _Run,
        call: _Call | None,
        route: UpstreamRoute,
        rest: str,
        query: str | None,
        token: str,
        tenant_id: str,
    ) -> BoxResponse:
        """A system box's free route (section 3 *A system box's free routes*, see the module
        docstring): the whole exchange, every redirect followed, read and checked before the box
        gets any of it. Raises ``_Refused`` with the hops followed as its detail."""
        kind: RouteKind = "credential_free"
        if request.method != "GET":
            raise _Refused("broker.path_refused", kind, "hops=0")
        target = _target(route.base_url, rest, query)
        # Nothing injected; every credential the box sent, the broker token and ``OAF-*`` gone.
        forwarded = strip_for_upstream(request.headers, None, [token])
        forwarded.append(("Accept-Encoding", "identity"))
        hidden = [token]
        forms = HiddenForms(hidden)
        hops = 0
        try:
            # The whole exchange, the first hop's resolution included (review round 1): a stalled
            # lookup is the time cap's too.
            async with asyncio.timeout(self.free_route_timeout_s):
                try:
                    addresses = await self._address(target, tenant_id, kind)
                except _Refused as refused:
                    raise _Refused(refused.code, kind, f"hops=0 {refused.detail}") from None
                while True:
                    status, headers, body = await self._free_hop(
                        call, addresses, target, forwarded, hidden, forms, hops
                    )
                    if status not in FREE_ROUTE_REDIRECT_STATUSES:
                        break
                    if hops >= self.free_route_max_redirects:
                        raise _Refused("broker.redirect_refused", kind, f"hops={hops} sixth")
                    current = "https://" + target.host + target.target.decode("ascii")
                    following = free_route_redirect_target(
                        _first(headers, "location"), current, run.system_hosts
                    )
                    if following is None:
                        raise _Refused("broker.redirect_refused", kind, f"hops={hops} location")
                    parts = urlsplit(following)
                    assert parts.hostname is not None
                    target = Target(
                        "https",
                        parts.hostname,
                        443,
                        following.removeprefix(f"https://{parts.hostname}").encode("ascii"),
                    )
                    try:
                        addresses = await self._address(target, tenant_id, kind)
                    except _Refused as refused:
                        raise _Refused(
                            "broker.redirect_refused", kind, f"hops={hops} {refused.detail}"
                        ) from None
                    hops += 1
        except TimeoutError:
            raise _Refused("broker.upstream_timeout", kind, f"hops={hops}") from None
        try:
            answer_headers = tuple(response_headers(headers, hidden, forms))
        except EchoSurvived:
            raise _Refused("broker.upstream_unreachable", kind, "echo-survived") from None
        logger.info("broker call: route_kind=%s status=%s hops=%s", kind, status, hops)
        return BoxResponse(
            status=status, headers=answer_headers, body=_one(body), upstream_called=True
        )

    async def _free_hop(
        self,
        call: _Call | None,
        addresses: list[IPAddress],
        target: Target,
        headers: list[Header],
        hidden: list[str],
        forms: HiddenForms,
        hops: int,
    ) -> tuple[int, list[Header], bytes]:
        """One hop of a system box's free route, its body read whole and redacted of the broker
        token, at most ``free_route_max_bytes`` of it as received."""
        kind: RouteKind = "credential_free"
        try:
            exchange = await open_exchange(
                addresses=addresses,
                target=target,
                method="GET",
                headers=headers,
                body=None,
                ssl_context=self._ssl,
                network_backend=self._backend,
                cancel=call.stop if call is not None else None,
            )
        except UpstreamFailed as failed:
            if failed.cause == "cut":
                raise _Refused("broker.run_ended", kind, f"hops={hops} drained") from None
            raise _Refused("broker.upstream_unreachable", kind, f"hops={hops}") from None
        if call is not None:
            call.exchange = exchange
        try:
            try:
                declared = _declared_length(exchange.headers)
            except _Refused:
                raise _Refused("broker.upstream_unreachable", kind, f"hops={hops}") from None
            if declared is not None and declared > self.free_route_max_bytes:
                raise _Refused("broker.response_too_large", kind, f"hops={hops} declared")
            try:
                redactor = Redactor(hidden, body_charset(exchange.headers), forms)
            except Unscannable:
                raise _Refused("broker.upstream_unreachable", kind, f"hops={hops}") from None
            received = 0
            out = bytearray()
            try:
                async for chunk in exchange.chunks():
                    received += len(chunk)
                    if received > self.free_route_max_bytes:
                        raise _Refused("broker.response_too_large", kind, f"hops={hops}")
                    out += redactor.feed(chunk)
                out += redactor.finish()
            except UpstreamFailed:
                if call is not None and call.cut:
                    raise _Refused("broker.run_ended", kind, f"hops={hops} drained") from None
                raise _Refused("broker.upstream_unreachable", kind, f"hops={hops}") from None
            except EchoSurvived:
                raise _Refused("broker.upstream_unreachable", kind, "echo-survived") from None
            return exchange.status, exchange.headers, bytes(out)
        finally:
            await exchange.cut()

    def _start_record(self, call: _Call | None) -> "asyncio.Task[None] | None":
        """The call's one usage write, started if it is not already; None when nothing records."""
        if call is None or call.usage is None or call.ctx is None or self._usage is None:
            return None
        if call.recording is None:
            task = asyncio.ensure_future(
                self._write_usage(call.ctx, call.usage, call.spend, call.reservation)
            )
            call.recording = task
            self._recordings.add(task)
            task.add_done_callback(self._recordings.discard)
        return call.recording

    def _close_call(self, run: _Run | None, call: _Call | None) -> "asyncio.Task[None] | None":
        """End the call: start its usage write and finish it (``done``, out of the run's calls)
        only once the write has ended, so a drain that sees the call waits for its row. Never
        awaits, so it runs whole even in a task that is being cancelled."""
        task = self._start_record(call)
        if task is None:
            self._finish(run, call)
            return None
        task.add_done_callback(lambda _done: self._finish(run, call))
        return task

    async def _end_call(self, run: _Run | None, call: _Call | None) -> None:
        task = self._close_call(run, call)
        if task is not None:
            with contextlib.suppress(Exception):
                await asyncio.shield(task)

    async def _record(self, call: _Call | None) -> None:
        """Write the call's usage row, once: the first path to finish the call starts the one
        write, and every path waits for that same write (bounded by the caller)."""
        if self._start_record(call) is None:
            return
        assert call is not None and call.recording is not None
        with contextlib.suppress(Exception):
            # Shielded: a box that hangs up, or a cancelled listener task, does not cancel the
            # write; it finishes on its own.
            await asyncio.shield(call.recording)

    async def _write_usage(
        self,
        ctx: TenantContext,
        meter: UsageMeter,
        spend: RunSpend | None = None,
        reservation: Reservation | None = None,
    ) -> None:
        assert self._usage is not None
        record = meter.record()  # once: a retry resends the same row, the same call_id
        # P3-5e: how the write ended, for the run's running cost. Anything but a stored row is
        # ``unknown``: the run's total is read again from M04 before its next call.
        outcome: Outcome = ("unknown", None)
        cause = "-"
        refused = False
        try:
            outcome, cause, refused = await self._attempt_usage(ctx, record)
        finally:
            if spend is not None:
                substituted = (
                    record.answered_model is not None
                    and record.answered_model != record.requested_model
                )
                spend.settle(
                    reservation,
                    outcome,
                    substituted=substituted,
                    # Only an answer lost in transit is asked again: M04 refused a refused one.
                    retry=None if refused else (lambda: self._retry_usage(ctx, record)),
                )
        if outcome[0] == "unknown":
            self.usage_writes_lost += 1
            logger.warning(
                "broker usage lost: cause=%s lost_total=%d", cause, self.usage_writes_lost
            )

    async def _retry_usage(self, ctx: TenantContext, record: UsageRecordIn) -> Outcome:
        """An unknown outcome's record sent again, before the run's total is next read: the same
        ``call_id``, so M04 stores it at most once (``RunSpend._confirm``)."""
        outcome, _cause, _refused = await self._attempt_usage(ctx, record)
        return outcome

    async def _attempt_usage(
        self, ctx: TenantContext, record: UsageRecordIn
    ) -> tuple[Outcome, str, bool]:
        """The write and its retry: the same record, so the same ``call_id``, which is M04's
        idempotency key (and the internal call's, ``RemoteUsageRecorder``). A refusal is not
        retried. Returns how it ended, when it did not store why (a rule, never a value), and
        whether M04 refused it."""
        assert self._usage is not None
        cause = "-"
        for attempt in range(1, USAGE_ATTEMPTS + 1):
            try:
                stored = await asyncio.wait_for(
                    self._usage.record_usage(ctx, record), timeout=self._usage_attempt_timeout
                )
            except ApiError as refused:
                logger.info("broker usage refused: code=%s", refused.code)
                return ("unknown", None), refused.code, True
            except Exception as exc:
                cause = type(exc).__name__
                logger.info("broker usage not written: cause=%s attempt=%d", cause, attempt)
                continue
            logger.info("broker usage recorded: status=%s", record.status)
            if stored is None:
                return ("unknown", None), "no-row-answered", False
            # The cost M04 worked out for the row it stored (``None``: it could not price it).
            return ("stored", stored.estimated_cost), "-", False
        return ("unknown", None), cause, False

    @staticmethod
    def _finish(run: _Run | None, call: _Call | None) -> None:
        if call is None:
            return
        if call.spend is not None:
            # A reservation no usage write settled: the call was never sent. Nothing was spent.
            call.spend.release(call.reservation)
        call.done.set()
        if run is not None:
            run.calls.discard(call)

    async def _token(self, request: BoxRequest) -> tuple[str, BrokerGrant]:
        values = presented_tokens(request.headers)
        if len(values) != 1:
            raise _Refused("broker.token_invalid")
        (token,) = values
        token_hash = hash_token(token)
        cached = self.token_cache.get(token_hash, request.source)
        if cached is not None:
            return token, cached
        source = BrokerBinding(box_address=request.source)
        epoch = self.token_cache.epoch  # read before asking: a drop meanwhile voids the answer
        try:
            grant = await self._identity.resolve_broker_token(token_hash, source)
        except ApiError as error:
            other_source = error.code in _SOURCE_CODES
            code = "broker.source_mismatch" if other_source else "broker.token_invalid"
            raise _Refused(code) from None
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", detail=_cause("m01", exc)) from None
        self.token_cache.put(token_hash, request.source, grant, epoch=epoch)
        return token, grant

    async def _live(self, ctx: TenantContext) -> bool:
        try:
            return await self._identity.is_credential_live(ctx)
        except ApiError:
            return False
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", detail=_cause("m01", exc)) from None

    @staticmethod
    def _form(request: BoxRequest, token: str) -> tuple[str, str, str | None]:
        try:
            path, query = origin_form(request.method, request.target, request.headers)
        except FormRefused:
            raise _Refused("broker.request_form_refused") from None
        match = _ROUTE.fullmatch(path)
        if match is None:
            raise _Refused("broker.request_form_refused")
        rest = match.group(2) or "/"
        if traverses(rest):
            raise _Refused("broker.request_form_refused")
        # The token travels in exactly one header: in the query string it is refused, never
        # forwarded (ruled 2026-11-04, oaf-kernel#84). In the path too: a path is forwarded.
        if carries(path, [token]) or (query is not None and carries(query, [token])):
            raise _Refused("broker.request_form_refused")
        return match.group(1), rest, query

    async def _whole_body(self, request: BoxRequest, kind: RouteKind) -> bytes:
        body = await request.read_body()
        if len(body) > self._max_body:
            raise _Refused("broker.request_form_refused", kind, "body-size")
        return body

    @staticmethod
    def _model_limits(
        run: _Run,
        binding: RouteBinding | None,
        protocol: str | None,
        method: str,
        rest: str,
        body: bytes,
    ) -> ModelCall | None:
        """oaf-runner#64 (``broker.steps``): a model call must name a model the run pins on this
        route's provider, and may not pass the run's ``max_steps``. The step is taken here, with
        no await between the check and the count, so two calls in flight cannot both take the
        last one; like an engine's step marker, it is taken before the call is sent and not given
        back if the call then fails. Returns the model call it checked, if the request is one."""
        limits = run.limits
        if limits is None:
            # Fail closed (round 1): a provider route of a run opened without limits is never
            # unlimited.
            raise _Refused("broker.destination_not_bound", "provider", "no-model-limits")
        if binding is None or binding.provider_id is None or protocol is None:
            return None
        call = model_call(protocol, method, rest, body)
        if call is None:
            return None
        if not limits.admits(binding.provider_id, protocol, call.model):
            raise _Refused("broker.model_not_pinned", "provider", "model-not-pinned")
        if call.step:
            if run.steps >= limits.max_steps:
                raise _Refused("broker.max_steps_reached", "provider", "max-steps")
            run.steps += 1
        return call

    def _recorded(
        self, ctx: TenantContext, grant: BrokerGrant
    ) -> Callable[[], Awaitable[Recorded]]:
        """How the run's total is read from M04 (``get_run_spend``), for ``broker.spend``."""

        async def load() -> Recorded:
            if self._spend is None:
                raise SpendUnknown("no-spend-source")
            try:
                recorded = await self._spend.get_run_spend(ctx, grant.run_id)
            except ApiError as error:
                if error.code == "usage.run_not_found":
                    return Recorded(Decimal(0))  # M04: nothing is recorded for the run
                raise SpendUnknown(f"m04:{error.code}") from None
            except Exception as exc:
                raise SpendUnknown(_cause("m04", exc)) from None
            return Recorded(recorded.total_cost, recorded.unpriced_calls)

        return load

    async def _spend_check(self, ctx: TenantContext, grant: BrokerGrant, run: _Run) -> None:
        """P3-5e (``broker.spend``), before the body is read: refuse a run at its limit or whose
        spend is unknown; the total is read from M04 first when none is held or it is stale."""
        try:
            await run.spend.precheck(self._recorded(ctx, grant))
        except SpendUnknown as unknown:
            raise _Refused("broker.upstream_unreachable", "provider", unknown.cause) from None
        except SpendRefused as refused:
            raise _Refused("broker.max_spend_reached", "provider", refused.rule) from None

    async def _reserve(
        self,
        ctx: TenantContext,
        grant: BrokerGrant,
        run: _Run,
        binding: RouteBinding | None,
        protocol: str | None,
        method: str,
        rest: str,
        body: bytes,
    ) -> Reservation | None:
        """P3-5e (``broker.spend``): reserve the most the call can cost and admit it only if the
        run stays within its ``max_spend`` (``RunSpend.reserve``). A request that is not a model
        call reserves nothing."""

        async def cost() -> Decimal | None:
            if binding is None or binding.provider_id is None or protocol is None:
                return Decimal(0)
            shape = model_call(protocol, method, rest, body)
            if shape is None:
                return Decimal(0)  # not a model call: nothing is generated or billed
            if shape.model is None or self._prices is None:
                return None
            bound = ceiling(body)
            if bound is None:
                logger.info("broker spend: no input bound: route_kind=provider")
                return None
            model = shape.model.removeprefix("models/") if protocol == "gemini" else shape.model
            price = await self._price(ctx, run, binding.provider_id, model)
            output = output_bound(protocol, body) if shape.step else 0
            return max_cost(
                price,
                bound.input_tokens,
                output,
                input_factor=bound.input_factor,
                output_factor=bound.output_factor,
            )

        try:
            return await run.spend.reserve(self._recorded(ctx, grant), cost)
        except SpendUnknown as unknown:
            raise _Refused("broker.upstream_unreachable", "provider", unknown.cause) from None
        except SpendRefused as refused:
            raise _Refused("broker.max_spend_reached", "provider", refused.rule) from None

    async def _price(
        self, ctx: TenantContext, run: _Run, provider_id: str, model: str
    ) -> ModelPrice | None:
        """M04's ``get_prices`` for a limited run's call, held per run for ``PRICE_TTL_S``.
        ``None`` (no price, or M04 refused: the call is refused) is held too; a price M04 could
        not be asked for is ``SpendUnknown`` (502) and is asked again on the next call."""
        assert self._prices is not None
        key = (provider_id, model)
        now = time.monotonic()
        held = run.prices.get(key)
        if held is not None and held[0] > now:
            return held[1]
        try:
            price = await self._prices.get_prices(ctx, provider_id, model)
        except ApiError:
            price = None
        except Exception as exc:
            raise SpendUnknown(_cause("m04", exc)) from None
        run.prices[key] = (now + self._price_ttl, price)
        return price

    async def _aws_key(
        self, ctx: TenantContext, grant: BrokerGrant, binding: RouteBinding | None
    ) -> AwsKey:
        """P3-5e (``broker.sigv4``): the Bedrock provider's access key pair, from
        ``M03.credential_for_broker_provider`` (refused outside the run's scope, ruling R22). It is
        used to sign and never forwarded."""
        if binding is None or binding.provider_id is None:
            raise _Refused("broker.destination_not_bound", "provider")
        try:
            value = await self._vault.credential_for_broker_provider(
                ctx, grant.run_id, binding.provider_id
            )
        except ApiError:
            raise _Refused("broker.destination_not_bound", "provider") from None
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", "provider", type(exc).__name__) from None
        parts = {
            name: value.fields[name].get_secret_value()
            for name in ("access_key_id", "secret_access_key", "session_token")
            if name in value.fields
        }
        try:
            return AwsKey(
                parts.get("access_key_id", ""),
                parts.get("secret_access_key", ""),
                parts.get("session_token"),
            )
        except ValueError:
            raise _Refused("broker.destination_not_bound", "provider", "aws-key") from None

    async def _free_destination(
        self, ctx: TenantContext, name: str
    ) -> tuple[RouteKind, RouteBinding | None, UpstreamRoute | MailRoute, str | None, str | None]:
        """A ``free.<host>`` route: nothing injected, the address check on the connection."""
        if self._credential_free is None:
            raise _Refused("broker.destination_not_bound", "credential_free")
        route = await self._credential_free.credential_free_route(ctx, name)
        return ("credential_free", None, route, None, None)

    async def _unbound_free(
        self, ctx: TenantContext, grant: BrokerGrant, run: _Run, name: str
    ) -> tuple[RouteKind, RouteBinding | None, UpstreamRoute | MailRoute, str | None, str | None]:
        """A ``free.<host>`` the run has not bound, decided by its web access mode (M10
        *Amendments (2026-12-19, OpenAgenticFramework#55)*): ``any_public`` sends it without
        binding it, so the route table never grows; ``listed_only`` refuses and reports it."""
        try:
            free_host(name.removeprefix(FREE_ROUTE_PREFIX))
        except ValueError:
            raise _Refused("broker.destination_not_bound") from None
        if run.web_access == "any_public":
            return await self._free_destination(ctx, name)
        if run.web_access == "ask" and self._host_access is not None and run.fencing is not None:
            await self._ask_host(ctx, grant, run, name)
            return await self._free_destination(ctx, name)
        await self._report_refused(ctx, grant, run, name)
        raise _Refused("broker.destination_not_bound", "credential_free")

    async def _ask_host(self, ctx: TenantContext, grant: BrokerGrant, run: _Run, name: str) -> None:
        """Return once ``name`` is bound on ``run``; otherwise refuse with what M09 said (M10 point
        3): ``host_access_pending`` while the card is open, ``host_denied`` after a deny. M09 is
        asked at most once per ``_host_ask_interval_s`` per host, whatever the box's pace, and a
        deny is never asked about again. A run asks about no more hosts than it could still bind
        (point 4), checked before anyone is asked. M09 failing is not a deny: the box hears
        ``upstream_unreachable`` and the host is asked about again later."""
        assert self._host_access is not None and run.fencing is not None
        host = name.removeprefix(FREE_ROUTE_PREFIX)
        loop = asyncio.get_running_loop()
        if host not in run.asked:
            known = {r for r in run.routes if r.startswith(FREE_ROUTE_PREFIX)}
            known.update(FREE_ROUTE_PREFIX + h for h in run.asked)
            if len(known) >= MAX_FREE_ROUTES:
                await self._report_refused(ctx, grant, run, name)
                raise _Refused("broker.destination_not_bound", "credential_free")
            # The slot is taken now, before anything is awaited, so requests for different new
            # hosts sent together cannot all pass the cap while M09 answers the first of them.
            # It also bounds ``ask_locks``, ``asked_at`` and ``unreachable`` to the cap.
            run.asked[host] = "pending"
        lock = run.ask_locks.setdefault(host, asyncio.Lock())
        async with lock:
            # Checked under the lock: a request that waited for it finds what the first one learnt.
            if name in run.routes:
                return
            if run.asked.get(host) == "denied":
                raise _Refused("broker.host_denied", "credential_free")
            due = loop.time() - run.asked_at.get(host, float("-inf")) >= self._host_ask_interval_s
            if not due and host in run.unreachable:
                # M09 failed on the last ask: the box hears that again, not a new ask, until the
                # next one is due. A box resending fast must not set M09's load during an outage.
                raise _Refused("broker.upstream_unreachable", "credential_free")
            if not due:
                raise _Refused("broker.host_access_pending", "credential_free")
            attempt = run.attempt
            try:
                answer = await self._host_access.ask_host(ctx, grant.run_id, run.fencing, host)
            except ApiError as exc:
                if exc.code in _RUN_GONE:
                    raise _Refused("broker.run_ended", "credential_free") from None
                logger.warning("could not ask M09 about a site: %s", exc.code)
                self._ask_failed(run, host, loop.time())
                raise _Refused("broker.upstream_unreachable", "credential_free") from None
            except Exception as exc:  # noqa: BLE001 -- the type only, never a value
                logger.warning("could not ask M09 about a site: %s", type(exc).__name__)
                self._ask_failed(run, host, loop.time())
                raise _Refused("broker.upstream_unreachable", "credential_free") from None
            run.unreachable.discard(host)
            key = (grant.tenant_id, grant.run_id)
            if self._runs.get(key) is not run or run.closed or run.attempt != attempt:
                # The run was closed or opened again while M09 answered: this request belongs to
                # an attempt that is gone, and nothing it learnt is bound on the new one.
                raise _Refused("broker.run_ended", "credential_free")
            run.asked[host] = answer
            if answer == "allowed":
                run.routes[name] = None
                return
            if answer == "denied":
                raise _Refused("broker.host_denied", "credential_free")
            run.asked_at[host] = loop.time()
            raise _Refused("broker.host_access_pending", "credential_free")

    @staticmethod
    def _ask_failed(run: _Run, host: str, now: float) -> None:
        """M09 could not answer: not a deny. The host is asked about again once the next ask is
        due, and until then the box hears ``upstream_unreachable``."""
        run.asked_at[host] = now
        run.unreachable.add(host)

    async def _report_refused(
        self, ctx: TenantContext, grant: BrokerGrant, run: _Run, name: str
    ) -> None:
        """Tell M09 once per host that the run's ``free.<host>`` was refused, up to 64 hosts.
        Best effort: a failed report is logged and never changes the box's answer."""
        host = name.removeprefix(FREE_ROUTE_PREFIX)
        if self._host_access is None or run.fencing is None:
            return
        if host in run.reported or len(run.reported) >= MAX_FREE_ROUTES:
            return
        try:
            free_host(host)
        except ValueError:
            return
        run.reported.add(host)
        try:
            await self._host_access.report_host_refused(ctx, grant.run_id, run.fencing, host)
        except Exception as exc:  # noqa: BLE001 -- best effort; the type only, never a value
            logger.warning("could not report a refused host to M09: %s", type(exc).__name__)

    async def _destination(
        self, ctx: TenantContext, grant: BrokerGrant, run: _Run | None, name: str
    ) -> tuple[RouteKind, RouteBinding | None, UpstreamRoute | MailRoute, str | None, str | None]:
        """The route's kind, binding, upstream, provider protocol, and the region a ``sign_sigv4``
        provider route is signed for (``None`` for every other route). A ``mail_read`` or
        ``mail_send`` template answers a ``MailRoute`` (OpenAgenticFramework#382)."""
        if run is not None and name in run.mcp:
            return await self._mcp_destination(ctx, name)
        if run is not None and name.startswith(FREE_ROUTE_PREFIX):
            if run.web_access == "none":
                # No websites: not even a listed host (a mode only ever narrows the list).
                await self._report_refused(ctx, grant, run, name)
                raise _Refused("broker.destination_not_bound", "credential_free")
            if name not in run.routes:
                return await self._unbound_free(ctx, grant, run, name)
        if run is None or name not in run.routes:
            raise _Refused("broker.destination_not_bound")
        binding = run.routes[name]
        try:
            if binding is None:
                return await self._free_destination(ctx, name)
            if binding.provider_id is not None:
                if binding.provider_id not in grant.providers:
                    raise _Refused("broker.destination_not_bound", "provider")
                route = await self._providers.get_provider_route(ctx, binding.provider_id)
                if isinstance(route.injection, SigV4Injection):
                    # P3-5e: Bedrock, signed by the broker (``broker.sigv4``); nothing injected.
                    if route.protocol != "bedrock_converse" or not route.injection.region:
                        raise _Refused("broker.destination_not_bound", "provider", "sigv4")
                    return (
                        "provider",
                        binding,
                        UpstreamRoute(kind="provider", base_url=route.base_url),
                        route.protocol,
                        route.injection.region,
                    )
                if isinstance(route.injection, NoInjection):
                    # A keyless kind (Ollama), stated by M04's route rather than read off a
                    # missing secret: nothing is injected and no secret is read. A keyed provider
                    # whose secret is gone still carries a header injection, and is refused.
                    return (
                        "provider",
                        binding,
                        UpstreamRoute(kind="provider", base_url=route.base_url),
                        route.protocol,
                        None,
                    )
                if not isinstance(route.injection, HeaderInjection):
                    raise _Refused("broker.destination_not_bound", "provider", "injection")
                return (
                    "provider",
                    binding,
                    UpstreamRoute(
                        kind="provider",
                        base_url=route.base_url,
                        inject_header=route.injection.header,
                        inject_scheme=route.injection.scheme,
                    ),
                    route.protocol,
                    None,
                )
            assert binding.connection_id is not None
            connection_id = binding.connection_id
            if connection_id not in grant.bound_connection_ids or self._connections is None:
                raise _Refused("broker.destination_not_bound", "connection")
            template = _template(name, connection_id)
            if template is None:
                raise _Refused("broker.destination_not_bound", "connection", "route-name")
            resolved = await self._connections.connection_route(ctx, connection_id, template)
            if isinstance(resolved, MailRoute):
                return ("mail", binding, resolved, None, None)
            if resolved.kind != "connection":
                # Only a connection route has the exact allowlist; anything else from the port
                # would be answered with prefix rules it was never meant to have.
                raise _Refused("broker.destination_not_bound", "connection", "route-kind")
            return ("connection", binding, resolved, None, None)
        except ApiError as error:
            raise _Refused(_refusal_code(error)) from None
        except _Refused:
            raise
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", detail=type(exc).__name__) from None

    async def _mcp_destination(
        self, ctx: TenantContext, name: str
    ) -> tuple[RouteKind, RouteBinding | None, UpstreamRoute, str | None, str | None]:
        """oaf-runner#77 (``broker.mcp``): a pinned MCP server's route, from M05's registered
        endpoint (``mcp_server_route``, oaf-kernel#192). The secret, when the route injects one,
        is M03's for this server (``credential_for_broker_mcp``); the broker names no
        connection."""
        if self._mcp is None:
            raise _Refused("broker.destination_not_bound", "mcp", "no-mcp-source")
        try:
            answer = await self._mcp.mcp_server_route(ctx, name)
        except ApiError as error:
            raise _Refused(_refusal_code(error), "mcp") from None
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", "mcp", type(exc).__name__) from None
        if answer.server_id != name:
            raise _Refused("broker.destination_not_bound", "mcp", "server")
        route = UpstreamRoute(
            kind="provider",  # prefix-rule shape only; ``_path`` holds an MCP route to its endpoint
            base_url=answer.base_url,
            inject_header=answer.inject_header,
            inject_scheme=answer.inject_scheme,
            secret_field=answer.secret_field or "api_key",
            inject_encoding=answer.inject_encoding or "raw",
            methods=MCP_METHODS,
            paths=("",),
        )
        return ("mcp", None, route, None, None)

    @staticmethod
    def _mcp_call(run: _Run | None, server: str, body: bytes) -> None:
        """oaf-runner#85: admit only a ``tools/call`` naming a tool the run pins on ``server``
        (``broker.mcp.check_mcp_call``); a run the broker does not hold pins nothing."""
        pinned = run.mcp_tools if run is not None else frozenset()
        try:
            check_mcp_call(body, server, pinned)
        except McpCallRefused as refused:
            raise _Refused(refused.code, "mcp", refused.detail) from None

    @staticmethod
    def _path(
        route: UpstreamRoute, method: str, rest: str, query: str | None, kind: RouteKind
    ) -> None:
        """The path-and-method step: ``UpstreamRoute.admits``, the kernel's one statement of it. A
        connection route admits only an exact entry (and with no entries, nothing); a provider
        route keeps its method and path-prefix limits. Query pairs are decoded with repeats kept,
        so a fixed key given twice is seen twice."""
        if kind == "mcp":
            # oaf-runner#77: the registered endpoint itself and nothing under or beside it.
            # ``/c/<route>`` and ``/c/<route>/`` both read as ``/``: the endpoint as registered.
            if method not in MCP_METHODS or rest != "/" or query is not None:
                raise _Refused("broker.path_refused", kind)
            return
        pairs = parse_qsl(query or "", keep_blank_values=True)
        if not route.admits(method, rest, pairs):
            raise _Refused("broker.path_refused", kind)

    def _body_form(self, request: BoxRequest, kind: RouteKind, push: bool) -> int | None:
        """The checks on how the body is sent, before any of it is read; returns the declared
        ``Content-Length`` (``None`` when the body is chunked or absent).

        A ``git-receive-pack`` carrying any ``Content-Encoding`` is refused (S10-3): compressed
        commands cannot be inspected, and git does not compress a push. A declared length above
        the route kind's ceiling is refused here rather than read up to it."""
        if push and any(norm(n) == "content-encoding" for n, _ in request.headers):
            raise _Refused("broker.request_form_refused", kind, "receive-pack-encoding")
        if kind == "mcp" and any(norm(n) == "content-encoding" for n, _ in request.headers):
            # oaf-runner#85: an encoded JSON-RPC body cannot be checked for its tool name.
            raise _Refused("broker.request_form_refused", kind, "mcp-encoding")
        declared = _declared_length(request.headers)
        limit = self._max_connection_body if kind == "connection" else self._max_body
        if declared is not None and declared > limit:
            raise _Refused("broker.request_form_refused", kind, "body-size")
        return declared

    async def _stream_body(
        self,
        request: BoxRequest,
        declared: int | None,
        meter: _Meter,
        push: bool,
        run_id: str,
    ) -> Body:
        """A connection route's body as a bounded stream, or ``None`` / ``b""`` when the request
        has none. On a push, the pkt-line command list is read and checked here, before the
        secret is fetched or anything is forwarded; the rest stays unread until it is sent."""
        if not _has_body(request.headers):
            if push:
                # A push with no command list updates nothing a check could admit: refused,
                # never forwarded unchecked.
                raise _Refused("broker.git_ref_refused", "connection", "command-list-empty")
            return b"" if request.method in ("POST", "PUT", "PATCH") else None
        source = request.stream_body() if request.stream_body is not None else None
        stream = _bounded(source if source is not None else _whole(request.read_body), meter)
        if not push:
            return stream
        try:
            return await check_receive_pack(stream, run_id)
        except RefRefused as refused:
            raise _Refused("broker.git_ref_refused", "connection", refused.cause) from None
        except _TooLarge:
            raise _Refused("broker.request_form_refused", "connection", "body-size") from None

    async def _address(self, target: Target, tenant_id: str, kind: RouteKind) -> list[IPAddress]:
        try:
            allowlist = await self._allowlist(tenant_id, kind)
            return await check_address(
                target.host,
                target.port,
                tenant_id=tenant_id,
                route_kind=kind,
                allowlist=allowlist,
                platform_networks=self._platform,
                resolve=self._resolve,
            )
        except AddressRefused as refused:
            raise _Refused("broker.upstream_refused", kind, refused.refused_range) from None

    async def _secret(
        self,
        ctx: TenantContext,
        grant: BrokerGrant,
        binding: RouteBinding | None,
        route: UpstreamRoute,
        kind: RouteKind,
        name: str = "",
    ) -> str | None:
        if route.inject_header is None:
            return None
        if kind == "mcp":
            # oaf-kernel#192: M3 finds the server's connection itself; the broker names the server.
            try:
                value = await self._vault.credential_for_broker_mcp(ctx, name)
            except ApiError as error:
                raise _Refused(_refusal_code(error), kind) from None
            except Exception as exc:
                raise _Refused("broker.upstream_unreachable", kind, type(exc).__name__) from None
            mcp_field = value.fields.get(route.secret_field)
            if mcp_field is None or not mcp_field.get_secret_value():
                raise _Refused("broker.destination_not_bound", kind)
            return mcp_field.get_secret_value()
        if binding is None:
            return None
        try:
            if binding.provider_id is not None:
                value = await self._vault.credential_for_broker_provider(
                    ctx, grant.run_id, binding.provider_id
                )
            else:
                assert binding.connection_id is not None
                value = await self._vault.credential_for_broker(ctx, binding.connection_id)
        except ApiError as error:
            raise _Refused(_refusal_code(error), kind) from None
        except Exception as exc:
            raise _Refused("broker.upstream_unreachable", kind, type(exc).__name__) from None
        field_value = value.fields.get(route.secret_field)
        if field_value is None or not field_value.get_secret_value():
            raise _Refused("broker.destination_not_bound", kind)
        return field_value.get_secret_value()


def _refusal_code(error: ApiError) -> str:
    """The broker's code for a refusal M05 or M03 answered (M10, amendment of 2026-11-29, item 1):
    a connection not assigned to the run's agent or workflow has a code of its own; every other
    refusal is a destination not bound."""
    if error.code == "connection.not_assigned":
        return "broker.connection_not_assigned"
    return "broker.destination_not_bound"


def _template(name: str, connection_id: str) -> str | None:
    """The route template a connection route's name selects. A slice 2 name is
    ``<connection_id>.<template>`` (S10-3) and must name the binding's own connection; a name
    with no dot (a binding made before route templates) is passed whole, and only finds a route
    if the connection has a template of that name."""
    head, dot, template = name.partition(".")
    if not dot:
        return name
    return template if head == connection_id and template else None


def _declared_length(headers: Sequence[Header]) -> int | None:
    for name, value in headers:
        if norm(name) == "content-length":
            try:
                return int(value.strip())
            except ValueError:
                raise _Refused("broker.request_form_refused", detail="content-length") from None
    return None


def _has_body(headers: Sequence[Header]) -> bool:
    """HTTP/1.1 framing: a request has a body only when it says how it is framed."""
    for name, value in headers:
        lname = norm(name)
        if lname == "transfer-encoding":
            return True
        if lname == "content-length" and value.strip() != "0":
            return True
    return False


def _source_key(request: BoxRequest) -> Source:
    return (request.listener, request.source)


def token_digest_of(token: str) -> tuple[int, str]:
    """What the relay's scan keeps of a broker token: its length and the hash of its lower case."""
    return len(token), hash_token(token.lower())


def _run_context(grant: BrokerGrant) -> TenantContext:
    """The run's own credential, as the broker forwards it to M01, M03 and M04 (ruling R2)."""
    return TenantContext(
        tenant_id=grant.tenant_id,
        actor=Actor(kind="run", id=grant.run_id),
        credential="run",
        credential_hash=grant.run_credential_hash,
        source="system",
        request_id=new_id("req"),
    )


def _cause(module: str, exc: Exception) -> str:
    return f"{module}:{type(exc).__name__}"


def _first(headers: Sequence[Header], name: str) -> str | None:
    for n, v in headers:
        if norm(n) == name:
            return v
    return None


def _log_refusal(refused: _Refused) -> None:
    if refused.detail is not None:
        logger.info(
            "broker refused: code=%s route_kind=%s detail=%s",
            refused.code,
            refused.route_kind or "-",
            refused.detail,
        )
    else:
        kind = refused.route_kind or "-"
        logger.info("broker refused: code=%s route_kind=%s", refused.code, kind)
