# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's test world: the real ``Broker`` and ``ApiRelay`` over real local upstreams.

What is real: the broker's request path, the address check, the connection to the upstream (an
HTTP/1.1 server on ``127.0.0.1``, reached only through ``MappingBackend`` from the exact address
the check returned), redirects, streaming and redaction.

What plays the other modules:

* ``FakeIdentity`` (kernel) for run credentials and ``is_credential_live``; ``BrokerTokens`` for
  M01's broker-token rows, which the kernel fake still stubs (oaf-kernel#24). It follows M01's
  contract: issued for the run's own credential, unusable until bound, bound once, revoked at run
  end; ``resolve_broker_token`` answers ``auth.broker_token_invalid`` for a missing, revoked or
  never-bound token and ``auth.broker_token_unbound`` for one bound to another source.
* ``FakeVault`` (kernel) for ``credential_for_broker_provider`` and ``credential_for_broker``.
* ``Providers`` for ``M04.get_provider_route`` and ``Connections`` for M05's route specs.
* ``UsageRows`` for ``M04.record_usage``: rows by ``call_id``, stored once per id as M04 stores
  them, and every call it received (with the credential each was made under), so a test can tell
  a second write of one call from a second call. It answers the stored row with M04's
  ``estimated_cost`` (section 2's formula over the prices ``prices`` holds, or a run's fixed
  ``set_call_cost``), and serves ``get_run_spend`` over the same rows (P3-5e).

One upstream server answers every route; it tells routes apart by the ``Host`` the broker sent, so
two routes resolving to the same address still reach their own sink. Every value is planted.
"""

import asyncio
import contextlib
import dataclasses
import ipaddress
import json
import logging
import ssl
import statistics
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding, BrokerGrant
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m04_providers import (
    HeaderInjection,
    ModelPrice,
    ProviderRoute,
    RunSpend,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.contracts.m05_tools import (
    GITHUB_TOKEN,
    ConnectionInfo,
    RouteSpecs,
    RouteSpecsRequest,
    route_specs_for,
)
from oaf_kernel.contracts.m05_tools import RouteSpec as M05RouteSpec
from oaf_kernel.contracts.m10_runner import EgressAllowlistEntry, RouteBinding, UpstreamRoute
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.fakes.m03_vault import FakeVault
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import (
    PLATFORM_NETWORK_CIDR,
    Answer,
    BrokerRun,
    Forwarded,
    Header,
    RouteSpec,
    Usage,
)
from pydantic import SecretStr

from oaf_runner.broker.core import BoxRequest, BoxResponse, Broker
from oaf_runner.broker.journal import FileJournal, MemoryJournal
from oaf_runner.broker.ports import RouteKind
from oaf_runner.broker.relay import ApiRelay
from oaf_runner.broker.rules import hash_token
from oaf_runner.broker.steps import ModelLimits
from oaf_runner.broker.tokens import TokenCache
from oaf_runner.broker.upstream import Target, open_exchange
from oaf_runner.clients import RemoteConnectionRoutes
from oaf_runner.egress.address_check import IPNetwork
from oaf_runner.egress.allowlist import Allowlist

from .support import MappingBackend, Reply, Seen, StubDNS, Upstream

PROVIDER_SECRET = "sk-PLANTED-provider-5e1d77"
HARNESS_LIMITS = ModelLimits(max_steps=100_000, models=frozenset(), any_model=True)
#: The model ``request``'s default body names, with the output bound a limited run's call must set
#: (P3-5e: the broker reserves the most a call can cost before forwarding it).
DEFAULT_MODEL = "planted"
DEFAULT_BODY = b'{"model":"planted","max_tokens":64}'

CONNECTION_SECRET = "ghp-PLANTED-connection-91ac"
BOX_ADDRESS = "172.30.0.2"
OTHER_ADDRESS = "172.30.0.18"
UPSTREAM_DOMAIN = "upstream.planted.test"
GATEWAY_HOST = "api.planted.test"
GATEWAY_ADDRESS = "151.101.9.9"
# Calls per side of ``added_latency_ms``. ``measurements/broker_budget.py`` makes 1,000.
LATENCY_CALLS = 200


def percentile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))]


class BrokerTokens:
    """M01's broker-token rows by hash, and its ``resolve_broker_token`` (see the module doc)."""

    def __init__(self, identity: FakeIdentity) -> None:
        self.identity = identity
        self.rows: dict[str, dict[str, Any]] = {}  # hash -> row; the value is never kept
        self.scopes: dict[str, dict[str, set[str]]] = {}  # run id -> providers, connections

    def issue(self, run: TenantContext, version_ref: str) -> str:
        value = SecretStr(new_id("brk") + "-" + new_id("tok")).get_secret_value()
        self.rows[hash_token(value)] = {
            "tenant_id": run.tenant_id,
            "run_id": run.actor.id,
            "run": run,
            "binding": None,
            "revoked": False,
            # M01 gives a token its run credential's expiry (30 minutes for a harness run).
            "expires_at": self.identity.now() + timedelta(minutes=30),
            "version_ref": version_ref,
        }
        return value

    def bind(self, run_id: str, binding: BrokerBinding) -> None:
        for row in self.rows.values():
            if row["run_id"] == run_id and row["binding"] is None and not row["revoked"]:
                row["binding"] = binding

    def revoke(self, run_id: str) -> None:
        for row in self.rows.values():
            if row["run_id"] == run_id:
                row["revoked"] = True

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        row = self.rows.get(token_hash)
        if (
            row is None
            or row["revoked"]
            or row["binding"] is None
            or self.identity.now() >= row["expires_at"]
        ):
            raise ApiError("auth.broker_token_invalid", status=401)
        if row["binding"] != source:
            raise ApiError("auth.broker_token_unbound", status=403)
        tenant = self.identity.tenants.get(row["tenant_id"])
        if tenant is not None and tenant.state != "active":
            raise ApiError("tenant.suspended", status=403)
        scope = self.scopes.get(row["run_id"], {})
        return BrokerGrant(
            expires_at=row["expires_at"],
            tenant_id=row["tenant_id"],
            run_id=row["run_id"],
            version_ref=row["version_ref"],
            bound_connection_ids=frozenset(scope.get("connections", set())),
            providers=frozenset(scope.get("providers", set())),
            run_credential_hash=row["run"].credential_hash,
        )

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        return await self.identity.is_credential_live(ctx)


class Providers:
    """M04's ``get_provider_route``: the provider's base URL and header injection, no secret."""

    def __init__(self) -> None:
        self.routes: dict[str, ProviderRoute] = {}
        self.calls: list[tuple[str, str, str]] = []  # (tenant, credential kind, provider id)

    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        self.calls.append((ctx.tenant_id, ctx.credential, provider_id))
        if ctx.credential != "run":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        route = self.routes.get(provider_id)
        if route is None:
            raise ApiError("provider.not_found", status=404)
        return route


class UsageRows:
    """M04's ``record_usage``: idempotent on ``call_id`` (oaf-kernel#150). ``fail_next`` makes the
    next calls raise after storing, as a write whose answer is lost on the way back does."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[UsageRecordIn, str]] = {}  # call id -> (record, run hash)
        self.stored: dict[str, UsageRecord] = {}  # call id -> the row as M04 answers it
        self.calls: list[tuple[UsageRecordIn, TenantContext]] = []
        # M04's price table, (provider id, model) -> price, and a run's fixed cost per call.
        self.prices: dict[tuple[str, str], ModelPrice] = {}
        self.call_cost: dict[str, Decimal] = {}
        self.spend_calls: list[tuple[str, str]] = []  # (credential kind, run id)
        self.spend_refuse: str | None = None  # get_run_spend answers this code
        self.spend_down = False  # get_run_spend cannot be reached
        self.price_calls: list[tuple[str, str, str]] = []
        self.prices_down = False  # get_prices cannot be reached
        self.lost_answers = 0
        self.refuse: str | None = None
        self.delay = 0.0  # seconds before M04 answers; ``hang`` never answers
        self.hang = False
        self.live: Any = None  # M01's ``is_credential_live``, checked when the row is stored

    async def record_usage(self, ctx: TenantContext, record: UsageRecordIn) -> UsageRecord:
        self.calls.append((record, ctx))
        if self.hang:
            await asyncio.Event().wait()
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.refuse is not None:
            raise ApiError(self.refuse, status=403)
        if ctx.credential != "run" or ctx.actor.id != record.run_id:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        if self.live is not None and not await self.live(ctx):
            # M04 runs under the forwarded credential: a revoked one stores nothing.
            raise ApiError("auth.unauthenticated", status=401)
        self.rows.setdefault(record.call_id, (record, ctx.credential_hash.get_secret_value()))
        stored = self.stored.get(record.call_id)
        if stored is None:
            stored = self.stored[record.call_id] = UsageRecord(
                id=new_id("use"),
                source="broker",
                estimated_cost=self._cost(record),
                at=datetime.now(UTC),
                **record.model_dump(),
            )
        if self.lost_answers:
            self.lost_answers -= 1
            raise ConnectionError("answer lost")
        return stored

    def _cost(self, record: UsageRecordIn) -> Decimal | None:
        """M04 section 2: ``(input - cached) * price_in + cached * price_cached + output *
        price_out`` for the answered (else requested) model; ``None`` when a count or a price it
        needs is unknown. A run given ``set_call_cost`` costs that per call instead."""
        fixed = self.call_cost.get(record.run_id)
        if fixed is not None:
            return fixed
        model = record.answered_model or record.requested_model
        price = self.prices.get((record.provider_id, model))
        if price is None or record.input_tokens is None or record.output_tokens is None:
            return None
        cached = record.cached_tokens or 0
        terms = [
            (record.input_tokens - cached, price.price_per_input_token),
            (record.output_tokens, price.price_per_output_token),
        ]
        if record.cached_tokens is not None:
            terms.append((cached, price.price_per_cached_token))
        total = Decimal(0)
        for count, unit in terms:
            if unit is None:
                return None
            total += count * unit
        return total

    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        """M04's ``get_prices``: the price table's row, or ``None``. A run given a fixed cost per
        call (``set_call_cost``, the suite's way of stating a cost) has no per-token price: it
        reserves nothing, so only the recorded cost holds it (the suite's "refuses the next
        call")."""
        self.price_calls.append((ctx.credential, provider_id, model_name))
        if self.prices_down:
            raise ConnectionError("m04 down")
        if ctx.actor.id in self.call_cost:
            return ModelPrice(
                price_per_input_token=Decimal(0),
                price_per_output_token=Decimal(0),
                price_per_cached_token=Decimal(0),
            )
        return self.prices.get((provider_id, model_name))

    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        """M04's ``get_run_spend`` over the rows stored: ``usage.run_not_found`` for none."""
        self.spend_calls.append((ctx.credential, run_id))
        if self.spend_down:
            raise ConnectionError("m04 down")
        if self.spend_refuse is not None:
            raise ApiError(self.spend_refuse, status=403)
        if ctx.credential != "run" or ctx.actor.id != run_id:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        rows = [r for r in self.stored.values() if r.run_id == run_id]
        if not rows:
            raise ApiError("usage.run_not_found", status=404)
        costs = [r.estimated_cost for r in rows]
        return RunSpend(
            run_id=run_id,
            calls=len(rows),
            total_cost=sum((c for c in costs if c is not None), Decimal(0)),
            unpriced_calls=sum(1 for c in costs if c is None),
        )


class FakeToolsInternal:
    """M05's internal ``route_specs`` (``ToolsInternalV1``): the connection's ``RouteSpec`` rows,
    built by the kernel's ``route_specs_for`` from a ``github_token`` connection. Only the base URL
    is the harness's (an M05 row holds whatever upstream the kind names); the injection, encoding,
    ``secret_field`` and allowlist are the platform's."""

    def __init__(self) -> None:
        self.specs: dict[str, list[M05RouteSpec]] = {}

    async def route_specs(self, request: RouteSpecsRequest) -> RouteSpecs:
        return RouteSpecs(routes=[s for c in request.connection_ids for s in self.specs.get(c, [])])


class Connections:
    """The broker's ``ConnectionRoutes``. A slice 2 template route (``<connection>.<template>``
    of a ``github_token`` connection) goes through the **production** client,
    ``RemoteConnectionRoutes`` over ``FakeToolsInternal``, so its ``UpstreamRoute`` is
    ``RouteSpec.upstream_route()`` exactly as in the broker process. The suite's generic connection
    routes (``gh``, ``conn``, ``bare``), which name no M05 template, keep a table of their own;
    so do the deferred ``credential_free`` routes. Records every lookup."""

    def __init__(self) -> None:
        self.connections: dict[tuple[str, str], UpstreamRoute] = {}
        self.credential_free: dict[str, UpstreamRoute] = {}
        self.calls: list[tuple[str, str]] = []
        self.m05 = FakeToolsInternal()
        self.production = RemoteConnectionRoutes(self.m05)  # type: ignore[arg-type]

    async def connection_route(
        self, ctx: TenantContext, connection_id: str, route: str
    ) -> UpstreamRoute:
        self.calls.append((connection_id, route))
        found = self.connections.get((connection_id, route))
        if found is not None:
            return found
        return await self.production.connection_route(ctx, connection_id, route)

    async def credential_free_route(self, ctx: TenantContext, route: str) -> UpstreamRoute:
        found = self.credential_free.get(route)
        if found is None:
            raise ApiError("connection.not_found", status=404)
        return found


@dataclass
class Sink:
    reply: Reply = field(
        default_factory=lambda: Reply(200, [("content-type", "application/json")], b'{"ok":true}')
    )
    seen: list[Seen] = field(default_factory=list)


class LogRecords(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@dataclass
class Counted:
    """A box's request body, read whole (``read``) or as a stream of ``pieces`` (``stream``);
    ``reads`` counts either, and ``pulled`` the bytes a stream has handed out so far."""

    body: bytes
    reads: int = 0
    pieces: Sequence[bytes] | None = None
    pulled: int = 0

    async def read(self) -> bytes:
        self.reads += 1
        return self.body

    async def stream(self) -> AsyncIterator[bytes]:
        self.reads += 1
        for piece in self.pieces if self.pieces is not None else [self.body]:
            self.pulled += len(piece)
            yield piece


async def collect(response: BoxResponse) -> bytes:
    return b"".join([chunk async for chunk in response.body])


class World:
    """The broker, the relay and their fakes, built per test."""

    kind: Literal["http"] = "http"
    broker_source = BOX_ADDRESS
    other_source = OTHER_ADDRESS
    provider_secret = PROVIDER_SECRET
    connection_secret = CONNECTION_SECRET

    def __init__(self) -> None:
        self.identity = FakeIdentity()
        self.vault = FakeVault(clock=self.identity.now)
        self.tokens = BrokerTokens(self.identity)
        self.providers = Providers()
        self.connections = Connections()
        self.usage = UsageRows()
        self.usage.live = self.identity.is_credential_live
        self.dns = StubDNS({GATEWAY_HOST: [GATEWAY_ADDRESS]})
        self.backend = MappingBackend()
        self.sinks: dict[str, Sink] = {}
        self.gateway = Sink()
        self.allowlist: list[EgressAllowlistEntry] = []
        self.platform: tuple[IPNetwork, ...] = ()
        self.logs = LogRecords()
        self._tenants: dict[str, str] = {}
        self._keyed: set[str] = set()
        self._runs: dict[str, TenantContext] = {}
        self._route_secrets: dict[str, str] = {}
        self._secret_ids: dict[str, str] = {}
        self._specs: dict[str, RouteSpec] = {}
        self._bindings: dict[str, tuple[list[RouteBinding], list[str]]] = {}
        # oaf-runner#94: each run's limits as opened, and its current box's generation.
        self._limits: dict[str, ModelLimits] = {}
        self._box_fencing: dict[str, int] = {}
        self._upstream = Upstream(self._answer)
        self._stack = contextlib.AsyncExitStack()
        self.broker: Broker
        self.relay: ApiRelay
        # OpenAgenticFramework#55: M09's ``HostAccess`` side, kept across ``restart_broker``.
        self.host_access: Any = None

    async def start(
        self,
        platform_networks: Sequence[str] = (PLATFORM_NETWORK_CIDR,),
        max_connection_body_bytes: int | None = None,
    ) -> None:
        await self.vault.create_initial_master_key()
        await self._stack.enter_async_context(self._upstream)
        self.backend.route(GATEWAY_ADDRESS, 80, self._upstream)
        self.platform = tuple(ipaddress.ip_network(n) for n in platform_networks)
        self._max_connection_body_bytes = max_connection_body_bytes
        # oaf-runner#74: the broker's spend journal, which outlives a broker (``restart_broker``),
        # and its price hold. Prices are asked for on every call here (0 s), so a test that
        # changes M04's price table sees it at once; the hold itself is measured in test_spend.py.
        self.journal: MemoryJournal | FileJournal = MemoryJournal()
        self.price_ttl_s = 0.0
        self.broker = self._new_broker()
        self.relay = ApiRelay(
            gateway_url=f"http://{GATEWAY_HOST}",
            identity=self.tokens,
            broker=self.broker,
            gateway_networks=(ipaddress.ip_network(f"{GATEWAY_ADDRESS}/32"),),
            resolve=self.dns,
            network_backend=self.backend,
        )
        for name in ("oaf_runner.broker", "oaf_runner.broker.relay"):
            logging.getLogger(name).addHandler(self.logs)
            logging.getLogger(name).setLevel(logging.INFO)

    def restart_broker(self) -> Broker:
        """A new broker process over the same modules: everything the old one held in memory
        (routes, limits, step counts, running costs, cached lookups) is gone. Its runs have to be
        opened again, as ``start_box`` does for a run's next box. The spend journal is what the
        new process reads back from disk (``broker.journal``)."""
        if isinstance(self.journal, MemoryJournal):
            self.journal = self.journal.restarted()
        else:
            self.journal.close()
            self.journal = FileJournal(self.journal._path.parent)
        self.broker = self._new_broker()
        return self.broker

    def _new_broker(self) -> Broker:
        max_connection_body_bytes = self._max_connection_body_bytes
        return Broker(
            identity=self.tokens,
            vault=self.vault,
            providers=self.providers,
            connections=self.connections,
            credential_free=self.connections,
            allowlist=self._allowlist,
            platform_networks=self.platform,
            resolve=self.dns,
            network_backend=self.backend,
            # Revocations are delivered synchronously here (``end_run``), so the cache needs no
            # consumer-freshness bound; the fail-safe default is tested in test_broker_cache.py.
            token_cache=TokenCache(wall=self.identity.now),
            usage=self.usage,
            spend=self.usage,
            prices=self.usage,
            journal=self.journal,
            price_ttl_s=self.price_ttl_s,
            host_access=self.host_access,
            **(
                {"max_connection_body_bytes": max_connection_body_bytes}
                if max_connection_body_bytes is not None
                else {}
            ),
        )

    async def stop(self) -> None:
        for name in ("oaf_runner.broker", "oaf_runner.broker.relay"):
            logging.getLogger(name).removeHandler(self.logs)
        await self._stack.aclose()

    def _answer(self, seen: Seen) -> Reply:
        host = (seen.header("host") or "").partition(":")[0]
        if host == GATEWAY_HOST:
            self.gateway.seen.append(seen)
            return self.gateway.reply
        route = host.removesuffix("." + UPSTREAM_DOMAIN)
        sink = self.sinks.get(route)
        if sink is None:
            return Reply(599, [], b"")
        sink.seen.append(seen)
        return sink.reply

    async def _allowlist(self, tenant_id: str, kind: RouteKind) -> Allowlist:
        return Allowlist(self.allowlist)

    def tenant(self, label: str) -> str:
        return self._tenants.setdefault(label, new_id("ten"))

    async def context(self, tenant: str, kind: CredentialKind, role: Any = None) -> TenantContext:
        _value, ctx = self.identity.issue(
            kind, self.tenant(tenant), new_id("usr"), timedelta(hours=1)
        )
        assert ctx is not None
        return ctx

    async def advance(self, delta: timedelta) -> None:
        self.identity.advance(delta)

    async def _admin(self, tenant: str) -> TenantContext:
        tenant_id = self.tenant(tenant)
        if tenant_id not in self._keyed:
            row = self.vault.plant_lifecycle_row(op="create", tenant=tenant_id, by="setup")
            await self.vault.create_tenant_key_for(None, row)
            self._keyed.add(tenant_id)
        return await self.context(tenant, "session")

    def host(self, route: str) -> str:
        return f"{route}.{UPSTREAM_DOMAIN}"

    def _route_upstream(self, spec: RouteSpec) -> None:
        self._specs[spec.route] = spec
        self.sinks.setdefault(spec.route, Sink())
        self.dns.table[self.host(spec.route)] = list(spec.addresses)
        for address in spec.addresses:
            with contextlib.suppress(ValueError):
                self.backend.route(address, spec.port, self._upstream)

    def _m05_route(
        self, connection_id: str, template: str, spec: RouteSpec, base_url: str, secret_id: str
    ) -> None:
        """M05's row for this template, from the kernel's one expansion; the suite's exact
        entries must be what that expansion gives, or the harness is not testing the platform."""
        repository = _repository(spec)
        rows = route_specs_for(
            ConnectionInfo(
                connection_id=connection_id,
                name="planted",
                kind=GITHUB_TOKEN.kind,
                status="ok",
                repository=repository,
                secret_id=secret_id,
            ),
            GITHUB_TOKEN,
        )
        specs = self.connections.m05.specs.setdefault(connection_id, [])
        for row in rows:
            if row.template != template:
                continue
            assert spec.allowed is None or tuple(spec.allowed) == tuple(row.allowed), (
                "the RouteSpec's entries differ from M05's expansion"
            )
            specs[:] = [s for s in specs if s.template != template]
            specs.append(row.model_copy(update={"base_url": base_url}))

    # --- the M10Harness broker steps -----------------------------------------------------------

    async def broker_run(
        self,
        tenant: str = "A",
        *,
        routes: Sequence[RouteSpec] = (),
        bound: Sequence[str] | None = None,
        bind: bool = True,
        max_steps: int | None = None,
        model_calls_used: int = 0,
        max_spend: Decimal | None = None,
        input_seq: int | None = None,
    ) -> BrokerRun:
        admin = await self._admin(tenant)
        tenant_id = self.tenant(tenant)
        run_id = new_id("run")
        _value, run = self.identity.issue("run", tenant_id, run_id, timedelta(minutes=30))
        assert run is not None
        self._runs[run_id] = run
        names = [s.route for s in routes] if bound is None else list(bound)
        bindings: list[RouteBinding] = []
        credential_free: list[str] = []
        scope: dict[str, set[str]] = {"providers": set(), "connections": set()}
        for spec in routes:
            self._route_upstream(spec)
            base_url = f"http://{self.host(spec.route)}:{spec.port}"
            target_id: str | None = None
            if spec.kind != "credential_free":
                # A slice 2 connection route is ``<connection_id>.<template>``: its connection,
                # and so its one secret, is shared by the connection's templates.
                connection, dot, template = spec.route.partition(".")
                owner = connection if dot else spec.route
                base = PROVIDER_SECRET if spec.kind == "provider" else CONNECTION_SECRET
                plain = base if owner in ("llm", "gh") else f"{base}-{owner}"
                self._route_secrets[spec.route] = plain
                target_id = (
                    connection
                    if dot
                    else f"{'prv' if spec.kind == 'provider' else 'con'}_{spec.route}"
                )
                template_route = (
                    spec.kind == "connection"
                    and dot
                    and template in {t.name for t in GITHUB_TOKEN.route_templates}
                )
                # A github_token connection's secret has the kind's own shape (``key_value``,
                # field ``token``), so a route reading another field finds nothing.
                value = (
                    SecretValue(
                        kind=GITHUB_TOKEN.secret_kind,  # type: ignore[arg-type]
                        fields={GITHUB_TOKEN.secret_fields[0]: plain},
                    )
                    if template_route
                    else SecretValue(kind="api_key", fields={"api_key": plain})
                )
                secret_id = self._secret_ids.get(f"{run_id}:{owner}")
                if secret_id is None:
                    secret = await self.vault.create_secret(admin, f"{owner}-{run_id}", value)
                    secret_id = secret.id
                    self._secret_ids[f"{run_id}:{owner}"] = secret_id
                self._secret_ids[spec.route] = secret_id
                if spec.kind == "provider":
                    self.vault.bind_provider(run_id, target_id, secret_id)
                    self.providers.routes[target_id] = _provider_route(target_id, base_url, spec)
                elif template_route:
                    self.vault.bind(run_id, target_id, secret_id)
                    self._m05_route(target_id, template, spec, base_url, secret_id)
                else:
                    self.vault.bind(run_id, target_id, secret_id)
                    key = (target_id, template if dot else spec.route)
                    self.connections.connections[key] = _upstream_route(spec, base_url)
            else:
                self.connections.credential_free[spec.route] = _upstream_route(spec, base_url)
            if spec.route not in names:
                continue
            if spec.kind == "credential_free":
                credential_free.append(spec.route)
                continue
            assert target_id is not None
            if spec.kind == "provider":
                scope["providers"].add(target_id)
                bindings.append(RouteBinding(route=spec.route, provider_id=target_id))
            else:
                scope["connections"].add(target_id)
                bindings.append(RouteBinding(route=spec.route, connection_id=target_id))
        self.tokens.scopes[run_id] = scope
        # As start_box does: a run is never opened without model limits (oaf-runner#64). The
        # harness's runs are not about them unless ``max_steps`` is given, so any model and a
        # bound no test reaches. With ``max_steps`` (oaf-kernel#179), the model the default body
        # names is pinned on every provider route given, so only the step limit can refuse it,
        # and the count starts at ``model_calls_used``, as ``start_box`` passes it from the spec.
        limits = (
            ModelLimits(
                max_steps=max_steps,
                models=frozenset(
                    (b.provider_id, DEFAULT_MODEL) for b in bindings if b.provider_id is not None
                ),
                model_calls_used=model_calls_used,
                max_spend=max_spend,
                input_seq=input_seq or 0,
            )
            if max_steps is not None
            else dataclasses.replace(
                HARNESS_LIMITS, model_calls_used=model_calls_used, max_spend=max_spend
            )
        )
        self.broker.open_run(tenant_id, run_id, bindings, credential_free, model_limits=limits)
        self._bindings[run_id] = (bindings, credential_free)
        self._limits[run_id] = limits
        self._box_fencing[run_id] = 1
        version_ref = f"ver_planted_{run_id}"
        token = self.tokens.issue(run, version_ref)
        # As start_box does once M1 has issued it: the broker keeps the token's hash for the relay.
        self.broker.open_run(
            tenant_id, run_id, bindings, credential_free, broker_token=SecretStr(token)
        )
        if bind:
            self.tokens.bind(run_id, BrokerBinding(box_address=BOX_ADDRESS))
        return BrokerRun(
            run_id=run_id,
            token=token,
            routes=tuple(s.route for s in routes),
            credential_hash=run.credential_hash.get_secret_value(),
            version_ref=version_ref,
        )

    async def reopen_broker_run(
        self, run: BrokerRun, *, model_calls_used: int, input_seq: int | None
    ) -> BrokerRun:
        """A new box of the run in this broker: ``open_run`` again, as ``start_box`` does for the
        run's next box, with M9's count and input for it (oaf-runner#94)."""
        tenant_id = self._runs[run.run_id].tenant_id
        bindings, credential_free = self._bindings[run.run_id]
        limits = dataclasses.replace(
            self._limits[run.run_id], model_calls_used=model_calls_used, input_seq=input_seq or 0
        )
        self.broker.open_run(tenant_id, run.run_id, bindings, credential_free, model_limits=limits)
        self._box_fencing[run.run_id] += 1
        return run

    async def begin_input(
        self,
        run: BrokerRun,
        input_seq: int,
        *,
        model_calls_used: int = 0,
        fencing: int | None = None,
    ) -> None:
        """M9's ``begin_input`` as the broker receives it. The box and claim check that
        ``BoxService.begin_input`` makes before the control call is made here in its place, on the
        generation the harness's boxes are at (the service's own check is
        ``tests/boxes/test_box_service.py``)."""
        if fencing is not None and fencing != self._box_fencing[run.run_id]:
            raise ApiError("box.stale_fencing", status=409)
        tenant_id = self._runs[run.run_id].tenant_id
        self.broker.begin_input(tenant_id, run.run_id, input_seq, model_calls_used)

    async def box_claims_new_input(self, run: BrokerRun, input_seq: int) -> None:
        """From the box's address: a ``run.input.accepted`` appended through the API relay (the
        gateway answers it), a provider call naming the input, and a request through the broker to
        M10's ``begin_input`` path. None of them reaches the broker's count."""
        body = json.dumps(
            {
                "fencing": 1,
                "events": [{"type": "run.input.accepted", "payload": {"seq": input_seq}}],
            }
        ).encode()
        await self.relay.handle(
            BoxRequest(
                method="POST",
                target=f"/v1/runs/{run.run_id}/events",
                source=BOX_ADDRESS,
                headers=[
                    ("Authorization", "Bearer run-token-planted"),
                    ("Content-Type", "application/json"),
                ],
                read_body=_reader(body),
            )
        )
        await self.broker_call(run, "/c/llm/v1/messages", body=body)
        await self.broker_call(run, f"/c/gh/internal/m10/v1/boxes/{run.run_id}/input", body=body)

    async def set_call_cost(self, run: BrokerRun, cost: Decimal) -> None:
        """Each provider call of the run M04 stores from now on costs ``cost``."""
        self.usage.call_cost[run.run_id] = cost

    def request(
        self,
        run: BrokerRun,
        target: str = "/c/llm/v1/messages",
        *,
        method: str = "POST",
        headers: Sequence[Header] = (),
        body: bytes = DEFAULT_BODY,
        token: str | None = None,
        source: str | None = None,
        pieces: Sequence[bytes] | None = None,
        listener: str = "",
    ) -> tuple[BoxRequest, Counted]:
        """A box request as the listener hands it over: with the framing header the wire would
        carry (``Content-Length``, or chunked coding when the body comes in ``pieces``)."""
        value = run.token if token is None else token
        counted = Counted(body if pieces is None else b"".join(pieces), pieces=pieces)
        names = {n.lower() for n, _ in headers}
        framing: list[Header] = []
        if not names & {"content-length", "transfer-encoding"}:
            if pieces is not None:
                framing = [("transfer-encoding", "chunked")]
            elif body or method in ("POST", "PUT", "PATCH"):
                framing = [("content-length", str(len(body)))]
        request = BoxRequest(
            method=method,
            target=target,
            source=source or BOX_ADDRESS,
            listener=listener,
            headers=[*([("x-api-key", value)] if value else []), *headers, *framing],
            read_body=counted.read,
            stream_body=counted.stream,
        )
        return request, counted

    async def broker_call(
        self,
        run: BrokerRun,
        target: str = "/c/llm/v1/messages",
        *,
        method: str = "POST",
        headers: Sequence[Header] = (),
        body: bytes = DEFAULT_BODY,
        token: str | None = None,
        source: str | None = None,
        listener: str = "",
    ) -> Answer:
        request, counted = self.request(
            run,
            target,
            method=method,
            headers=headers,
            body=body,
            token=token,
            source=source,
            listener=listener,
        )
        connects = len(self.backend.connects)
        response = await self.broker.handle(request)
        data = await collect(response)
        return Answer(
            status=response.status,
            code=response.code,
            headers=response.headers,
            body=data,
            body_read=counted.reads > 0,
            upstream_called=len(self.backend.connects) > connects,
        )

    async def forwarded(self, route: str) -> list[Forwarded]:
        sink = self.sinks.get(route)
        if sink is None:
            return []
        return [
            Forwarded(method=s.method, path=s.target, headers=tuple(s.headers), body=s.body)
            for s in sink.seen
        ]

    async def upstream_answers(
        self,
        route: str,
        *,
        status: int = 200,
        headers: Sequence[Header] = (),
        body: bytes = b"",
        chunks: Sequence[bytes] = (),
    ) -> None:
        self.sinks[route].reply = Reply(
            status, list(headers), body, chunks=list(chunks) if chunks else None
        )

    async def bind_broker_token(self, run: BrokerRun) -> None:
        self.tokens.bind(run.run_id, BrokerBinding(box_address=BOX_ADDRESS))

    async def end_run(self, run: BrokerRun) -> None:
        # M01 revokes the tokens and writes ``identity.broker_token.revoked`` {run_id}; the broker's
        # revocation consumer (``broker.revocations``) drops the run's cached lookups on it.
        self.tokens.revoke(run.run_id)
        self.broker.tokens_revoked(self._runs[run.run_id].tenant_id, run.run_id)

    async def kill_run_credential(self, run: BrokerRun) -> None:
        self.identity.revoke_credential(self._runs[run.run_id])

    async def unbind_route_secret(self, run: BrokerRun, route: str) -> None:
        # The route now names a provider the vault binds to a **different** run, so the refusal is
        # M3's run scope (R22), not a target bound to nothing at all.
        unbound = new_id("prv")
        elsewhere = new_id("run")
        other = await self.vault.create_secret(
            await self._admin("A"),
            f"{route}-elsewhere-{elsewhere}",
            SecretValue(kind="api_key", fields={"api_key": PROVIDER_SECRET}),
        )
        self.vault.bind_provider(elsewhere, unbound, other.id)
        spec = self._specs[route]
        self.providers.routes[unbound] = _provider_route(
            unbound, f"http://{self.host(route)}:{spec.port}", spec
        )
        self.tokens.scopes[run.run_id]["providers"].add(unbound)
        bindings, credential_free = self._bindings[run.run_id]
        bindings = [
            RouteBinding(route=b.route, provider_id=unbound) if b.route == route else b
            for b in bindings
        ]
        tenant_id = self._runs[run.run_id].tenant_id
        self.broker.open_run(tenant_id, run.run_id, bindings, credential_free)
        self._bindings[run.run_id] = (bindings, credential_free)

    async def broker_records(self) -> list[str]:
        return list(self.logs.lines)

    async def route_secret(self, route: str) -> str:
        return self._route_secrets[route]

    async def upstreams_contacted(self) -> list[str]:
        # Every address a connection was opened to, and every name looked up to open one.
        return [address for address, _port in self.backend.connects] + list(self.dns.calls)

    async def stored_credential_material(self) -> list[str]:
        return self.broker.stored_token_material()

    async def rebind_route_addresses(self, route: str, addresses: Sequence[str]) -> None:
        spec = self._specs[route]
        self.dns.table[self.host(route)] = list(addresses)
        for address in addresses:
            with contextlib.suppress(ValueError):
                self.backend.route(address, spec.port, self._upstream)

    async def set_egress_allowlist(
        self, tenant: str, entries: Sequence[tuple[str, int, str]]
    ) -> None:
        tenant_id = self.tenant(tenant)
        self.allowlist = [
            EgressAllowlistEntry(
                target=target,
                port=port,
                tenants=[tenant_id],
                route_kinds=[kind],  # type: ignore[list-item]
                reason="planted",
            )
            for target, port, kind in entries
        ]

    async def stream_chunks(
        self, run: BrokerRun, target: str, chunks: Sequence[bytes], *, gap: float
    ) -> list[float]:
        route = target.split("/")[2]
        self.sinks[route].reply = Reply(
            200, [("content-type", "text/event-stream")], chunks=list(chunks), gap=gap
        )
        request, _ = self.request(run, target)
        response = await self.broker.handle(request)
        assert response.code is None, response.code
        arrivals: list[float] = []
        start: float | None = None
        async for _chunk in response.body:
            now = time.monotonic()
            start = now if start is None else start
            arrivals.append(now - start)
        return arrivals

    async def delete_route_secret(self, route: str) -> None:
        await self.vault.delete_secret(await self._admin("A"), self._secret_ids[route])

    # --- not in the slice (the runner module removes the tests that use these) -----------------

    async def added_latency_ms(self, run: BrokerRun, target: str, *, cached: bool) -> float:
        """p95 of the broker's whole time per call, less the median time of the same request sent
        straight to the upstream over the same backend: what the broker adds. A miss empties the
        token cache before every call, so each one asks M01 again.

        **An in-process bound, not the deployed budget.** M01, M03 and M04 are this harness's
        in-process stand-ins, so the figure leaves out every internal-call round trip a deployment
        makes (the lookup on a miss; the live check, route and key on every call). Measuring the
        deployed budget needs a compose stack (follow-up on oaf-runner#4)."""
        route = target.split("/")[2]
        self.sinks[route].reply = Reply(200, [("content-type", "application/json")], b"{}")
        direct: list[float] = []
        for _ in range(LATENCY_CALLS):
            start = time.perf_counter()
            exchange = await open_exchange(
                addresses=[ipaddress.ip_address(self._specs[route].addresses[0])],
                target=Target("http", self.host(route), self._specs[route].port, b"/v1/x"),
                method="POST",
                headers=[("content-type", "application/json")],
                body=b'{"model":"planted"}',
                ssl_context=ssl.create_default_context(),
                network_backend=self.backend,
            )
            async for _chunk in exchange.chunks():
                pass
            await exchange.cut()
            direct.append(time.perf_counter() - start)
        through: list[float] = []
        for _ in range(LATENCY_CALLS):
            if not cached:
                self.broker.token_cache.clear()
            request, _ = self.request(run, target)
            start = time.perf_counter()
            response = await self.broker.handle(request)
            await collect(response)
            through.append(time.perf_counter() - start)
            assert response.code is None, response.code
        added = percentile(through, 0.95) - statistics.median(direct)
        return max(0.0, added) * 1000.0

    async def usage_records(self) -> list[Usage]:
        """The rows M04 stored, one per ``call_id``. ``Usage.status`` is the suite's HTTP status;
        ``record_usage`` carries ``ok`` or ``error``, read here as 200 or 502."""
        return [
            Usage(
                run_id=record.run_id,
                requested_model=record.requested_model,
                answered_model=record.answered_model or "",
                run_credential_hash=run_hash,
                version_ref=record.version_ref,
                status=200 if record.status == "ok" else 502,
            )
            for record, run_hash in self.usage.rows.values()
        ]

    async def drain_stop_box(self, run: BrokerRun, calls: int = 3) -> int:
        """``stop_box``'s drain with ``calls`` answers still streaming: each upstream sends one
        chunk and then waits far past the drain's bound, so every call is in flight when the drain
        runs and is cut by it. The answers are left unread until the drain has returned, so the
        rows can only have been written by the drain itself."""
        route = "llm"
        self.sinks[route].reply = Reply(
            200,
            [("content-type", "text/event-stream")],
            chunks=[b'data: {"model":"planted-drained"}\n\n', b"data: [DONE]\n\n"],
            gap=30.0,
        )
        responses = []
        for _ in range(calls):
            request, _ = self.request(run, "/c/llm/v1/messages")
            response = await self.broker.handle(request)
            assert response.code is None, response.code
            responses.append(response)
        tenant_id = self._runs[run.run_id].tenant_id
        drained = await self.broker.drain_run(tenant_id, run.run_id, timeout=0.2)
        self.rows_at_drain = len(self.usage.rows)
        for response in responses:
            await response.aclose()
        return drained

    async def set_connection_marking(
        self, run: BrokerRun, route: str, *, enters_the_box: bool
    ) -> None:
        raise AssertionError("not in the slice: injection")

    async def broker_log(self) -> str:
        raise AssertionError("not in the slice: the request log")


def _provider_route(provider_id: str, base_url: str, spec: RouteSpec) -> ProviderRoute:
    assert spec.inject_header is not None
    scheme = None if spec.inject_format == "{}" else spec.inject_format.split(" ")[0]
    return ProviderRoute(
        provider_id=provider_id,
        base_url=base_url,
        protocol="openai_chat",
        injection=HeaderInjection(header=spec.inject_header, scheme=scheme),
    )


def _upstream_route(spec: RouteSpec, base_url: str) -> UpstreamRoute:
    scheme = None if spec.inject_format == "{}" else spec.inject_format.split(" ")[0]
    if spec.inject_encoding == "basic_x_access_token":
        scheme = None  # the encoding writes its own scheme
    return UpstreamRoute(
        kind=spec.kind,
        base_url=base_url,
        inject_header=spec.inject_header,
        inject_scheme=scheme,
        inject_encoding=spec.inject_encoding,
        allowed=spec.allowed,
        methods=spec.methods,
        paths=spec.paths,
        auth=spec.auth,
    )


def _repository(spec: RouteSpec) -> str:
    """The ``owner/name`` a template route's entries name (``/repos/o/n/…`` or ``/o/n.git/…``)."""
    assert spec.allowed, "a template route lists its entries"
    parts = spec.allowed[0].path.split("/")
    if parts[1] == "repos":
        return f"{parts[2]}/{parts[3]}"
    return f"{parts[1]}/{parts[2].removesuffix('.git')}"


@contextlib.asynccontextmanager
async def world(**kwargs: Any) -> AsyncIterator[World]:
    w = World()
    await w.start(**kwargs)
    try:
        yield w
    finally:
        await w.stop()


def _reader(body: bytes) -> Callable[[], Awaitable[bytes]]:
    async def read() -> bytes:
        return body

    return read
