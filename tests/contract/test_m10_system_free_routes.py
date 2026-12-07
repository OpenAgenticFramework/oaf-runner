# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M10SystemFreeRoutesSuite`` on the real start and the real broker (M10 sections 2, 3 and 7,
amended 2026-11-20, OpenAgenticFramework#379, ruling P4S-41; oaf-orchestrator#6 item 5).

What is real: ``BoxService.start_box`` on ``FakeDaemon`` (the admission of
``BoxSpec.credential_free_hosts``, before anything is created), the control channel's ``OpenRun``
model (each host checked again on the broker's side), and the ``Broker`` with the production
``FreeHostRoutes`` (``https://<host>`` on 443), its address check, its TLS connection and its caps,
over a local HTTPS upstream that every listed host resolves to through ``MappingBackend``.

The caps are the contract's (``kind`` is not ``fake``): the size case sends 25 MiB and the time
case waits the real 30 s, so this file takes about a minute and a half. A lowered cap is tested in
``tests/broker/test_system_free_routes.py``.
"""

import contextlib
import dataclasses
import tempfile
from collections.abc import AsyncIterator, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m10_runner import (
    FREE_ROUTE_MAX_REDIRECTS,
    FREE_ROUTE_MAX_RESPONSE_BYTES,
    FREE_ROUTE_TIMEOUT_S,
    RouteBinding,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.testing.m10_runner import Answer, BrokerRun, Header
from oaf_kernel.testing.m10_system_free_routes import (
    SYSTEM_FREE_ROUTES_SECTION_7,
    BoxKindName,
    Hop,
    M10SystemFreeRoutesSuite,
)
from pydantic import SecretStr

from oaf_runner.broker.control import OpenRun
from oaf_runner.broker.core import BoxRequest, Broker
from oaf_runner.broker.credential_free import FreeHostRoutes
from oaf_runner.broker.steps import ModelLimits
from oaf_runner.broker.tokens import TokenCache
from tests.boxes.doubles import RecordingBrokerControl, spec
from tests.boxes.fake_daemon import FakeDaemon
from tests.broker_harness import BOX_ADDRESS, World, collect
from tests.phase3_doubles import service_for
from tests.support import Reply, Seen, Upstream, make_ca

#: Every listed host resolves here; the upstream answers on it, port 443, over TLS.
PUBLIC = "151.101.1.1"
HOSTS = ("docs.example.com", "cdn.example.org", "elsewhere.example.net")


@dataclasses.dataclass
class Scripted:
    status: int
    headers: tuple[Header, ...]
    body: bytes
    delay_s: float


@dataclasses.dataclass(eq=False)
class ForwardingControl(RecordingBrokerControl):
    """The runner's control call, recorded, then checked as the broker's control server checks it
    (``OpenRun``) and given to the real broker, as ``BrokerControlServer``'s open does."""

    broker: Broker | None = None

    async def open_run(
        self,
        tenant_id: str,
        run_id: str,
        routes: Sequence[RouteBinding],
        listen_address: str,
        broker_token: SecretStr,
        **kw: Any,
    ) -> None:
        await super().open_run(tenant_id, run_id, routes, listen_address, broker_token, **kw)
        limits: ModelLimits | None = kw.get("model_limits")
        request = OpenRun(
            tenant_id=tenant_id,
            run_id=run_id,
            box_id=kw["box_id"],
            stamp=kw["stamp"],
            routes=list(routes),
            listen_address=listen_address,
            token_length=1,
            token_sha256="0" * 64,
            credential_free=list(kw.get("credential_free", ())),
            credential_free_hosts=list(kw.get("credential_free_hosts", ())),
            max_steps=limits.max_steps if limits else None,
            pinned_models=sorted(limits.models) if limits else None,
            model_calls_used=limits.model_calls_used if limits else None,
        )
        assert self.broker is not None
        self.broker.open_run(
            request.tenant_id,
            request.run_id,
            request.routes,
            request.credential_free,
            model_limits=request.model_limits(),
            credential_free_hosts=request.credential_free_hosts,
        )


class SystemFreeRoutesHarness:
    kind: Literal["http"] = "http"
    max_bytes = FREE_ROUTE_MAX_RESPONSE_BYTES
    timeout_s = float(FREE_ROUTE_TIMEOUT_S)
    max_redirects = FREE_ROUTE_MAX_REDIRECTS

    def __init__(self, world: World, tmp: Path, **caps: Any) -> None:
        self.world = world
        self.scripts: dict[str, Scripted] = {}
        self.replies: dict[
            str, Reply
        ] = {}  # a reply as is (chunked, gapped), for this repo's tests
        self.seen: list[Hop] = []
        authority = make_ca(tmp, HOSTS)
        self.upstream = Upstream(self._answer, tls=authority.server)
        self.broker = Broker(
            identity=world.tokens,
            vault=world.vault,
            providers=world.providers,
            credential_free=FreeHostRoutes(),  # production: https on 443
            allowlist=world._allowlist,
            platform_networks=world.platform,
            resolve=world.dns,
            network_backend=world.backend,
            ssl_context=authority.client,
            token_cache=TokenCache(wall=world.identity.now),
            **caps,
        )
        self.daemon = FakeDaemon()
        self.control = ForwardingControl(broker=self.broker)
        self.api, self.service = service_for(self.daemon, broker=self.control)

    async def __aenter__(self) -> "SystemFreeRoutesHarness":
        await self.upstream.__aenter__()
        self.world.backend.route(PUBLIC, 443, self.upstream)
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.upstream.__aexit__(*exc)
        await self.service.aclose()
        await self.api.aclose()

    def _answer(self, seen: Seen) -> Reply:
        host = (seen.header("host") or "").lower()
        url = f"https://{host}{seen.target}"
        self.seen.append(Hop(seen.method, url, tuple(seen.headers)))
        if url in self.replies:
            return self.replies[url]
        found = self.scripts.get(url)
        if found is None:
            return Reply(599, [], b"unscripted")
        return Reply(found.status, list(found.headers), found.body, delay=found.delay_s)

    async def context(self, tenant: str, kind: CredentialKind, role: Any = None) -> TenantContext:
        return await self.world.context(tenant, kind, role)

    async def advance(self, delta: timedelta) -> None:
        await self.world.advance(delta)

    def _run(self) -> TenantContext:
        run_id = new_id("run")
        _, ctx = self.world.identity.issue(
            "run", self.world.tenant("A"), run_id, timedelta(hours=1)
        )
        assert ctx is not None
        return ctx

    @staticmethod
    def _spec(run_id: str, kind: BoxKindName, hosts: Sequence[str]) -> Any:
        base = spec(run_id=run_id, kind=kind, with_engine=kind == "agent")
        return type(base).model_validate(
            {**base.model_dump(), "run_token": base.run_token, "credential_free_hosts": list(hosts)}
        )

    async def start_box(self, kind: BoxKindName, hosts: Sequence[str]) -> str | None:
        ctx = self._run()
        try:
            await self.service.start_box(ctx, self._spec(str(ctx.actor.id), kind, hosts))
        except ApiError as exc:
            return exc.code
        return None

    async def boxes_created(self) -> int:
        return len(self.daemon.networks) + len(self.daemon.containers)

    async def system_run(self, hosts: Sequence[str]) -> BrokerRun:
        ctx = self._run()
        run_id = str(ctx.actor.id)
        await self.service.start_box(ctx, self._spec(run_id, "system", hosts))
        token = self.world.tokens.issue(ctx, f"ver_planted_{run_id}")
        self.world.tokens.scopes[run_id] = {"providers": set(), "connections": set()}
        self.world.tokens.bind(run_id, BrokerBinding(box_address=BOX_ADDRESS))
        return BrokerRun(run_id=run_id, token=token)

    async def resolve(self, host: str, *addresses: str) -> None:
        self.world.dns.table[host.lower()] = list(addresses)

    async def script(
        self,
        url: str,
        *,
        status: int = 200,
        headers: Sequence[Header] = (),
        body: bytes = b"",
        body_size: int | None = None,
        delay_s: float = 0.0,
    ) -> None:
        payload = body if body or body_size is None else b"x" * body_size
        self.scripts[url] = Scripted(status, tuple(headers), payload, delay_s)

    async def get(
        self,
        run: BrokerRun,
        route: str,
        path: str = "/",
        *,
        method: str = "GET",
        headers: Sequence[Header] = (),
    ) -> Answer:
        connects = len(self.world.backend.connects)
        response = await self.broker.handle(
            BoxRequest(
                method=method,
                target=f"/c/{route}{path}",
                source=BOX_ADDRESS,
                headers=[("x-api-key", run.token), *headers],
            )
        )
        try:
            data = await collect(response)
        finally:
            await response.aclose()
        return Answer(
            status=response.status,
            code=response.code,
            headers=response.headers,
            body=data,
            body_read=False,
            upstream_called=len(self.world.backend.connects) > connects,
        )

    async def hops(self) -> list[Hop]:
        return list(self.seen)

    async def refusal_records(self) -> list[str]:
        return [line for line in self.world.logs.lines if "refused" in line]


@contextlib.asynccontextmanager
async def system_harness(**caps: Any) -> AsyncIterator[SystemFreeRoutesHarness]:
    """The harness; ``caps`` lowers the broker's free-route caps (never in the suite run)."""
    world = World()
    await world.start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            async with SystemFreeRoutesHarness(world, Path(tmp), **caps) as harness:
                yield harness
    finally:
        await world.stop()


@pytest.fixture
async def harness() -> AsyncIterator[SystemFreeRoutesHarness]:
    async with system_harness() as built:
        yield built


class TestM10SystemFreeRoutesReal(M10SystemFreeRoutesSuite):
    """Every section 7 name, run by the suite's own code against the real start and broker."""


def test_the_suite_is_run_whole() -> None:
    written = {n for n in dir(TestM10SystemFreeRoutesReal) if n.startswith("test_")}
    assert set(SYSTEM_FREE_ROUTES_SECTION_7) <= written
    assert len(SYSTEM_FREE_ROUTES_SECTION_7) == 9
