# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The other modules this repository calls, over ADR 0020 internal calls (kernel v0.6.0).

Each class here is the in-process port a component already takes -- ``BoxService``'s
``BrokerTokens``, the watcher's ``BoxStateReporter``, the broker's ``BrokerIdentity``,
``BrokerVault``, ``ProviderRoutes`` and ``ConnectionRoutes`` -- implemented over the kernel's
``internal_client`` for the module's internal contract. So the components keep the shape their
tests already pin, and the only new thing is the crossing.

**Whose credential.** Every operation that takes one forwards the ``TenantContext`` it is given,
bound for exactly that call with ``bind_credential``: the run credential ``start_box`` was called
with, the one a box was started under (the watcher's report), or the run credential a broker grant
names (ruling R2). Nothing here holds a credential of its own beyond the service token, and an
operation that takes none (``resolve_broker_token``, ``claim_is_current``) is called with nothing
bound, so the adapter cannot forward one by accident.

**Idempotency keys.** A mutating internal call needs one (ADR 0020 amendment 7). The broker-token
operations take a fresh key per call, because a run id is reused across fencing generations and a
key derived from it would answer one start's binding or revocation with another's. A box report is
keyed by run, fencing and state, which is exactly one report. A usage record is keyed by the
broker's ``call_id`` (oaf-kernel#150), which is minted once per call, so the broker's retry of a
record lost in transit carries the same key and M04 stores the row once.
"""

import asyncio
import hashlib
import logging
import uuid
from collections.abc import Sequence

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import (
    BindBrokerToken,
    BrokerBinding,
    BrokerGrant,
    CredentialLiveQuery,
    IdentityInternalV1,
    IssueBrokerToken,
    ResolveBrokerToken,
    RevokeBrokerTokens,
)
from oaf_kernel.contracts.m03_vault import (
    MAX_REVOKED_MINTED_IDS,
    BrokerCredential,
    BrokerProviderCredential,
    InjectionForRun,
    MintForRun,
    RevokeMinted,
    RunMintedCredential,
    SecretValue,
    VaultInternalV1,
)
from oaf_kernel.contracts.m04_providers import (
    GetPrices,
    GetProviderRoute,
    GetRunSpend,
    ModelPrice,
    ProviderRoute,
    ProvidersInternalV1,
    RunSpend,
    UsageRecord,
    UsageRecordIn,
)
from oaf_kernel.contracts.m05_tools import (
    CertifiedPackageMount,
    GetReleaseGeneration,
    McpServerRoute,
    McpServerRouteRequest,
    PackageMountsRequest,
    ReleaseGeneration,
    ReportNeedsAttention,
    RequestTokenRefresh,
    RouteSpecsRequest,
    TokenRefreshOutcome,
    ToolsInternalV1,
    TrustPolicyQuery,
    TrustRoot,
)
from oaf_kernel.contracts.m09_orchestrator import (
    AskHostRequest,
    BoxState,
    ClaimIsCurrentRequest,
    GetRunPinsRequest,
    HostAccessAnswer,
    OrchestratorInternalV1,
    PackagePin,
    ReportBoxStateRequest,
    ReportHostRefusedRequest,
    RunPins,
)
from oaf_kernel.contracts.m10_runner import MailRoute, UpstreamRoute
from oaf_kernel.contracts.m18_files import (
    INSTALLATION_CHUNK_MAX_BYTES,
    FilesInternalV1,
    GetInstallationObjectForRun,
    InstallationObjectKind,
)
from oaf_kernel.db import bind_credential, current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import idempotency_key
from pydantic import SecretStr

__all__ = [
    "PackageObjectRejected",
    "RemoteBoxReports",
    "RemoteConnectionAttention",
    "RemoteConnectionRoutes",
    "RemoteBrokerIdentity",
    "RemoteBrokerTokens",
    "RemoteBrokerVault",
    "RemoteInjections",
    "RemoteMcpServerRoutes",
    "RemoteMinter",
    "RemotePackages",
    "RemoteReleaseGenerations",
    "RemoteProviderRoutes",
    "RemoteRunPins",
    "RemotePrices",
    "RemoteRunSpend",
    "RemoteTrust",
    "RemoteUsageRecorder",
]

logger = logging.getLogger("oaf_runner.clients")

#: The most one installation object's fetch may take, all its chunks together.
FETCH_DEADLINE_S = 120.0


class RemoteBrokerTokens:
    """M01's three broker-token operations for ``BoxService`` (ruling R1)."""

    def __init__(self, identity: IdentityInternalV1) -> None:
        self._m01 = identity

    async def issue_broker_token(self, ctx: TenantContext, run_id: str) -> SecretStr:
        with bind_credential(ctx), idempotency_key(f"m10-issue-broker-token-{uuid.uuid4().hex}"):
            issued = await self._m01.issue_broker_token(IssueBrokerToken(run_id=run_id))
        return issued.token

    async def bind_broker_token(
        self, ctx: TenantContext, run_id: str, binding: BrokerBinding
    ) -> None:
        # A fresh key per call. A key derived from the run and the address would let a later start
        # of the same run, whose box got the same address, be answered with the earlier start's
        # binding and leave its own token unbound. M1 sets a binding once, so a repeat is refused
        # there rather than doubled.
        with bind_credential(ctx), idempotency_key(f"m10-bind-broker-token-{uuid.uuid4().hex}"):
            await self._m01.bind_broker_token(BindBrokerToken(run_id=run_id, binding=binding))

    async def revoke_broker_tokens(self, ctx: TenantContext, run_id: str) -> None:
        # A fresh key per call, for the same reason: a key per run would answer a second start's
        # revocation with the first's and leave the second token live. Revoking twice is harmless.
        with bind_credential(ctx), idempotency_key(f"m10-revoke-broker-tokens-{uuid.uuid4().hex}"):
            await self._m01.revoke_broker_tokens(RevokeBrokerTokens(run_id=run_id))


class RemoteBoxReports:
    """M09's ``report_box_state`` (the watcher's ``BoxStateReporter``) and ``claim_is_current``."""

    def __init__(self, orchestrator: OrchestratorInternalV1) -> None:
        self._m09 = orchestrator

    async def __call__(
        self,
        ctx: TenantContext,
        run_id: str,
        fencing: int,
        state: BoxState,
        reason: str | None,
    ) -> None:
        # One report per box and state: a retry is the same report, so it gets the same key.
        key = f"m10-box-state-{run_id}-{fencing}-{state}"
        with bind_credential(ctx), idempotency_key(key):
            await self._m09.report_box_state(
                ReportBoxStateRequest(run_id=run_id, fencing=fencing, state=state, reason=reason)
            )

    async def claim_is_current(self, run_id: str, fencing: int) -> bool:
        """For the box sweeper: no credential, no tenant data (``kinds=None``)."""
        answer = await self._m09.claim_is_current(
            ClaimIsCurrentRequest(run_id=run_id, fencing=fencing)
        )
        return answer.current


class RemoteHostAccess:
    """M09's ``ask_host`` and ``report_host_refused`` (the broker's ``HostAccess``,
    OpenAgenticFramework#55), under the run credential the broker grant names.

    ``ask_host`` takes a fresh key per call: M09 declares it never deduplicated, because every poll
    for one host is the same logical request, and a stored ``pending`` replayed to a later poll
    would hide the person's answer. A refusal report is keyed by run, fencing and host, which is
    exactly one report."""

    def __init__(self, orchestrator: OrchestratorInternalV1) -> None:
        self._m09 = orchestrator

    async def ask_host(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> HostAccessAnswer:
        with bind_credential(ctx), idempotency_key(f"m10-ask-host-{uuid.uuid4().hex}"):
            answer = await self._m09.ask_host(
                AskHostRequest(run_id=run_id, fencing=fencing, host=host)
            )
        return answer.answer

    async def report_host_refused(
        self, ctx: TenantContext, run_id: str, fencing: int, host: str
    ) -> None:
        key = f"m10-host-refused-{run_id}-{fencing}-{host}"
        with bind_credential(ctx), idempotency_key(key):
            await self._m09.report_host_refused(
                ReportHostRefusedRequest(run_id=run_id, fencing=fencing, host=host)
            )


class RemoteRunPins:
    """M09's ``get_run_pins`` under the run's own credential (P3-2e): the packages a box may
    mount are the run's own pins, never what a spec names."""

    def __init__(self, orchestrator: OrchestratorInternalV1) -> None:
        self._m09 = orchestrator

    async def get_run_pins(self, ctx: TenantContext, run_id: str) -> RunPins:
        with bind_credential(ctx):
            answer = await self._m09.get_run_pins(GetRunPinsRequest(run_id=run_id))
        # ``GetRunPinsResponse`` is ``RunPins``; copied so the caller holds the contract's type.
        return RunPins.model_validate(answer.model_dump())


class RemoteReleaseGenerations:
    """M05's ``get_release_generation`` under the run's own credential (M10 *Amendments
    (2026-12-09, OpenAgenticFramework#34)*): the generation a run records, which admits its engine
    image."""

    def __init__(self, tools: ToolsInternalV1) -> None:
        self._m05 = tools

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration:
        with bind_credential(ctx):
            answer = await self._m05.get_release_generation(
                GetReleaseGeneration(generation=generation)
            )
        return ReleaseGeneration.model_validate(answer.model_dump())


class RemoteBrokerIdentity:
    """M01's ``resolve_broker_token`` and ``is_credential_live`` for the broker and the relay."""

    def __init__(self, identity: IdentityInternalV1) -> None:
        self._m01 = identity

    async def resolve_broker_token(self, token_hash: str, source: BrokerBinding) -> BrokerGrant:
        # No credential: the broker holds no tenant before this lookup answers.
        return await self._m01.resolve_broker_token(
            ResolveBrokerToken(token_hash=SecretStr(token_hash), source=source)
        )

    async def is_credential_live(self, ctx: TenantContext) -> bool:
        with bind_credential(ctx):
            return (await self._m01.is_credential_live(CredentialLiveQuery())).live


class RemoteBrokerVault:
    """M03's ``credential_for_broker_provider`` (ruling R22) and ``credential_for_broker`` (a
    connection's secret, slice 2, S10-3), both under the run's own credential: M3 refuses a
    provider or a connection outside the run's scope (``vault.not_bound_to_run``), which the broker
    answers ``broker.destination_not_bound``."""

    def __init__(self, vault: VaultInternalV1) -> None:
        self._m03 = vault

    async def credential_for_broker_provider(
        self, ctx: TenantContext, run_id: str, provider_id: str
    ) -> SecretValue:
        with bind_credential(ctx):
            return await self._m03.credential_for_broker_provider(
                BrokerProviderCredential(run_id=run_id, provider_id=provider_id)
            )

    async def credential_for_broker(self, ctx: TenantContext, connection_id: str) -> SecretValue:
        with bind_credential(ctx):
            return await self._m03.credential_for_broker(
                BrokerCredential(connection_id=connection_id)
            )

    async def credential_for_broker_mcp(self, ctx: TenantContext, server_id: str) -> SecretValue:
        """oaf-kernel#192: the pinned MCP server's connection's secret, which M3 finds."""
        with bind_credential(ctx):
            return await self._m03.credential_for_broker(BrokerCredential(mcp_server_id=server_id))


class RemoteMcpServerRoutes:
    """M05's ``mcp_server_route`` (oaf-kernel#192) for the broker's MCP routes, under the run's
    own credential: M5 answers only a server the run's version pins (``mcp_server.not_found``
    otherwise, which the broker answers ``broker.destination_not_bound``)."""

    def __init__(self, tools: ToolsInternalV1) -> None:
        self._m05 = tools

    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        with bind_credential(ctx):
            return await self._m05.mcp_server_route(McpServerRouteRequest(server_id=server_id))


class RemoteConnectionRoutes:
    """The broker's ``ConnectionRoutes`` over M05's ``route_specs`` (ruling R3; S10-1, S10-3),
    under the run's own credential, so M5 refuses a connection outside the run's scope.

    One spec per (connection, template) comes back; the broker asked for one template, and gets
    that spec's ``upstream_route()`` -- the kernel's one mapping, exact entries and never path
    prefixes. A connection with no such template is ``connection.not_found`` (the broker answers
    ``broker.destination_not_bound``). A spec naming another connection than the one asked for is
    never used: M5 answering for the wrong connection is refused here rather than routed.

    No cache (the 60-second cache is deferred with the latency budget): a route asked for is the
    route M5 holds at that moment.
    """

    def __init__(self, tools: ToolsInternalV1) -> None:
        self._m05 = tools

    async def connection_route(
        self, ctx: TenantContext, connection_id: str, route: str
    ) -> UpstreamRoute | MailRoute:
        with bind_credential(ctx):
            answer = await self._m05.route_specs(RouteSpecsRequest(connection_ids=[connection_id]))
        for spec in answer.routes:
            if spec.connection_id == connection_id and spec.template == route:
                # A ``mail_read`` or ``mail_send`` spec answers a ``MailRoute`` (#382, #668).
                return spec.broker_route()
        raise ApiError("connection.not_found", status=404)


class RemoteConnectionAttention:
    """M05's two runner operations for the broker's 401 rule on an ``oauth`` connection route
    (amended 2026-11-20, oaf-runner#5), under the run's own credential: M5 refuses a connection
    the run does not use (``connection.not_found``), and its once-per-run bound is the row's
    ``last_refresh_run``, so it holds across boxes and broker processes.

    A fresh idempotency key per call. A key derived from the run and the connection would answer
    a later box's ask with the first box's ``refreshed`` from M5's replay, never ``already_asked``,
    and the later box would retry with a credential the provider has already refused."""

    def __init__(self, tools: ToolsInternalV1) -> None:
        self._m05 = tools

    async def request_token_refresh(
        self, ctx: TenantContext, connection_id: str
    ) -> TokenRefreshOutcome:
        with bind_credential(ctx), idempotency_key(f"m10-token-refresh-{uuid.uuid4().hex}"):
            return await self._m05.request_token_refresh(
                RequestTokenRefresh(connection_id=connection_id)
            )

    async def report_connection_needs_attention(
        self, ctx: TenantContext, connection_id: str
    ) -> None:
        with bind_credential(ctx), idempotency_key(f"m10-needs-attention-{uuid.uuid4().hex}"):
            await self._m05.report_connection_needs_attention(
                ReportNeedsAttention(connection_id=connection_id, reason_code="revoked")
            )


class RemoteProviderRoutes:
    """M04's ``get_provider_route`` for the broker's route table (ruling R3), under the run's
    own credential."""

    def __init__(self, providers: ProvidersInternalV1) -> None:
        self._m04 = providers

    async def get_provider_route(self, ctx: TenantContext, provider_id: str) -> ProviderRoute:
        with bind_credential(ctx):
            return await self._m04.get_provider_route(GetProviderRoute(provider_id=provider_id))


class RemoteUsageRecorder:
    """M04's ``record_usage`` (usage of record, P2-G24; oaf-kernel#150) for the broker, under the
    run's own credential (ruling R2), keyed on the record's ``call_id``."""

    def __init__(self, providers: ProvidersInternalV1) -> None:
        self._m04 = providers

    async def record_usage(self, ctx: TenantContext, record: UsageRecordIn) -> UsageRecord:
        with bind_credential(ctx), idempotency_key(f"m10-record-usage-{record.call_id}"):
            return await self._m04.record_usage(record)


class RemoteRunSpend:
    """M04's ``get_run_spend`` (oaf-kernel#173, served by oaf-api#469) for the broker's running
    cost, under the run's own credential (ruling R2): where a run's total starts after a restart."""

    def __init__(self, providers: ProvidersInternalV1) -> None:
        self._m04 = providers

    async def get_run_spend(self, ctx: TenantContext, run_id: str) -> RunSpend:
        with bind_credential(ctx):
            return await self._m04.get_run_spend(GetRunSpend(run_id=run_id))


class RemotePrices:
    """M04's ``get_prices`` (oaf-kernel#187) for the broker's per-call ceiling, under the run's own
    credential (ruling R2): the model's price per token where known, ``None`` when unknown."""

    def __init__(self, providers: ProvidersInternalV1) -> None:
        self._m04 = providers

    async def get_prices(
        self, ctx: TenantContext, provider_id: str, model_name: str
    ) -> ModelPrice | None:
        with bind_credential(ctx):
            answer = await self._m04.get_prices(
                GetPrices(provider_id=provider_id, model_name=model_name)
            )
        return answer.price


class RemoteInjections:
    """M03's ``injection_for_run`` (way 3, "enters the box"; oaf-kernel#150) for ``start_box``,
    under the run's own credential. The answer is a secret: it is never logged, and the caller
    writes it only to the box's tmpfs (``oaf_runner.backends.docker``)."""

    def __init__(self, vault: VaultInternalV1) -> None:
        self._m03 = vault

    async def injection_for_run(
        self, ctx: TenantContext, connection_id: str, *, on_remote_runner: bool
    ) -> SecretValue:
        with bind_credential(ctx):
            return await self._m03.injection_for_run(
                InjectionForRun(connection_id=connection_id, on_remote_runner=on_remote_runner)
            )


class RemoteMinter:
    """M03's ``mint_for_run`` and ``revoke_minted`` (oaf-kernel#185) as ``start_box``'s ``Minter``
    (``oaf_runner.broker.minted``), under the claim's run credential.

    ``mint_for_run`` returns a secret, so it is declared not mutating and carries no key: a repeat
    mints a second token, at most an hour long and revoked with the run. The answer is the kernel's
    ``RunMintedCredential``, whose ``mnt_`` id is required, so every token a start holds can be
    revoked by that start alone. M3's ``vault.*`` refusals reach ``mint_for_start`` unchanged.

    ``revoke_minted`` is keyed by the run and exactly the ids being revoked: each ``mnt_`` id is
    minted once, so the key names one start's revocation and nothing else, and a retry of it is the
    same call. More ids than one call takes are revoked in batches."""

    def __init__(self, vault: VaultInternalV1) -> None:
        self._m03 = vault

    async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> RunMintedCredential:
        with bind_credential(ctx):
            return await self._m03.mint_for_run(MintForRun(connection_id=connection_id))

    async def revoke_minted(self, ctx: TenantContext, minted_ids: Sequence[str]) -> None:
        ids = list(dict.fromkeys(minted_ids))
        for start in range(0, len(ids), MAX_REVOKED_MINTED_IDS):
            batch = ids[start : start + MAX_REVOKED_MINTED_IDS]
            named = hashlib.sha256("\n".join([ctx.actor.id, *sorted(batch)]).encode()).hexdigest()
            with bind_credential(ctx), idempotency_key(f"m10-revoke-minted-{named}"):
                await self._m03.revoke_minted(RevokeMinted(minted_ids=batch))


class PackageObjectRejected(Exception):
    """An installation object M18 answered that the runner will not mount: larger than allowed,
    chunks that disagree with each other, or bytes that do not match the recorded digest. Carries
    no handle and no byte; ``resolve_packages`` answers it ``box.package_unavailable``."""


class RemotePackages:
    """M05's ``package_mounts`` and M18's ``get_installation_object_for_run`` (oaf-kernel#185) as
    ``start_box``'s ``PackageSource`` (``oaf_runner.packages.mounts``), under the claim's run
    credential.

    ``package_mounts`` asks for the run's own ``PackagePin``s and answers the kernel's
    ``CertifiedPackageMount``s: at least one certificate, and every handle in the form M18 takes.

    ``fetch_object`` reads one object by offset, in chunks of at most ``chunk_bytes`` (default and
    most ``INSTALLATION_CHUNK_MAX_BYTES``), until it holds the ``size`` M18 answered:

    * an object larger than ``limit`` is refused on the first chunk, before more is read;
    * the loop is bounded by bytes, not calls: short chunks are read on until ``size``; it stops
      on a chunk that brings nothing, more bytes than asked or than the size, or the deadline
      (``deadline_s``, the whole object);
    * every chunk must answer the offset asked for, no more than the length asked for, and the
      same ``size`` and ``content_sha256`` as the first; a chunk that brings nothing before the
      end is refused rather than read again;
    * the whole object must hash to ``content_sha256``, the digest M18 recorded at write.

    The box checks the archive's identity digest and the signatures again (ADR 0002 rule 5)."""

    def __init__(
        self,
        tools: ToolsInternalV1,
        files: FilesInternalV1,
        *,
        chunk_bytes: int = INSTALLATION_CHUNK_MAX_BYTES,
        deadline_s: float = FETCH_DEADLINE_S,
    ) -> None:
        if not 1 <= chunk_bytes <= INSTALLATION_CHUNK_MAX_BYTES:
            raise ValueError("a chunk is 1 byte to INSTALLATION_CHUNK_MAX_BYTES")
        self._m05 = tools
        self._m18 = files
        self._chunk = chunk_bytes
        self._deadline_s = deadline_s

    async def package_mounts(
        self, ctx: TenantContext, packages: Sequence[PackagePin]
    ) -> list[CertifiedPackageMount]:
        with bind_credential(ctx):
            answer = await self._m05.package_mounts(PackageMountsRequest(packages=list(packages)))
        return list(answer.mounts)

    async def fetch_object(
        self,
        ctx: TenantContext,
        package_digest: str,
        kind: InstallationObjectKind,
        handle: str,
        limit: int,
    ) -> bytes:
        data = bytearray()
        size: int | None = None
        digest: str | None = None
        try:
            async with asyncio.timeout(self._deadline_s):
                # Bounded by bytes, not calls: every answer before the end must bring at least
                # one byte and no more than asked, so the loop ends within ``size`` calls, and a
                # callee that answers short chunks is read to the end however short they are.
                while size is None or len(data) < size:
                    want = self._chunk if size is None else min(size - len(data), self._chunk)
                    with bind_credential(ctx):
                        chunk = await self._m18.get_installation_object_for_run(
                            GetInstallationObjectForRun(
                                package_digest=package_digest,
                                kind=kind,
                                identity_digest=handle,
                                offset=len(data),
                                length=max(1, want),
                            )
                        )
                    if size is None:
                        size, digest = chunk.size, chunk.content_sha256
                        if size > limit:
                            raise PackageObjectRejected("larger than allowed")
                    if (
                        chunk.size != size
                        or chunk.content_sha256 != digest
                        or chunk.offset != len(data)
                        or len(chunk.data) > max(1, want)
                        or len(data) + len(chunk.data) > size
                    ):
                        raise PackageObjectRejected("chunks disagree")
                    if not chunk.data and len(data) < size:
                        raise PackageObjectRejected("no progress")
                    data += chunk.data
        except TimeoutError:
            raise PackageObjectRejected("deadline") from None
        if hashlib.sha256(data).hexdigest() != digest:
            raise PackageObjectRejected("digest mismatch")
        return bytes(data)


class RemoteTrust:
    """M05's ``get_trust_policy`` (oaf-kernel#185) as ``start_box``'s ``TrustSource``: installation
    data, called with **no credential** bound, so the adapter has nothing to forward."""

    def __init__(self, tools: ToolsInternalV1) -> None:
        self._m05 = tools

    async def get_trust_policy(self) -> TrustRoot:
        # Nothing bound, even inside a box call's handler: the typed client forwards no credential
        # on a no-credential operation, and an in-process callee must not see the run's either.
        token = current_tenant_context.set(None)
        try:
            return await self._m05.get_trust_policy(TrustPolicyQuery())
        finally:
            current_tenant_context.reset(token)
