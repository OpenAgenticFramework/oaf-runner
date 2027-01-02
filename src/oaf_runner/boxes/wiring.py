# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Building M10's boxes from ``OAF_*`` settings: one place, so no caller assembles its own.

Six objects have to agree -- the daemon client, the backend, the subnet pool, the broker control,
the store and the event watcher -- and five of them take the broker's address or the box's user.
Assembled by each caller, a disagreement between two of them is a box with a different user than
the tmpfs files it was given, or a control channel pointed at an address no broker answers on, and
neither shows up until a run fails.

``create_internal_app`` mounts the result as ``RunnerInternalV1.start_box`` and ``stop_box``
(kernel v0.5.0), with M1's broker-token operations and M9's box reports over internal calls
(``oaf_runner.clients``) and the broker over its control channel (``oaf_runner.broker.control``).
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from oaf_kernel.contracts.m10_runner import BoxStateReporter

from oaf_runner.backends.docker import DockerBackend
from oaf_runner.backends.docker_api import DockerApi
from oaf_runner.boxes.events import BoxEventWatcher
from oaf_runner.boxes.rows import BoxRows
from oaf_runner.boxes.service import (
    BoxService,
    BrokerControl,
    BrokerTokens,
    GenerationReader,
    Injections,
)
from oaf_runner.boxes.store import BoxStore
from oaf_runner.broker.minted import Minter
from oaf_runner.health import (
    ProbeTarget,
    RunnerHealth,
    check_box_command,
    default_gateway,
    probe_targets,
    url_listener,
)
from oaf_runner.packages.mounts import PackageSource, RunPinsReader, TrustSource
from oaf_runner.settings import Settings
from oaf_runner.sweeper import BoxSweeper, ClaimCheck, SweepRows
from oaf_runner.workspace import SnapshotFiles

__all__ = ["LocalBoxes", "local_boxes"]


@dataclass
class LocalBoxes:
    """M10's boxes on this host, and the one call that shuts them down cleanly."""

    api: DockerApi
    backend: DockerBackend
    service: BoxService
    watcher: BoxEventWatcher
    health: RunnerHealth
    # None when nothing can answer ``claim_is_current`` (a sweeper with no claim to ask removes
    # nothing it should and could only guess at the rest), and when no installation id is known.
    sweeper: BoxSweeper | None = None

    async def start(self) -> None:
        await self.watcher.start()
        if self.sweeper is not None:
            # Its first pass is the reconciliation after a restart (``oaf_runner.sweeper``).
            self.sweeper.start()

    async def aclose(self) -> None:
        """Stop sweeping and watching, then close the daemon client.

        In that order: closing the client first leaves the watcher reading a closed transport, and
        a background task holding a dead connection is exactly the shell nobody closed.
        """
        if self.sweeper is not None:
            await self.sweeper.stop()
        await self.watcher.stop()
        await self.api.aclose()


def local_boxes(
    settings: Settings,
    *,
    tokens: BrokerTokens,
    reporter: BoxStateReporter,
    broker: BrokerControl,
    store: BoxStore | None = None,
    claims: ClaimCheck | None = None,
    egress_entries: Callable[[], Awaitable[int]] | None = None,
    rows: BoxRows | None = None,
    sweep_rows: SweepRows | None = None,
    injections: Injections | None = None,
    files: SnapshotFiles | None = None,
    run_pins: RunPinsReader | None = None,
    minter: Minter | None = None,
    package_source: PackageSource | None = None,
    trust: TrustSource | None = None,
    generations: GenerationReader | None = None,
) -> LocalBoxes:
    """Everything M10 needs to run boxes on this host, from the settings.

    ``tokens``, ``reporter`` and ``broker`` are the caller's because they are other processes: M1's
    broker-token operations, M9's ``report_box_state``, and the broker's control channel.
    ``claims`` is M9's ``claim_is_current`` for the sweeper, and ``egress_entries`` counts the
    installation-wide allowlist entries for ``capacity`` (the database). ``rows`` is
    ``m10_runner.boxes`` under the caller's credential and ``sweep_rows`` A87/A88 under the
    maintenance login (``oaf_runner.boxes.rows``). ``injections`` is M3's ``injection_for_run``
    for connections that enter the box (way 3); without it such a spec is refused. ``files`` is
    M18 for the workspace snapshot (oaf-runner#67); without it a snapshot is
    ``box.snapshot_failed`` and a restore ``box.start_failed``. ``claims`` also refuses a snapshot
    under a claim M9 has moved past. ``run_pins`` is M9's ``get_run_pins`` (P3-2e).

    ``minter`` is M3's ``mint_for_run`` and ``revoke_minted``; ``package_source`` M5's
    ``package_mounts`` with M18's ``get_installation_object_for_run``; ``trust`` M5's
    ``get_trust_policy`` (all oaf-kernel#185, ``oaf_runner.clients``). Without one, a spec naming a
    minted connection is ``box.start_failed`` and one naming packages ``box.package_unavailable``,
    as the kernel fake answers without those readers -- never a box quietly missing them.
    """
    api = DockerApi(settings.docker_host, log_config=settings.box_log_config())
    backend = DockerBackend(
        api,
        runner_id=settings.runner_id,
        install_id=settings.install_id(),
        subnet_pool=settings.box_subnet_pool,
        subnet_prefix=settings.box_subnet_prefix,
        broker_container=settings.broker_container,
        broker_container_labels=settings.broker_container_labels,
        broker_aliases=settings.box_network_aliases(),
        box_broker_url=settings.box_broker_url,
        box_api_url=settings.box_api_url,
        box_user=settings.box_user,
        pids_limit=settings.box_pids_limit,
        capture_image=settings.snapshot_capture_image,
        venv_mb=settings.box_venv_mb,
        image_pull_timeout_s=settings.box_image_pull_timeout_s,
    )
    held = store if store is not None else BoxStore()
    watcher = BoxEventWatcher(api, held, reporter)
    service = BoxService(
        backend,
        tokens=tokens,
        allowed_images=frozenset(settings.allowed_box_images),
        maximum_limits=settings.box_maximum_limits(),
        box_broker_url=settings.box_broker_url,
        store=held,
        broker=broker,
        observer=watcher,
        rows=rows,
        runner_labels=settings.runner_labels(),
        injections=injections,
        files=files,
        claim_check=claims.claim_is_current if claims is not None else None,
        run_pins=run_pins,
        minter=minter,
        package_source=package_source,
        trust=trust,
        generations=generations,
    )
    # The runner check's boxes: the same pool, networks, broker and hardening as a run's, and a
    # fixed command (a listener for the probe).
    check_backend = DockerBackend(
        api,
        runner_id=settings.runner_id,
        install_id=settings.install_id(),
        subnet_pool=settings.box_subnet_pool,
        subnet_prefix=settings.box_subnet_prefix,
        broker_container=settings.broker_container,
        broker_container_labels=settings.broker_container_labels,
        broker_aliases=settings.box_network_aliases(),
        box_broker_url=settings.box_broker_url,
        box_api_url=settings.box_api_url,
        box_user=settings.box_user,
        pids_limit=settings.box_pids_limit,
        box_command=check_box_command(),
    )

    async def targets() -> list[ProbeTarget]:
        return await probe_targets(
            database_host=settings.database_host,
            database_port=settings.database_port,
            listeners=[
                (settings.bind_address, settings.internal_port),
                (settings.bind_address, settings.port),
                url_listener(settings.api_internal_url),
            ],
            host_ports=settings.runner_check_host_ports,
            gateway=default_gateway(),
        )

    async def no_entries() -> int:
        # Not 0: "nothing to count with" must not read as "no installation-wide entries", which
        # is the standing note M13's health screen shows an operator.
        raise RuntimeError("capacity needs the egress allowlist reader (the database)")

    health = RunnerHealth(
        api,
        check_backend=check_backend,
        boxes=backend,
        image=settings.runner_check_image,
        targets=targets,
        capacity_bound=settings.box_capacity_bound(),
        egress_entries=egress_entries or no_entries,
        broker=broker,
        broker_port=settings.broker_port,
        pids_limit=settings.box_pids_limit,
        starting=service.starting_runs,
    )
    sweeper = None
    # No installation id, no sweeper: only that label proves an object on a shared daemon is this
    # installation's, and a sweeper that cannot prove it must not remove anything.
    if claims is not None and backend.install_id is not None:

        def busy() -> frozenset[str]:
            return service.starting_runs() | frozenset(health.checking)

        def box_id_of(ref: str) -> str | None:
            record = held.by_ref(ref)
            return record.box.id if record is not None else None

        sweeper = BoxSweeper(
            backend,
            claims,
            busy=busy,
            box_id_of=box_id_of,
            on_swept=service.forget_swept,
            interval_s=settings.sweep_interval_s,
            rows=sweep_rows,
            unwritten=service.unwritten,
            report_dead=watcher.reconcile,
        )
    return LocalBoxes(api, backend, service, watcher, health, sweeper)
