# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``OAF_*`` settings for ``oaf-runner``.

Most values have a working default. The secrets are read from files (ADR 0020 point 3: each
service receives only its own token). **Two settings have no default at all**:
``OAF_BIND_ADDRESS`` and ``OAF_EGRESS_PLATFORM_NETWORKS``, because every default for either is a
wildcard or a guess about somebody's network, and the runner refuses to start without them
(rulings RA2 and RA3). ``OAF_DATABASE_PASSWORD_FILE`` defaults to unset and fails where the
password is first needed, not at parse, as before.
"""

import ipaddress
import platform
import re
import socket
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from oaf_kernel.contracts.m10_runner import Limits
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

from oaf_runner.egress import address_check
from oaf_runner.egress.address_check import IPAddress, IPNetwork

IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface

# The only ranges a per-run box network may be cut from (RFC 1918).
RFC1918 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def check_box_user(value: str) -> str:
    """``value`` if it is a numeric ``uid:gid`` with neither part 0; otherwise ``ValueError``.

    Both parts, and both numeric. A bare uid leaves the group to the daemon, which gives a uid the
    image's ``/etc/passwd`` does not know **gid 0**; a name is resolved inside the image, where
    ``root`` or any name mapped to uid 0 is whatever the image says it is. Neither is "not root".
    """
    uid, sep, gid = value.partition(":")
    if value.strip().lower() == "root" or uid.strip().lower() == "root":
        raise ValueError("OAF_BOX_USER may not be root (rule 3)")
    if not sep or not uid.isdigit() or not gid.isdigit():
        raise ValueError("OAF_BOX_USER is a numeric uid:gid, such as 10001:10001")
    if int(uid) == 0 or int(gid) == 0:
        raise ValueError("OAF_BOX_USER may not be uid 0 or gid 0 (rule 3)")
    return value


# RA2's two fixed ranges: the compose networks and the per-run box pool. Start-up refuses a
# platform-networks setting that does not cover both, because the runner has no interface in the
# per-run pool when it starts, so nothing else would require that pool to be listed.
RA2_FIXED_NETWORKS = (
    ipaddress.IPv4Network("172.28.0.0/16"),
    ipaddress.IPv4Network("172.30.0.0/16"),
)


def _resolve_now(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return sorted({str(info[4][0]).partition("%")[0] for info in infos})


# A runner's id on the Docker daemon when ``OAF_RUNNER_ID`` is not set and no installation id is
# known (see ``Settings.runner_id``).
DEFAULT_RUNNER_ID = "local"
# The label compose puts on every container of a project (``OAF_BROKER_CONTAINER_LABELS`` has it).
COMPOSE_PROJECT_LABEL = "com.docker.compose.project"
_RUNNER_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"
# ``platform.machine()`` spellings of the two platform runner architectures (M10 section 2).
_ARCHITECTURES = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}


#: The runner's maintenance login (oaf-api#406; migration ``0004_maintenance_login``): A86-A88 and
#: the live-row check refuse every other session user. Not a setting: no other login can call them,
#: and ``oaf_maint``, whose password is stored nowhere (ADR 0010 point 7a), is no longer one.
MAINTENANCE_LOGIN = "oaf_runner_maintenance"


class SettingError(Exception):
    """A required setting is missing or unusable; the message names it and holds no secret."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OAF_")

    # "dev" allows a password typed into OAF_DATABASE_URL; anything else refuses one.
    env: str = "production"
    database_url: SecretStr | None = None
    database_host: str = "postgres"
    database_port: int = 5432
    database_name: str = "oaf"
    # ``oaf_worker`` is this service's login: rules.md gives it to oaf-orchestrator, oaf-triggers
    # and oaf-runner, and the compose generator emits it for ``runner``. Never ``oaf_app``, which
    # carries every grant the API holds (ruling of 2026-11-03).
    database_user: str = "oaf_worker"
    database_password_file: Path | None = None
    # This service's own token, for its calls to oaf-api's internal listener (M13's audit).
    service_token_file: Path | None = None
    # oaf-api's internal listener (ADR 0020 point 1): M13's audit, and M01, M03 and M04 for the
    # box operations and the broker.
    # Compose runs that listener as its own service, ``api-internal``, on port 9000.
    api_internal_url: str = "http://api-internal:9000"
    # The service port (the operator routes the gateway forwards) and the internal listener.
    port: int = Field(default=8002, ge=1, le=65535)
    internal_port: int = Field(default=9000, ge=1, le=65535)
    # Every listener binds to this one address (ruling RA3): the generator gives the runner a fixed
    # address on `internal`, and the `edge` attachment exists for outbound traffic only, so a
    # wildcard bind would put the runner's listeners in reach of `ui` on `edge`. Binding is the
    # control; the egress allowlist governs outbound and says nothing about inbound. No default,
    # because every default here is either a wildcard or a guess about somebody's network.
    bind_address: str = Field(min_length=1)
    # The installation's own networks (M10 section 2 step 1: the database, the internal listeners,
    # the per-run networks, the proxy's own addresses). Always refused, and no allowlist entry may
    # overlap one.
    #
    # No default, by ruling RA2: the runner refuses to start when this is unset. It used to default
    # to `["172.30.0.0/16"]`, the per-run subnet pool -- which omits the compose networks the runner
    # itself sits on, so a runner relying on the default treated its own platform address as
    # liftable by an allowlist entry. A default that provides a list nobody chose is how that stayed
    # invisible.
    egress_platform_networks: list[str] = Field(min_length=1)

    # ------------------------------------------------------------------ boxes (M10 section 2)
    #
    # The platform images a box may run (ADR 0021: platform images only, pinned by digest;
    # tenants bring none). **The default is empty, and an empty list admits nothing** --
    # ``start_box`` answers ``box.image_not_allowed`` for every image. A default naming an image
    # would be a default that lets a run start on something nobody chose, and the phase 1 runner
    # starts no boxes at all, so there is nothing for a non-empty default to buy.
    allowed_box_images: list[str] = Field(default_factory=list)
    # The pool the per-run networks are cut from, in ``box_subnet_prefix``-sized pieces (phase 2
    # Gaps G16: `172.30.0.0/16` in /28s, 4,096 networks). RA2 requires this range to be inside
    # ``egress_platform_networks``, which ``check_startup`` already refuses it for.
    box_subnet_pool: str = "172.30.0.0/16"
    box_subnet_prefix: int = Field(default=28, ge=8, le=30)
    # The Docker daemon. A path, never a TCP address by default: the socket is the one endpoint
    # that is already restricted to this host, and a default of `tcp://` would be an unauthenticated
    # root-equivalent API on a network.
    docker_host: str = "unix:///var/run/docker.sock"
    # The log bound stamped onto every container the runner creates, because the daemon writes a
    # container's log to the **host** -- outside the memory and tmpfs limits a box is given -- and
    # Docker's own default for ``json-file`` is unlimited. 10 MiB x 3 files is at most 30 MiB of
    # host disk per container, whatever the box writes to stdout.
    #
    # ``box_log_driver`` exists because ``max-size`` and ``max-file`` are a ``json-file``/``local``
    # vocabulary and naming a driver **replaces** the daemon's default rather than extending it. An
    # installation that ships container logs elsewhere names its driver here and, because that
    # driver reads a different vocabulary, gives ``box_log_options`` as well -- sending the two size
    # options to ``syslog`` or ``gelf`` makes the daemon refuse every container we create.
    box_log_driver: str = Field(default="json-file", min_length=1)
    box_log_max_size: str = Field(default="10m", min_length=1)
    box_log_max_file: int = Field(default=3, ge=1)
    #: The whole ``LogConfig.Config``, replacing the two size settings above. For a driver that does
    #: not speak their vocabulary this is the only way to configure it.
    box_log_options: dict[str, str] | None = None

    def box_log_config(self) -> dict[str, Any]:
        """The ``HostConfig.LogConfig`` every container is created with.

        ``box_log_options`` replaces the two size settings rather than joining them, because it is
        the whole ``Config`` and there is no sensible way to merge a mapping an operator wrote with
        two fields they did not mention.

        **So giving it means giving everything that driver needs, including the sizes.**
        ``json-file`` reads ``max-size`` and ``max-file`` alongside ``compress``, ``labels`` and
        ``tag``, so an operator reaching for this to add one of those must restate the sizes too.
        Leaving out ``max-size`` is refused below. Leaving out ``max-file`` is **not**: the daemon
        then keeps one file, which is still bounded, just smaller than the default of three here.
        """
        if self.box_log_options is not None:
            return {"Type": self.box_log_driver, "Config": dict(self.box_log_options)}
        return {
            "Type": self.box_log_driver,
            "Config": {
                "max-size": self.box_log_max_size,
                "max-file": str(self.box_log_max_file),
            },
        }

    @model_validator(mode="after")
    def _json_file_names_a_max_size(self) -> "Settings":
        """Refuse ``json-file`` with no ``max-size``. That one driver, and nothing more.

        ``json-file`` is singled out because its own default is **unlimited** and it is this
        installation's default driver, so naming it with no size bound configures exactly the defect
        these settings exist to fix. It is the only driver for which an absent size option is known
        to mean unbounded -- not the only one these settings can configure, since ``max-size`` and
        ``max-file`` are sent for whatever driver is named and ``local`` reads them too.

        **What this does not do, and the previous wording of this docstring claimed otherwise.** It
        is not a check that container logs are bounded. Other drivers are allowed through with no
        size option and some of them write to host disk -- ``journald`` keeps its journal under
        ``/var/log/journal``, bounded by ``journald.conf`` and not by anything here. Naming one of
        those is an operator telling us their logs are somebody else's problem, and this code has no
        way to verify that; it does not mean they are bounded. ``local`` happens to ship bounded at
        20m over 5 files, which is a fact about Docker's default and not something asserted here.

        Nor does it check the bound is *sane*, only that one was asked for. Any non-empty
        ``max-size`` passes. A value the daemon cannot parse is refused there, loudly; a value it
        can parse is honoured, so ``10g`` typed for ``10m`` gives a thirty-gigabyte bound and
        nothing anywhere objects. Re-implementing Docker's size grammar here would be a second
        parser to keep in step, so the syntax is left to the daemon -- but this guard is no defence
        against a bound that is simply too large.

        **It can only ever fire through ``box_log_options``.** When that is unset the config is
        built from ``box_log_max_size``, which carries ``min_length=1``, so the field validator
        refuses an empty one before this runs and ``max-size`` is always present. An earlier version
        of this branched its message on which of the two to blame; that second arm was unreachable,
        and the test written for it passed on pydantic's own field error rather than on this.
        """
        bounded = self.box_log_config()["Config"].get("max-size")
        if self.box_log_driver == "json-file" and not bounded:
            raise ValueError(
                "box_log_driver is json-file and box_log_options sets no max-size, whose daemon "
                "default is an unlimited log file on the host; put max-size in box_log_options. "
                "Setting box_log_max_size will not clear this: box_log_options replaces it"
            )
        return self

    # The broker's container, attached to each per-run network so the box has exactly one peer: a
    # container name or id. Under compose the name is the project's (``<project>-broker-1``), so a
    # literal ``broker`` names nothing on most installations; ``broker_container_labels`` is then
    # the way to find it, and wins when set.
    broker_container: str = "broker"
    # Labels that pick out the broker's container, every one required, such as
    # ``["com.docker.compose.project=oaf", "com.docker.compose.service=broker"]``. Resolved on each
    # start and teardown, so a recreated broker is found under its new id. Exactly one running
    # container must match; none or several refuses the start rather than attaching a guess.
    broker_container_labels: list[str] = Field(default_factory=list)
    # What the **box** is told: the broker and the API relay as seen from the per-run network
    # (ADR 0019; the relay is the box's only path to the public API). The host names here are the
    # broker's network aliases on every per-run network, so they resolve inside the box and
    # nowhere else.
    box_broker_url: str = "http://broker:8080"
    box_api_url: str = "http://broker:8081"
    # The broker's control listener, which the **runner** calls to open, drain and close a run
    # (``oaf_runner.broker.control``). On the broker's platform address, never a per-run network.
    broker_control_url: str = "http://broker:8090"
    # M9's internal listener in oaf-orchestrator, for ``report_box_state`` and
    # ``claim_is_current``, and the broker's ``ask_host`` and ``report_host_refused``.
    orchestrator_internal_url: str = "http://orchestrator:9000"
    # M18's content routes (``uploadFileContent``, ``downloadFileContent``) as the **runner**
    # reaches them, for the workspace snapshot's upload and restore (oaf-kernel#181): oaf-api's own
    # service port on the platform network. M18 writes its public origin into a link, which this
    # process may not be able to reach; the runner keeps only the link's path and query and sends
    # it here. An origin: no path, query or user (``oaf_runner.files.content_origin``).
    files_content_url: str = "http://api:8000"

    # ------------------------------------------------------------------ the broker process
    #
    # Read only by ``oaf-runner-broker``. The broker answers boxes on ``broker_port`` and
    # ``relay_port`` at its own address on each per-run network, opened when the runner opens the
    # run and closed when it closes it, so neither port is ever bound on a platform network. The
    # control listener is the one listener on ``bind_address``.
    broker_port: int = Field(default=8080, ge=1, le=65535)
    relay_port: int = Field(default=8081, ge=1, le=65535)
    broker_control_port: int = Field(default=8090, ge=1, le=65535)
    # oaf-runner#74: where the broker keeps its spend journal (``broker.journal``): a limited run's
    # reservations, written before each call is forwarded so a restart cannot forget them. The
    # image creates it for the ``oaf`` user; mount a volume here for it to outlive the container.
    # Unwritable, every model call of a run with a ``max_spend`` is refused; other runs are not.
    broker_state_dir: str = "/var/lib/oaf-broker"
    # The public API the relay forwards ``/v1/...`` to (contract M10 section 3, P2-G4). Fixed at
    # start, never taken from a request.
    public_api_url: str = "http://api:8000"
    # Where ``public_api_url`` may resolve to: every address it resolves to must lie inside one of
    # these. The relay's one destination is a platform service, so the tenant egress check, which
    # refuses every platform address, is not its check (G13); this list is. No default: the
    # relay's path into the platform is an operator's statement, not a guess.
    relay_gateway_networks: list[str] = Field(default_factory=list)
    # The box's user, as Docker's ``User``. Not root, and named rather than left to the image:
    # an image whose ``USER`` is root would otherwise run as root (rule 3). Enforced by
    # :func:`check_box_user`, not only by the default.
    box_user: str = "10001:10001"
    # Every box's process cap. Not in ``Limits`` (the contract has no pids field), so it is the
    # installation's own bound rather than a per-run one.
    box_pids_limit: int = Field(default=256, ge=1)
    # P3-2e: the tmpfs a box that mounts packages gets at ``/tmp/oaf/venvs`` for the minimal
    # engine's per-package venvs, in MiB, charged to the box's memory and only used as filled.
    box_venv_mb: int = Field(default=512, ge=16, le=8192)
    # The installation maximums (phase 2 Gaps G11: 4 / 8,192 / 20,480 / 7 days). A spec above one
    # is **refused** with ``box.limit_above_maximum``, never clamped: a box quietly given less than
    # it asked for fails later for a reason nobody told it.
    box_max_cpu: float = Field(default=4, gt=0)
    box_max_memory_mb: int = Field(default=8192, gt=0)
    box_max_disk_mb: int = Field(default=20480, gt=0)
    box_max_run_time_s: int = Field(default=7 * 24 * 3600, gt=0)
    # S10-3: the largest ``/w`` workspace a box may ask for. A tmpfs is charged to the box's
    # memory on Docker, so this sits well inside the memory maximum.
    box_max_workspace_mb: int = Field(default=2048, gt=0)
    # ------------------------------------------------------------------ health and the sweeper
    #
    # The runner check's test box image: it needs ``sh`` and ``nc`` and nothing else, and it is
    # pinned by digest like every platform image (rule 3). The daemon does not pull on create, so
    # an operator pulls it once; until then the check answers ``box_image_missing``.
    runner_check_image: str = Field(
        default="busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
        min_length=1,
    )
    # The workspace snapshot's capture container (oaf-runner#67): a fixed image of the
    # installation's, pinned by digest like the runner check's, with ``tar`` in it. Never a box's
    # image: the capture reads a frozen workspace, and runs nothing the tenant chose.
    # How long a box start may spend pulling an admitted image the host does not hold (a pruned
    # cache, or a restore onto a new host), by its digest. Below the orchestrator's 600 s start
    # deadline, so a pull that cannot finish fails with its own reason (``image_unavailable``).
    box_image_pull_timeout_s: float = Field(default=300.0, gt=0, le=550)
    snapshot_capture_image: str = Field(
        default="busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
        min_length=1,
    )
    # The host ports the runner check probes at the host's address on the runner's default route.
    # A port with nothing listening refuses, which a TCP probe cannot tell from no route, so these
    # are ports the host does listen on (``22``: an SSH server).
    runner_check_host_ports: list[int] = Field(default_factory=lambda: [22], min_length=1)
    # How many boxes this host is reported to hold at once (``capacity().capacity``): the bound
    # measured by ``measurements/network_per_run.py`` (see ``measurements/results/``), never more
    # than the subnet pool has networks.
    box_capacity: int = Field(default=200, ge=1)
    # This runner's identity on the daemon: a label on every box and network it makes, and what
    # its sweeper selects by, so it never removes another runner's objects on a shared daemon.
    # Stable across restarts (the reconciliation finds its own boxes by it). **Runners of one
    # installation sharing a Docker daemon must each set their own OAF_RUNNER_ID**. Unset, it is
    # derived from the installation id when there is one (so a runner of an older release, which
    # selects ``local``, does not take this one's objects for its own), else ``local``; a runner on
    # ``local`` says so in its log at startup.
    runner_id: str = Field(default=DEFAULT_RUNNER_ID, pattern=_RUNNER_ID_PATTERN)
    # This installation's id on the daemon (``LABEL_INSTALL``): what proves an object is this
    # installation's, since installations sharing a daemon cannot be told apart by runner id.
    # Unset, it is the compose project named in ``OAF_BROKER_CONTAINER_LABELS`` -- unique on a
    # daemon, and stable across restarts. With neither, the sweeper does not run (see
    # ``install_id``).
    installation_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    # Seconds between sweeper passes (the plan's value).
    sweep_interval_s: float = Field(default=10.0, gt=0)
    # The maintenance login's password file (``oaf_runner_maintenance``, ruling R6; bootstrap writes
    # it as ``oaf_runner_maintenance.password``, oaf-api#406), for M10's own definers A86-A88 and
    # the live-row check: the sweeper's row pass (``stopping`` rows) and the tenancy consumer.
    # Same host, port and database as ``OAF_DATABASE_*``. Unset, neither runs: the daemon-keyed
    # sweeper still removes stale-claim boxes, and nothing else is given this login.
    maintenance_password_file: Path | None = None

    @field_validator("runner_check_host_ports")
    @classmethod
    def _host_ports(cls, values: list[int]) -> list[int]:
        if any(not 1 <= port <= 65535 for port in values):
            raise ValueError("OAF_RUNNER_CHECK_HOST_PORTS holds ports 1-65535")
        return values

    @model_validator(mode="after")
    def _runner_id_from_installation(self) -> "Settings":
        if "runner_id" in self.model_fields_set:
            return self
        install = self.install_id()
        if install is not None:
            derived = re.sub(r"[^a-z0-9-]", "-", install.lower()).strip("-")[:63].rstrip("-")
            if re.fullmatch(_RUNNER_ID_PATTERN, derived):
                self.runner_id = derived
        return self

    def install_id(self) -> str | None:
        """This installation's id on the daemon: ``OAF_INSTALLATION_ID``, else the compose project
        in ``OAF_BROKER_CONTAINER_LABELS``, else ``None`` (and then no sweeper)."""
        if self.installation_id:
            return self.installation_id
        for label in self.broker_container_labels:
            key, _, value = label.partition("=")
            if key == COMPOSE_PROJECT_LABEL and value:
                return value
        return None

    def startup_warnings(self) -> list[str]:
        """Settings that start but deserve an operator's attention, as log lines."""
        warnings: list[str] = []
        if self.runner_id == DEFAULT_RUNNER_ID:
            warnings.append(
                f"OAF_RUNNER_ID is the default {DEFAULT_RUNNER_ID!r}: runners sharing a Docker "
                "daemon must each set their own, or each one's sweeper removes the other's boxes"
            )
        if self.install_id() is None:
            warnings.append(
                "no installation id (OAF_INSTALLATION_ID, or a com.docker.compose.project entry "
                "in OAF_BROKER_CONTAINER_LABELS): the box sweeper is off, because nothing proves "
                "which boxes on the daemon are this installation's"
            )
        return warnings

    def box_capacity_bound(self) -> int:
        """``box_capacity``, clamped to the number of networks the subnet pool can hold."""
        pool = ipaddress.ip_network(self.box_subnet_pool, strict=True)
        return min(self.box_capacity, int(2 ** (self.box_subnet_prefix - pool.prefixlen)))

    @field_validator("box_user")
    @classmethod
    def _box_user(cls, value: str) -> str:
        return check_box_user(value)

    @field_validator("box_subnet_pool")
    @classmethod
    def _subnet_pool(cls, value: str) -> str:
        pool = ipaddress.ip_network(value, strict=True)  # ValueError names the setting
        if not isinstance(pool, ipaddress.IPv4Network):
            raise ValueError("OAF_BOX_SUBNET_POOL is an IPv4 range")
        if not any(pool.subnet_of(r) for r in RFC1918):
            # ``is_private`` is not this test: it is true for TEST-NET-3 (``203.0.113.0/24``),
            # for ``100.64.0.0/10`` and for several other special-purpose ranges, none of which
            # anybody may cut a box network from. Measured: ``203.0.113.0/24`` passed an
            # ``is_private`` check here.
            raise ValueError(
                "OAF_BOX_SUBNET_POOL lies inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16: a "
                "per-run network cut from anywhere else gives every box an address somebody else "
                "owns"
            )
        return value

    @model_validator(mode="after")
    def _pool_holds_a_network(self) -> "Settings":
        pool = ipaddress.ip_network(self.box_subnet_pool, strict=True)
        if self.box_subnet_prefix < pool.prefixlen:
            raise ValueError(
                f"OAF_BOX_SUBNET_PREFIX /{self.box_subnet_prefix} is wider than "
                f"OAF_BOX_SUBNET_POOL {self.box_subnet_pool}, so the pool holds no network"
            )
        return self

    def box_maximum_limits(self) -> "Limits":
        """The installation maximum, as the contract's :class:`Limits`."""
        return Limits(
            cpu=self.box_max_cpu,
            memory_mb=self.box_max_memory_mb,
            disk_mb=self.box_max_disk_mb,
            run_time_s=self.box_max_run_time_s,
            workspace_mb=self.box_max_workspace_mb,
        )

    @field_validator("egress_platform_networks", "relay_gateway_networks")
    @classmethod
    def _networks(cls, values: list[str]) -> list[str]:
        for value in values:
            ipaddress.ip_network(value, strict=True)  # ValueError names the setting
        return values

    @field_validator("broker_container_labels")
    @classmethod
    def _labels(cls, values: list[str]) -> list[str]:
        for value in values:
            key, sep, _ = value.partition("=")
            if not sep or not key:
                raise ValueError("OAF_BROKER_CONTAINER_LABELS entries are key=value")
        return values

    def gateway_networks(self) -> list[IPNetwork]:
        """``relay_gateway_networks`` parsed; ``SettingError`` when it is empty.

        Asked for only by the broker process, which cannot relay without it.
        """
        if not self.relay_gateway_networks:
            raise SettingError(
                "set OAF_RELAY_GATEWAY_NETWORKS: the networks OAF_PUBLIC_API_URL may resolve to"
            )
        return [ipaddress.ip_network(v, strict=True) for v in self.relay_gateway_networks]

    def box_network_aliases(self) -> list[str]:
        """The broker's aliases on a per-run network: the host names the box is told to call.

        An IP literal is no alias, so it adds nothing; a box told an address rather than a name
        reaches the broker only if that address is the broker's on its network.
        """
        aliases: list[str] = []
        for url in (self.box_broker_url, self.box_api_url):
            host = urlsplit(url).hostname or ""
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            if host and host not in aliases:
                aliases.append(host)
        return aliases

    @field_validator("bind_address")
    @classmethod
    def _bind_address(cls, value: str) -> str:
        address = ipaddress.ip_address(value)  # ValueError names the setting
        # `0.0.0.0` and `::` are perfectly valid addresses and bind every interface, so a check
        # that only parses accepts the one value this setting exists to prevent. `::ffff:0.0.0.0`
        # is the same thing in IPv6 clothing: `is_unspecified` is False for it, and an AF_INET6
        # socket bound to it with V6ONLY off (Linux's default, and uvicorn does not change it)
        # accepts on every IPv4 address.
        mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
        if address.is_unspecified or (mapped is not None and mapped.is_unspecified):
            raise ValueError(
                f"{value} is the unspecified address, which binds every interface; name the one "
                "address this runner should answer on (ruling RA3)"
            )
        return value

    def platform_networks(self) -> list[IPNetwork]:
        """The configured networks plus every address this service's own peers resolve to.

        The database and oaf-api's internal listener are platform-internal (M10 section 2 step
        1) whatever ``OAF_EGRESS_PLATFORM_NETWORKS`` says, so their addresses are added as
        single-address networks: always refused, and no allowlist entry may overlap one. A name
        that does not resolve at start adds nothing; the configured networks still apply.
        """
        networks = [ipaddress.ip_network(v, strict=True) for v in self.egress_platform_networks]
        for host in self._peer_hosts():
            for address in _resolve_now(host):
                network = ipaddress.ip_network(address)
                if not any(network.subnet_of(n) for n in networks if n.version == network.version):  # type: ignore[arg-type]
                    networks.append(network)
        return networks

    def check_startup(self, interfaces: Sequence[IPInterface] | None = None) -> None:
        """Refuse to start unless the platform networks cover what the address check could lift.

        Ruling RA2, in the form adopted on oaf-runner#23 and round 1 of its review. Four refusals:

        1. ``egress_platform_networks`` must cover both of RA2's fixed ranges
           (:data:`RA2_FIXED_NETWORKS`).
        2. Every address of this process's own interfaces that the address check would not
           already refuse by class must lie inside it. RA2's literal "every address of its own
           interfaces" can never pass -- loopback and link-local are on every host.
        3. So must the **whole connected subnet** of each such interface, not only this host's
           address in it: every peer on a compose network is a platform address, and covering
           ``172.28.0.10/32`` alone would leave the rest of ``172.28.0.0/16`` liftable.
        4. ``bind_address`` must be one of those own addresses, so a typo is refused here with
           exit 78 and a reason, not by uvicorn's bind failing.

        The class exemption is read from ``address_check.ALWAYS_REFUSED`` at call time, through
        the module, so it is the list the address check consults and not a copy bound at import.
        A test removes a class from it and asserts this check then requires that address.

        **This is a start-up snapshot.** An interface attached after start (``docker network
        connect``) is not checked until the next start.

        Unset, empty and malformed are refused by the field itself (no default, ``min_length=1``,
        and the validator parses every entry), so they never reach here.
        """
        covered = [ipaddress.ip_network(v, strict=True) for v in self.egress_platform_networks]
        covered_v4 = [n for n in covered if isinstance(n, ipaddress.IPv4Network)]
        fixed_pool = list(ipaddress.collapse_addresses(covered_v4))
        missing = [
            str(r) for r in RA2_FIXED_NETWORKS if not any(r.subnet_of(n) for n in fixed_pool)
        ]
        if missing:
            raise SettingError(
                f"OAF_EGRESS_PLATFORM_NETWORKS does not cover RA2's fixed range(s) "
                f"{', '.join(missing)}; an address there stays liftable by an allowlist entry, "
                f"which is an egress path to the platform or a run's box (ruling RA2)"
            )
        mine = own_addresses() if interfaces is None else list(interfaces)
        if not mine:
            raise SettingError(
                "no own addresses to check against OAF_EGRESS_PLATFORM_NETWORKS; an empty set "
                "would make this check pass without checking anything"
            )
        # Read through the module, not `from ... import ALWAYS_REFUSED`. A module-level
        # `from X import NAME` binds the object once into this namespace, which is a second copy
        # in every sense that matters: it keeps the old tuple when the real list changes, so the
        # two halves would agree today and drift silently. The ruling's own condition. The test
        # that removes a class from it is what demonstrates the wiring, and it failed against
        # the imported form.
        refused_by_class = address_check.ALWAYS_REFUSED

        def within(address: IPAddress, networks: Sequence[IPNetwork]) -> bool:
            """Whether any reading of ``address`` lies in ``networks``.

            Every reading, through the same ``effective_address`` the check uses, against the same
            lists ``classify`` consults first. Comparing only the raw form made start-up refuse
            ``["10.1.2.0/24"]`` for an own ``::ffff:10.1.2.3``, a configuration under which the
            egress check does refuse that address. The property test compares this with
            ``classify`` for one address in several configurations; it is not a proof for all.
            """
            for reading in address_check.effective_address(address):
                for network in networks:
                    if reading.version == network.version and reading in network:
                        return True
            return False

        required = [i for i in mine if not within(i.ip, refused_by_class)]
        uncovered = [i.ip for i in required if not within(i.ip, covered)]
        if uncovered:
            named = ", ".join(str(a) for a in uncovered)
            raise SettingError(
                f"OAF_EGRESS_PLATFORM_NETWORKS does not cover this host's own address(es) "
                f"{named}; an own address outside it stays liftable by an allowlist entry, which "
                f"is an egress path to the platform (ruling RA2)"
            )

        def subnet_covered(network: IPNetwork) -> bool:
            if network.num_addresses == 1:
                return True  # the address itself, already required above
            pool: list[IPNetwork] = [*covered, *refused_by_class]
            if isinstance(network, ipaddress.IPv4Network):
                v4 = [n for n in pool if isinstance(n, ipaddress.IPv4Network)]
                return any(network.subnet_of(n) for n in ipaddress.collapse_addresses(v4))
            v6 = [n for n in pool if isinstance(n, ipaddress.IPv6Network)]
            return any(network.subnet_of(n) for n in ipaddress.collapse_addresses(v6))

        partial = [str(i.network) for i in required if not subnet_covered(i.network)]
        if partial:
            named = ", ".join(dict.fromkeys(partial))
            raise SettingError(
                f"OAF_EGRESS_PLATFORM_NETWORKS covers this host's address but not the whole "
                f"connected subnet {named}; every other host on it is a platform address and "
                f"stays liftable by an allowlist entry (ruling RA2)"
            )

        bind = ipaddress.ip_address(self.bind_address)
        if bind not in {i.ip for i in mine}:
            raise SettingError(
                f"OAF_BIND_ADDRESS {bind} is not an address of this host's own interfaces, so "
                f"no listener could bind it (ruling RA3)"
            )

    def _peer_hosts(self) -> list[str]:
        hosts = [urlsplit(self.api_internal_url).hostname or ""]
        if self.database_url is not None:
            try:
                hosts.append(make_url(self.database_url.get_secret_value()).host or "")
            except Exception:
                pass
        else:
            hosts.append(self.database_host)
        return [h for h in hosts if h]

    def maintenance_conninfo_url(self) -> str | None:
        """The maintenance login's (``oaf_runner_maintenance``) database URL, or None when no
        password file is set."""
        if self.maintenance_password_file is None:
            return None
        try:
            password = self.maintenance_password_file.read_text().strip()
        except OSError:
            raise SettingError("OAF_MAINTENANCE_PASSWORD_FILE cannot be read") from None
        if self.database_url is not None:
            try:
                url = make_url(self.database_url.get_secret_value())
            except Exception:
                raise SettingError("OAF_DATABASE_URL is not a database URL") from None
            return url.set(username=MAINTENANCE_LOGIN, password=password).render_as_string(
                hide_password=False
            )
        return URL.create(
            "postgresql+psycopg",
            username=MAINTENANCE_LOGIN,
            password=password,
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
        ).render_as_string(hide_password=False)

    def runner_labels(self) -> frozenset[str]:
        """The platform runner's labels (M10 section 2, ``check_runner_labels``): ``linux``,
        ``docker`` and this host's architecture, ``x64`` or ``arm64``. An architecture outside the
        two adds no third label, so a profile asking for either is reported unserved."""
        labels = {"linux", "docker"}
        arch = _ARCHITECTURES.get(platform.machine().lower())
        if arch is not None:
            labels.add(arch)
        return frozenset(labels)

    def service_token(self) -> SecretStr | None:
        if self.service_token_file is None:
            return None
        return SecretStr(self.service_token_file.read_text().strip())

    def database_conninfo_url(self) -> str:
        """The database URL for this process's login, or ``SettingError``.

        Either ``OAF_DATABASE_PASSWORD_FILE`` (with host, port, name and user, or completing an
        ``OAF_DATABASE_URL`` that carries no password), or ``OAF_DATABASE_URL`` alone; a password
        inside the URL is accepted only with ``OAF_ENV=dev``.
        """
        if self.database_url is not None:
            try:
                url = make_url(self.database_url.get_secret_value())
            except Exception:
                raise SettingError("OAF_DATABASE_URL is not a database URL") from None
            if url.password and self.env != "dev":
                raise SettingError(
                    "OAF_DATABASE_URL carries a password; use OAF_DATABASE_PASSWORD_FILE"
                )
            if self.database_password_file is not None:
                url = url.set(password=self._password())
            return url.render_as_string(hide_password=False)
        if self.database_password_file is None:
            raise SettingError("set OAF_DATABASE_PASSWORD_FILE or OAF_DATABASE_URL")
        return URL.create(
            "postgresql+psycopg",
            username=self.database_user,
            password=self._password(),
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
        ).render_as_string(hide_password=False)

    def _password(self) -> str:
        assert self.database_password_file is not None
        try:
            return self.database_password_file.read_text().strip()
        except OSError:
            raise SettingError("OAF_DATABASE_PASSWORD_FILE cannot be read") from None


_LEAF = re.compile(r"\|--\s+(\d+\.\d+\.\d+\.\d+)\s*$")
_LINK_ROUTE = re.compile(r"^\s+/(\d+)\s+link\s+UNICAST\b")


def own_addresses(
    fib_trie: Path = Path("/proc/net/fib_trie"), if_inet6: Path = Path("/proc/net/if_inet6")
) -> list[IPInterface]:
    """Every address the kernel reports on this process's own interfaces, with its subnet.

    Each IPv4 address carries the longest connected (``link UNICAST``) prefix in ``fib_trie``
    that contains it, or ``/32`` when there is none; each IPv6 address carries the prefix length
    ``if_inet6`` records for it.

    From ``/proc`` and not from the resolver. ``socket.getaddrinfo(socket.gethostname())`` -- the
    idiom :meth:`Settings.platform_networks` uses for *peers* -- cannot answer this: measured, it
    raises ``gaierror`` in a container with no network, and on a host with twelve addresses it
    returned two. The runtime image carries no ``iproute2``, so there is no ``ip addr`` either.

    An own address this misses is an own address nobody requires to be covered, which leaves it
    liftable by an allowlist entry -- so under-reading fails in the unsafe direction. **What can be
    detected as partial is refused**: the IPv4 table must parse and yield at least the loopback
    address every Linux host has, and the IPv6 table must yield at least one address **if the file
    exists at all**. Only a genuinely absent ``if_inet6`` -- IPv6 disabled in the kernel -- may
    contribute nothing. A truncation that keeps those, such as a ``fib_trie`` that lost leaves
    after ``127.0.0.1``, cannot be told from a complete table and is not detected.
    """
    found: list[IPAddress] = []
    connected: list[ipaddress.IPv4Network] = []
    try:
        lines = fib_trie.read_text().splitlines()
    except OSError as exc:
        raise SettingError(
            f"cannot read {fib_trie}, so this host's own addresses are unknown"
        ) from exc
    leaf: str | None = None
    for index, line in enumerate(lines):
        if "+--" in line:
            leaf = None  # an inner node: the next prefix lines belong to no leaf until `|--`
        elif (leaf_match := _LEAF.search(line)) is not None:
            leaf = leaf_match.group(1)
        elif (route := _LINK_ROUTE.match(line)) is not None:
            if leaf is None:
                raise SettingError(
                    f"{fib_trie} line {index + 1} records a connected route in a layout this "
                    f"cannot read; refusing rather than guessing its network"
                )
            network = ipaddress.IPv4Network(f"{leaf}/{route.group(1)}", strict=False)
            if network not in connected:
                connected.append(network)
        if "host LOCAL" not in line:
            continue
        match = re.search(r"\|--\s+(\d+\.\d+\.\d+\.\d+)", lines[index - 1]) if index else None
        if match is None:
            # The address sits on the line immediately above its `host LOCAL` record. Searching
            # further back would let an unrelated address be credited to this record, so an
            # unrecognised layout is a refusal rather than a guess.
            raise SettingError(
                f"{fib_trie} line {index + 1} records a local address in a layout this cannot "
                f"read; refusing rather than guessing which address it belongs to"
            )
        address = ipaddress.ip_address(match.group(1))
        if address not in found:
            found.append(address)
    if not any(a.version == 4 and a.is_loopback for a in found):
        raise SettingError(
            f"{fib_trie} yielded no loopback address, so it was empty, truncated or in an "
            f"unexpected format; refusing rather than treating an unread table as covered"
        )

    interfaces: list[IPInterface] = []
    for address in found:
        containing = [n for n in connected if address in n]
        prefix = max((n.prefixlen for n in containing), default=32)
        interfaces.append(ipaddress.IPv4Interface(f"{address}/{prefix}"))
    try:
        inet6 = if_inet6.read_text().splitlines()
    except FileNotFoundError:
        return interfaces  # IPv6 is off in this kernel: nothing to read, and nothing missed
    except OSError as exc:
        raise SettingError(
            f"cannot read {if_inet6}, so this host's IPv6 addresses are unknown"
        ) from exc
    for line in inet6:
        fields = line.split()
        if not fields:
            continue
        try:
            address = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
            interface = ipaddress.IPv6Interface((address, int(fields[2], 16)))
        except (ValueError, IndexError) as exc:
            raise SettingError(f"cannot read an address from {if_inet6}: {line!r}") from exc
        if interface not in interfaces:
            interfaces.append(interface)
    if not any(i.version == 6 for i in interfaces):
        raise SettingError(
            f"{if_inet6} exists but yielded no address, so it was empty or truncated; refusing "
            f"rather than treating this host's IPv6 addresses as unknown"
        )
    return interfaces
