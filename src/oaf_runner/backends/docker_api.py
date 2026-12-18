# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A small async client for the part of the Docker Engine API the Docker backend uses.

Why this and not a library: the backend needs eleven calls, three of them streaming or
tar-shaped, and every one of them has to be **asserted by payload** -- the hardening in rule 3 is
a set of fields in one ``POST /containers/create`` body, and a test that cannot read that body
cannot tell a dropped capability from a forgotten one. ``httpx`` is already a dependency and its
``MockTransport`` lets a test answer the daemon, so the whole backend is exercisable without a
Docker host. The alternative, ``docker``/``docker-py``, is synchronous and would have to be driven
through a thread pool and mocked at the method level, which is mocking the thing under test.

The socket is spoken to over HTTP (``http+unix``): ``httpx.AsyncHTTPTransport(uds=...)`` carries
the path, and the URL's authority is a placeholder the daemon ignores.

Errors are the daemon's, by status: :class:`NotFound` (404), :class:`Conflict` (409, which is also
"already exists" and an overlapping subnet) and :class:`DockerError` for the rest. **No response
body is logged or carried into a client-visible error** (rule 7): ``DockerError`` keeps the status
and the operation, and its message names neither the body nor the image.
"""

import asyncio
import contextlib
import json
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

import httpx

__all__ = [
    "API_VERSION",
    "DEFAULT_LOG_CONFIG",
    "SUBNET_TAKEN",
    "Conflict",
    "DockerApi",
    "DockerError",
    "ImageUnavailable",
    "NotFound",
    "transport_for",
]

# Pinned, so the daemon never answers a different shape than the one these calls were written
# against. 1.44 is Docker 25: the daemon serves any version from its minimum up to its own, and
# Docker 29 refuses anything older than 1.44 ("client version 1.43 is too old"), which failed every
# call on a Docker 29 host. None of these calls uses a field whose meaning changed in 1.44.
API_VERSION = "v1.44"

# The daemon takes as long as it takes to pull nothing and start one container; a create that
# hangs forever would wedge a start_box with no way out (bound every wait).
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=5.0)

# The log bound a client is built with when its caller names none -- which is every container that
# client then creates. A client built with an explicitly unbounded ``log_config`` sends that
# instead: this constant is a safe DEFAULT and not a guarantee about arbitrary clients. Nothing
# here or in ``settings`` guarantees a bound for every driver, and the validator there is narrower
# than that: it refuses only ``json-file`` with no ``max-size``. See its docstring for the limit.
# A client-wide bound, in the same
# sense as ``DEFAULT_TIMEOUT`` above, and applied by :meth:`DockerApi.create_container` rather than
# written into any one create body -- there are four body builders already (the box, the workspace
# capture, and the workflow code and executor containers) and a fifth would not be covered by a
# per-builder change.
#
# Why it is needed at all, given how much of the box is already bounded: the daemon's log file is
# **not** inside the container's filesystem. It is written to the host, under
# ``/var/lib/docker/containers/<id>/``, so neither ``Memory`` nor the ``/tmp`` tmpfs sized from
# ``spec.limits.disk_mb`` reaches it. Without this, a box writing to stdout in a loop fills the
# host's disk and takes the runner and every other box on it down, having broken no limit we set.
#
# ``Type`` has to be named, because the size options are a ``json-file``/``local`` vocabulary and
# the daemon refuses them against a driver that does not read them. So this **replaces** an
# operator's own default log driver rather than extending it, and that is why it is reachable from
# settings (``box_log_driver``) instead of being a constant: an installation shipping logs
# elsewhere states its own driver and its own bound. The default is the bounded one.
DEFAULT_LOG_CONFIG: Mapping[str, Any] = {
    "Type": "json-file",
    # 10 MiB per file, three files: at most 30 MiB of host disk per container, whatever the box
    # writes. Numbers we commit to here, not a reading of any daemon default -- Docker's own
    # default for ``json-file`` is unlimited, which is the thing being fixed.
    "Config": {"max-size": "10m", "max-file": "3"},
}


# The statuses that mean "that subnet is not available": 409 for a name already in use, and 403,
# which is what the daemon answers for "Pool overlaps with other one on this address space".
SUBNET_TAKEN = frozenset({403, 409})


class DockerError(Exception):
    """The daemon refused or failed. Carries the operation and the status, never a body."""

    def __init__(self, operation: str, status: int) -> None:
        super().__init__(f"docker {operation} answered {status}")
        self.operation = operation
        self.status = status


class NotFound(DockerError):
    """404: the container, network or image is not there."""


class Conflict(DockerError):
    """409: it already exists, is in use, or its subnet overlaps another network."""


class ImageUnavailable(Exception):
    """The admitted image is not on this host and could not be pulled."""

    def __init__(self, image: str) -> None:
        super().__init__(f"image {image} is not on this host and could not be pulled")
        self.image = image


def transport_for(docker_host: str) -> httpx.AsyncBaseTransport:
    """The transport for ``OAF_DOCKER_HOST``: a unix socket, or http/https to a daemon."""
    parts = urlsplit(docker_host)
    if parts.scheme in ("unix", "http+unix"):
        # urlsplit puts an absolute path in `path` and leaves `netloc` empty for `unix:///run/x`.
        return httpx.AsyncHTTPTransport(uds=parts.path or parts.netloc)
    if parts.scheme in ("tcp", "http", "https"):
        return httpx.AsyncHTTPTransport()
    raise ValueError(f"OAF_DOCKER_HOST scheme {parts.scheme!r} is not unix, tcp, http or https")


# An exec started with its stdin attached (``exec_stdin``): the daemon upgrades the connection and
# the stream carries stdin one way and the output back. ``Hijack`` is ``(path under the API
# version, the start request's JSON body, the bytes for stdin)``; it sends stdin, closes the write
# side so the command sees end of file, and reads the output to its end.
Hijack = Callable[[str, bytes, bytes], Awaitable[None]]
# The longest a stdin exec may take: a fixed allowance plus a second per MiB written.
_STDIN_BASE_S = 30.0
_MIB = 1024 * 1024


def socket_hijack(docker_host: str, *, ssl_context: ssl.SSLContext | None = None) -> Hijack:
    """The upgraded ``POST /exec/{id}/start`` over a raw connection to ``OAF_DOCKER_HOST``.

    httpx has no connection upgrade, and a start with stdin attached needs one: the daemon answers
    ``101 UPGRADED`` and the socket becomes the exec's stdin and output. The request is written by
    hand, carries no body but the start options, and nothing of the stdin is logged.

    **No end of file is relied on** (review round 2): a TLS stream cannot half-close, so the
    command reads an exact byte count (``oaf_runner.backends.docker``'s writers) and ends on its
    own; the daemon then closes the stream. A half-close is still sent where the transport has
    one. ``ssl_context`` is a test's seam for its own authority; production verifies normally."""
    parts = urlsplit(docker_host)

    async def hijack(path: str, body: bytes, stdin: bytes) -> None:
        if parts.scheme in ("unix", "http+unix"):
            reader, writer = await asyncio.open_unix_connection(parts.path or parts.netloc)
            host = "docker"
        elif parts.scheme in ("tcp", "http", "https"):
            port = parts.port or (443 if parts.scheme == "https" else 2375)
            context = None
            if parts.scheme == "https":
                context = ssl_context if ssl_context is not None else ssl.create_default_context()
            reader, writer = await asyncio.open_connection(parts.hostname, port, ssl=context)
            host = parts.netloc
        else:
            raise ValueError("OAF_DOCKER_HOST scheme is not unix, tcp, http or https")
        try:
            head = (
                f"POST /{API_VERSION}{path} HTTP/1.1\r\nHost: {host}\r\n"
                "Content-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n"
                f"Content-Length: {len(body)}\r\n\r\n"
            ).encode("ascii")
            writer.write(head + body)
            await writer.drain()
            answer = await reader.readuntil(b"\r\n\r\n")
            status = int(answer.split(b" ", 2)[1])
            if status != 101:
                raise DockerError("start_exec_stdin", status)
            writer.write(stdin)
            await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
            # The command's output, discarded unread, until the daemon closes the stream. An
            # unclean close (a TLS stream ended without its close notice) ends it the same way:
            # the exit code is the daemon's record, read next, never the stream's.
            with contextlib.suppress(OSError):
                while await reader.read(65536):
                    pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    return hijack


def _base_url(docker_host: str) -> str:
    parts = urlsplit(docker_host)
    if parts.scheme in ("unix", "http+unix"):
        # The authority is ignored on a unix socket but httpx requires one.
        return f"http://docker/{API_VERSION}"
    scheme = "https" if parts.scheme == "https" else "http"
    return f"{scheme}://{parts.netloc}/{API_VERSION}"


class DockerApi:
    """The Docker Engine calls the box backend makes, and nothing else."""

    def __init__(
        self,
        docker_host: str = "unix:///var/run/docker.sock",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: httpx.Timeout = DEFAULT_TIMEOUT,
        hijack: Hijack | None = None,
        stdin_timeout_s: float = _STDIN_BASE_S,
        log_config: Mapping[str, Any] = DEFAULT_LOG_CONFIG,
    ) -> None:
        self._stdin_timeout_s = stdin_timeout_s
        # Stamped onto every create body; see ``DEFAULT_LOG_CONFIG``. The default is the bounded
        # value rather than the daemon's behaviour, so a caller that says nothing is bounded.
        self._log_config = dict(log_config)
        # A transport that brings its own upgraded start (the test daemon's) is used for stdin too.
        self._hijack: Hijack = (
            hijack or getattr(transport, "hijack", None) or socket_hijack(docker_host)
        )
        self._client = httpx.AsyncClient(
            base_url=_base_url(docker_host),
            transport=transport if transport is not None else transport_for(docker_host),
            timeout=timeout,
        )

    async def __aenter__(self) -> "DockerApi":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- the one place a status becomes an exception ------------------------------------------

    @staticmethod
    def _checked(operation: str, response: httpx.Response) -> httpx.Response:
        if response.status_code < 400:
            return response
        if response.status_code == 404:
            raise NotFound(operation, response.status_code)
        if response.status_code == 409:
            raise Conflict(operation, response.status_code)
        raise DockerError(operation, response.status_code)

    async def _json(self, operation: str, method: str, path: str, **kwargs: Any) -> Any:
        response = self._checked(operation, await self._client.request(method, path, **kwargs))
        if not response.content:
            return None
        return response.json()

    # --- the daemon itself ---------------------------------------------------------------------

    async def ping(self) -> bool:
        """Whether the daemon answers. False rather than raising: this is the health question."""
        try:
            response = await self._client.get("/_ping")
        except httpx.HTTPError:
            return False
        return response.status_code < 400

    # --- networks -------------------------------------------------------------------------------

    async def create_network(self, body: Mapping[str, Any]) -> str:
        created = await self._json("create_network", "POST", "/networks/create", json=dict(body))
        network_id = str(created["Id"])
        return network_id

    async def remove_network(self, network_id: str) -> None:
        try:
            await self._json("remove_network", "DELETE", f"/networks/{network_id}")
        except NotFound:
            return  # idempotent: gone is the state this asked for

    async def list_networks(self, label: str | Sequence[str] | None = None) -> list[dict[str, Any]]:
        """Networks carrying ``label`` -- or, given several, every one of them (ANDed)."""
        params = {}
        if label is not None:
            labels = [label] if isinstance(label, str) else list(label)
            params["filters"] = json.dumps({"label": labels})
        found = await self._json("list_networks", "GET", "/networks", params=params)
        return list(found or [])

    async def inspect_network(self, network_id: str) -> dict[str, Any]:
        found = await self._json("inspect_network", "GET", f"/networks/{network_id}")
        return dict(found)

    async def connect_network(
        self, network_id: str, container: str, *, aliases: Sequence[str] = ()
    ) -> None:
        body: dict[str, Any] = {"Container": container}
        if aliases:
            # The names the container answers to on this network only (the daemon's DNS).
            body["EndpointConfig"] = {"Aliases": list(aliases)}
        try:
            await self._json(
                "connect_network", "POST", f"/networks/{network_id}/connect", json=body
            )
        except Conflict:
            return  # already attached, which is the state this asked for

    async def disconnect_network(self, network_id: str, container: str) -> None:
        """Detach ``container`` from the network; idempotent.

        The daemon refuses to remove a network that still has an endpoint on it ("has active
        endpoints"), and the broker is attached to every run's network, so teardown detaches it
        first. ``Force`` because the broker is running and detaching a running container is the
        point.
        """
        try:
            await self._json(
                "disconnect_network",
                "POST",
                f"/networks/{network_id}/disconnect",
                json={"Container": container, "Force": True},
            )
        except NotFound:
            return  # the network or the attachment is gone, which is the state this asked for

    # --- images ---------------------------------------------------------------------------------

    async def image_present(self, ref: str) -> bool:
        """Whether the daemon holds ``ref`` (an image pinned by digest)."""
        try:
            await self._json("inspect_image", "GET", f"/images/{ref}/json")
        except NotFound:
            return False
        return True

    async def inspect_image(self, ref: str) -> dict[str, Any]:
        """The daemon's record of image ``ref`` (an id or a reference)."""
        found = await self._json("inspect_image", "GET", f"/images/{ref}/json")
        return dict(found)

    async def list_images(self) -> list[dict[str, Any]]:
        """Every image the daemon holds, each with its ``Id`` and ``RepoDigests``."""
        found = await self._json("list_images", "GET", "/images/json")
        return list(found or [])

    async def pull_image(self, ref: str, timeout_s: float) -> None:
        """Pull ``repository@sha256:<digest>``, that digest and nothing else, within ``timeout_s``.

        The daemon answers 200 and streams progress, and a pull that fails part way says so in
        the stream (``{"error": ...}``), not in the status: every line is read, and an error line
        raises. The whole pull, stream included, is bounded by ``timeout_s``.
        """
        repository, digest = ref.split("@", 1)
        async with asyncio.timeout(timeout_s):
            async with self._client.stream(
                "POST",
                "/images/create",
                params={"fromImage": repository, "tag": digest},
                timeout=httpx.Timeout(timeout_s, connect=5.0),
            ) as response:
                self._checked("pull_image", response)
                async for line in response.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        message = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(message, dict) and message.get("error"):
                        raise DockerError("pull_image", 502)

    # --- containers -----------------------------------------------------------------------------

    async def create_container(self, name: str, body: Mapping[str, Any]) -> str:
        created = await self._json(
            "create_container",
            "POST",
            "/containers/create",
            params={"name": name},
            json=self._with_log_bound(body),
        )
        container_id = str(created["Id"])
        return container_id

    @property
    def log_config(self) -> dict[str, Any]:
        """The ``HostConfig.LogConfig`` this client stamps on every container it creates.

        Public so the one line joining :func:`oaf_runner.boxes.wiring.local_boxes` to these settings
        can be asserted. Without it that line was untested -- reverting it to the no-argument
        constructor left every test in its suite green, while an operator's chosen driver was
        silently replaced by this module's default.
        """
        return dict(self._log_config)

    def _with_log_bound(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """``body`` with this client's log bound stamped into its ``HostConfig``.

        Refuses a body that already carries a ``LogConfig`` rather than choosing between the
        caller's and this client's. The test is that the key is **present**, not that its value is
        truthy: an empty mapping or a ``None`` under that key is a caller saying something about
        logging, and silently replacing that would be the same quiet override, so it is refused
        too. Only this exact spelling is checked -- nothing here writes ``logConfig``, and if a
        caller ever did, the daemon would fold the two onto one field rather than this raising.

        Silently keeping either one is the fault this bound exists to prevent: dropping the
        caller's would discard a deliberate tighter setting, and keeping it would let a body
        builder opt out of the bound while reading as an ordinary create. Today no builder sets
        one, so this cannot fire -- it fires the first time somebody writes the fifth builder, at
        its first call, which is where the decision belongs.
        """
        made = dict(body)
        host = dict(made.get("HostConfig") or {})
        if "LogConfig" in host:
            raise ValueError(
                "create_container was handed a body that already sets HostConfig.LogConfig; "
                "the log bound is the client's, so set it on DockerApi instead of on one body"
            )
        host["LogConfig"] = dict(self._log_config)
        made["HostConfig"] = host
        return made

    async def start_container(self, container_id: str) -> None:
        await self._json("start_container", "POST", f"/containers/{container_id}/start")

    async def inspect_container(self, container_id: str) -> dict[str, Any]:
        found = await self._json("inspect_container", "GET", f"/containers/{container_id}/json")
        return dict(found)

    async def remove_container(self, container_id: str) -> None:
        try:
            await self._json(
                "remove_container",
                "DELETE",
                f"/containers/{container_id}",
                params={"force": "true", "v": "true"},
            )
        except NotFound:
            return  # idempotent

    async def list_containers(self, label: str | Sequence[str]) -> list[dict[str, Any]]:
        """Containers carrying ``label`` -- or, given several, every one of them (the daemon ANDs
        label filters)."""
        labels = [label] if isinstance(label, str) else list(label)
        found = await self._json(
            "list_containers",
            "GET",
            "/containers/json",
            params={"all": "true", "filters": json.dumps({"label": labels})},
        )
        return list(found or [])

    # --- volumes (the workflow box's scratch volume, P4-4d) --------------------------------------

    async def create_volume(self, body: Mapping[str, Any]) -> str:
        """``POST /volumes/create``; the volume's name."""
        created = await self._json("create_volume", "POST", "/volumes/create", json=dict(body))
        return str(created["Name"])

    async def remove_volume(self, name: str) -> None:
        """Remove a volume; idempotent. ``Conflict`` while a container still uses it."""
        try:
            await self._json("remove_volume", "DELETE", f"/volumes/{name}")
        except NotFound:
            return

    async def list_volumes(self, label: str | Sequence[str]) -> list[dict[str, Any]]:
        """Volumes carrying ``label`` -- or, given several, every one of them (ANDed)."""
        labels = [label] if isinstance(label, str) else list(label)
        found = await self._json(
            "list_volumes", "GET", "/volumes", params={"filters": json.dumps({"label": labels})}
        )
        return list((found or {}).get("Volumes") or [])

    async def put_archive(self, container_id: str, path: str, tar_bytes: bytes) -> None:
        """Extract ``tar_bytes`` at ``path`` inside the container.

        Called **after** the container has started, because ``/run/oaf`` is a tmpfs: a tmpfs is
        mounted when the container starts, so an archive extracted before that lands under the
        mount point and is shadowed the moment it appears.
        """
        self._checked(
            "put_archive",
            await self._client.put(
                f"/containers/{container_id}/archive",
                params={"path": path, "noOverwriteDirNonDir": "true"},
                content=tar_bytes,
                headers={"Content-Type": "application/x-tar"},
            ),
        )

    async def pause_container(self, container_id: str) -> None:
        """Freeze every process of the container (the cgroup freezer): ``docker pause``."""
        await self._json("pause_container", "POST", f"/containers/{container_id}/pause")

    async def unpause_container(self, container_id: str) -> None:
        await self._json("unpause_container", "POST", f"/containers/{container_id}/unpause")

    async def wait_container(self, container_id: str, timeout_s: float) -> int:
        """Wait for the container to exit and return its exit code; bounded by ``timeout_s``."""
        found = await self._json(
            "wait_container",
            "POST",
            f"/containers/{container_id}/wait",
            timeout=httpx.Timeout(timeout_s, connect=5.0),
        )
        return int((found or {}).get("StatusCode", -1))

    async def get_archive(self, container_id: str, path: str, limit: int) -> bytes:
        """A tar of ``path`` in the container's root filesystem, read whole up to ``limit`` bytes.

        A tmpfs is **not** what this reads: the daemon archives the container's root filesystem,
        so a path on a tmpfs answers the empty directory underneath it (measured on Docker 29).
        More than ``limit`` bytes is :class:`DockerError` rather than a truncated archive.
        """
        async with self._client.stream(
            "GET", f"/containers/{container_id}/archive", params={"path": path}
        ) as response:
            self._checked("get_archive", response)
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data += chunk
                if len(data) > limit:
                    raise DockerError("get_archive_too_large", 413)
        return bytes(data)

    async def exec_run(
        self,
        container_id: str,
        cmd: list[str],
        env: Mapping[str, str] | None = None,
        *,
        user: str | None = None,
    ) -> tuple[int, bytes]:
        """Run ``cmd`` in the container and return its exit code and combined output.

        Only the isolation probe and the runner check use this -- never a box's own work -- so the
        output is read whole rather than streamed. It is demultiplexed from Docker's stream
        framing (an 8-byte header per chunk) because the raw form interleaves the headers with the
        bytes and a caller comparing output would be comparing framing too.
        """
        body: dict[str, Any] = {
            "Cmd": cmd,
            "Env": [f"{k}={v}" for k, v in (env or {}).items()],
            "AttachStdout": True,
            "AttachStderr": True,
            "Tty": False,
            "Privileged": False,
        }
        if user is not None:
            # Only the package mounts' writer asks for one (root, to own and seal them); every
            # other exec runs as the container's own user.
            body["User"] = user
        created = await self._json(
            "create_exec", "POST", f"/containers/{container_id}/exec", json=body
        )
        exec_id = str(created["Id"])
        response = self._checked(
            "start_exec",
            await self._client.post(f"/exec/{exec_id}/start", json={"Detach": False, "Tty": False}),
        )
        info = await self._json("inspect_exec", "GET", f"/exec/{exec_id}/json")
        return int(info.get("ExitCode") or 0), _demultiplex(response.content)

    async def exec_stdin(
        self, container_id: str, cmd: list[str], stdin: bytes, *, user: str | None = None
    ) -> int:
        """Run ``cmd`` in the container with ``stdin`` as its standard input; its exit code.

        The one way the runner hands a box a secret (P3-2e, review round 1): the bytes travel on
        the exec's stdin, never in its environment or arguments, which another process of the
        box user could read from ``/proc/<pid>/environ`` or ``cmdline`` while it runs."""
        body: dict[str, Any] = {
            "Cmd": cmd,
            "Env": [],
            "AttachStdin": True,
            "AttachStdout": True,
            "AttachStderr": True,
            "Tty": False,
            "Privileged": False,
        }
        if user is not None:
            body["User"] = user
        created = await self._json(
            "create_exec", "POST", f"/containers/{container_id}/exec", json=body
        )
        exec_id = str(created["Id"])
        start = json.dumps({"Detach": False, "Tty": False}).encode()
        try:
            async with asyncio.timeout(self._stdin_timeout_s + len(stdin) / _MIB):
                await self._hijack(f"/exec/{exec_id}/start", start, stdin)
                # The stream ends as the command does; the daemon records the exit a moment later.
                while True:
                    info = await self._json("inspect_exec", "GET", f"/exec/{exec_id}/json")
                    if not info.get("Running"):
                        return int(info.get("ExitCode") or 0)
                    await asyncio.sleep(0.05)
        except TimeoutError:
            raise DockerError("exec_stdin", 504) from None
        except (OSError, asyncio.IncompleteReadError, ValueError, IndexError):
            raise DockerError("exec_stdin", 502) from None

    # --- events ---------------------------------------------------------------------------------

    async def events(self, label: str) -> AsyncIterator[dict[str, Any]]:
        """Container ``die`` and ``destroy`` events for objects carrying ``label``.

        No ``since``: this stream says what happens from now on. What happened while the runner
        was not watching is the sweeper's and the restart reconciliation's question, and both are
        out of this slice -- so nothing here pretends to answer it.
        """
        filters = json.dumps({"type": ["container"], "event": ["die", "destroy"], "label": [label]})
        async with self._client.stream(
            "GET", "/events", params={"filters": filters}, timeout=None
        ) as response:
            self._checked("events", response)
            async for line in response.aiter_lines():
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a partial line on a reconnect is not an event
                if isinstance(event, dict):
                    yield event


def _demultiplex(raw: bytes) -> bytes:
    """Docker's stream framing, stripped: ``[stream, 0, 0, 0, size x4]`` then ``size`` bytes.

    A payload that does not parse as frames is returned as it is: with ``Tty: true`` the daemon
    sends no framing at all, and treating unframed output as corrupt would make the probe's own
    reading the thing that failed.
    """
    out = bytearray()
    index = 0
    while index + 8 <= len(raw):
        if raw[index] not in (0, 1, 2) or raw[index + 1 : index + 4] != b"\x00\x00\x00":
            return raw
        size = int.from_bytes(raw[index + 4 : index + 8], "big")
        out += raw[index + 8 : index + 8 + size]
        index += 8 + size
    return bytes(out) if index == len(raw) else raw
