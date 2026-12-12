# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A Docker daemon, answered over ``httpx.MockTransport``, for the Docker backend's tests.

This is the daemon's **HTTP API**, not a stub of the backend's methods: every assertion in
``test_docker_backend.py`` reads the body that was actually sent to ``POST /containers/create``, so
a hardening field the backend forgets is a field missing from a recorded request rather than a
mock nobody called. The three things the real daemon does that the tests turn on are modelled:

* a ``create`` whose subnet overlaps an existing network answers **409**, which is how the subnet
  pool's retry is exercised without two concurrent runs;
* ``inspect`` echoes the ``HostConfig`` and ``Config`` the create was given, so ``applied_limits``
  and ``probe_isolation`` read back what was asked for -- and a test can plant a *different*
  ``HostConfig`` to check they read the daemon and not the request;
* ``PUT /archive`` keeps the tar, so a test can open it and assert the mode, the owner and the
  bytes of each file on the tmpfs;
* ``DELETE /networks/{id}`` is refused (403, "has active endpoints") while a container is still
  attached, as the real daemon refuses it -- the broker is attached to every run's network, so a
  teardown that does not detach it first fails here the way it fails in production;
* the workspace snapshot (oaf-runner#67): ``pause``/``unpause`` set ``State.Paused``, and an exec
  into a paused container is refused (409), as Docker refuses it. ``workspaces`` holds each box's
  ``/w`` as path -> bytes: a capture container (``PidMode: container:<box>``) answers
  ``GET /archive`` with a tar of its box's workspace wrapped as the daemon wraps a file, and the
  restore's exec writer and its ``tar -x`` (``_UNPACK_WORKSPACE``) replace the box's workspace with
  the archive's regular files.

What it deliberately does not model: whether the kernel honours ``NanoCPUs``, whether an
``Internal`` network really has no gateway, or what a process inside the box can reach. Those are
properties of Docker and Linux, not of this code, and the only instrument that can see them is a
real daemon -- ``tests/contract/test_m10_real.py``.
"""

import base64
import io
import ipaddress
import json
import tarfile
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

import httpx

from oaf_runner.backends.docker import _WRITE_BATCH
from oaf_runner.backends.docker_api import API_VERSION

__all__ = ["FakeDaemon", "TarFile", "api", "read_tar"]


@dataclass
class TarFile:
    """One file the runner wrote into a box: from a ``PUT /archive`` body, or published by the
    runner's exec writer (its ``.part`` renamed into place)."""

    name: str
    content: bytes
    mode: int
    uid: int
    gid: int
    isreg: bool = True


@dataclass
class FakeDaemon:
    """Networks, containers and the requests that made them."""

    networks: dict[str, dict[str, Any]] = field(default_factory=dict)
    containers: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Volumes by name (P4-4d: the workflow box's scratch volume). Removal is refused (409) while a
    # container mounts one, as the real daemon refuses it.
    volumes: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Every request, as (method, path, parsed query, parsed json or None).
    calls: list[tuple[str, str, dict[str, list[str]], Any]] = field(default_factory=list)
    # container id -> (directory, the files written there), in the order they were published. One
    # entry per container: the exec writer's files join the entry of the container they went to.
    archives: list[tuple[str, str, list[TarFile]]] = field(default_factory=list)
    # Exec instances: id -> (container id, cmd, env), and each one's exit code once it ran.
    execs: dict[str, tuple[str, list[str], dict[str, str]]] = field(default_factory=dict)
    exec_exits: dict[str, int] = field(default_factory=dict)
    # The ``User`` each exec asked for, when it asked for one (P3-2e: the package mounts' writer).
    exec_users: dict[str, str] = field(default_factory=dict)
    # What each stdin exec was given on stdin (``DockerApi.exec_stdin``).
    exec_stdin: dict[str, bytes] = field(default_factory=dict)
    # False simulates a stream that cannot half-close (a TLS endpoint: ``can_write_eof()`` is
    # False). The writer never waits for end of file, so nothing here changes with it; that the
    # script really ends on its byte counts is measured in a real shell
    # (``test_the_writer_ends_at_its_lengths_without_end_of_file``).
    stdin_can_eof: bool = True
    # Every step the runner's writer took, in order: (container id, "mkdir" | "chmod" | "file",
    # path, mode, (uid, gid) of the exec's user); and each directory it made or sealed, by
    # (container id, path) -> (mode, uid, gid).
    steps: list[tuple[str, str, str, int, tuple[int, int]]] = field(default_factory=list)
    dirs: dict[tuple[str, str], tuple[int, int, int]] = field(default_factory=dict)
    # Each container's ``.part`` files being written, by path.
    parts: dict[tuple[str, str], bytes] = field(default_factory=dict)
    # Each box's ``/w``, path -> bytes (oaf-runner#67), and the capture containers' exit code.
    workspaces: dict[str, dict[str, bytes]] = field(default_factory=dict)
    capture_exit: int = 0
    # Set to make every exec exit with this code, as a box with no ``sh`` or ``base64`` would.
    fail_exec: int | None = None
    # Set to answer any other exec (the runner check's probes) with what this returns for
    # (container id, cmd): an exit code, or (exit code, output bytes); unset, such an exec exits 0
    # with no output, as before.
    exec_answer: Any = None
    exec_outputs: dict[str, bytes] = field(default_factory=dict)
    # Execs whose start the daemon answers 500 (an ``exec_answer`` of ``"error"``).
    exec_errors: set[str] = field(default_factory=set)
    # Set to keep a network's ``Internal`` and ``Options`` out of what the daemon holds, as a
    # daemon older than 28 accepts the isolated-gateway option and drops it.
    drop_network_isolation: bool = False
    # Set to refuse the next container create, as a daemon out of disk would.
    fail_container_create: int | None = None
    fail_container_start: int | None = None
    # Set to fail every inspect of a **running** container, as a daemon that times out after the
    # start would; an inspect before the start still answers.
    fail_inspect_running: int | None = None
    fail_container_remove: int | None = None
    # Mounts the daemon reports for every new container, as for an image declaring ``VOLUME``.
    image_mounts: list[dict[str, Any]] = field(default_factory=list)
    # When set, every created container gets this address instead of one from its subnet.
    address_override: str | None = None
    reachable: bool = True
    # Containers that exist on this host but were not made here: compose's ``broker``. The real
    # daemon answers 404 when asked to attach a container it does not have, so this one does too
    # -- otherwise "the broker is not on this host" is a case no test can reach.
    external: set[str] = field(default_factory=lambda: {"broker"})
    # Images this host does not hold (a pruned cache, a new host). Every other image is present,
    # so a test that never names one sees the daemon it always saw. ``POST /images/create`` pulls
    # one in, unless ``pull_error`` is set: then the daemon answers 200 and reports the failure in
    # the progress stream, as the real daemon does for a digest the registry will not serve.
    missing_images: set[str] = field(default_factory=set)
    pull_error: bool = False
    _next: int = 0

    # --- what a test reads ----------------------------------------------------------------------

    def ids(self) -> list[str]:
        return list(self.containers)

    def only_container(self) -> dict[str, Any]:
        """The one container, or a failure naming how many there are instead."""
        assert len(self.containers) == 1, f"expected one container, found {len(self.containers)}"
        return next(iter(self.containers.values()))

    def created(self, path: str) -> list[Any]:
        """Every JSON body posted to ``path``."""
        return [body for method, p, _, body in self.calls if method == "POST" and p == path]

    def paths(self) -> list[str]:
        return [f"{method} {path}" for method, path, _, _ in self.calls]

    def subnets(self) -> list[str]:
        return [
            str(c["Subnet"])
            for n in self.networks.values()
            for c in (n.get("IPAM") or {}).get("Config") or []
        ]

    def plant_network(self, name: str, subnet: str) -> str:
        """A network somebody else owns, holding ``subnet``."""
        network_id = self._mint("net")
        self.networks[network_id] = {
            "Id": network_id,
            "Name": name,
            "Labels": {},
            "Internal": False,
            "IPAM": {"Driver": "default", "Config": [{"Subnet": subnet}]},
        }
        return network_id

    # --- the transport --------------------------------------------------------------------------

    def transport(self) -> httpx.MockTransport:
        transport = httpx.MockTransport(self._handle)
        # ``DockerApi`` takes the transport's own upgraded start for ``exec_stdin``.
        transport.hijack = self._hijack  # type: ignore[attr-defined]
        return transport

    async def _hijack(self, path: str, body: bytes, stdin: bytes) -> None:
        """``POST /exec/{id}/start`` with stdin attached: the bytes are the exec's stdin, kept in
        ``exec_stdin``. Interprets the runner's one writer (``_WRITE_BATCH``) step by step: each
        directory made or sealed with its mode, each file taken from the stream at its length and
        published with its mode, all owned by the exec's user. That the script itself does what
        these steps say is ``test_the_writer_*`` in a real shell."""
        self.calls.append(("POST", path, {}, {"stdin_bytes": len(stdin)}))
        exec_id = path.removeprefix("/exec/").removesuffix("/start")
        container_id, cmd, _env = self.execs[exec_id]
        self.exec_stdin[exec_id] = stdin
        if self.fail_exec is not None:
            self.exec_exits[exec_id] = self.fail_exec
            return
        if cmd[2] != _WRITE_BATCH:
            return
        user = self.exec_users.get(exec_id, self.containers[container_id]["Config"]["User"])
        uid, _, gid = user.partition(":")
        owner = (int(uid), int(gid or uid))
        args, offset = cmd[4:], 0
        while args:
            step = args[0]
            if step == "d":
                path, mode = args[1], int(args[2], 8)
                self.steps.append((container_id, "mkdir", path, mode, owner))
                self.dirs[(container_id, path)] = (mode, *owner)
                args = args[3:]
            elif step == "m":
                path, mode = args[1], int(args[2], 8)
                self.steps.append((container_id, "chmod", path, mode, owner))
                if (container_id, path) in self.dirs:
                    self.dirs[(container_id, path)] = (mode, *self.dirs[(container_id, path)][1:])
                else:
                    # A mount root: the daemon made it (the tmpfs), root's.
                    self.dirs[(container_id, path)] = (mode, 0, 0)
                args = args[3:]
            elif step == "f":
                # Reads exactly the length its argument names, and ends without end of file.
                # Fewer bytes than that is the writer's own refusal (``[ $n -eq "$3" ]``), and the
                # writer stops there.
                target, wanted, mode = args[1], int(args[2]), int(args[3], 8)
                content = stdin[offset : offset + wanted]
                offset += wanted
                if len(content) != wanted:
                    self.exec_exits[exec_id] = 3
                    return
                self.steps.append((container_id, "file", target, mode, owner))
                self._publish(container_id, target, content, mode, owner)
                args = args[4:]
            else:
                self.exec_exits[exec_id] = 2
                return

    def _publish(
        self, container_id: str, target: str, content: bytes, mode: int, owner: tuple[int, int]
    ) -> None:
        directory, _, name = target.rpartition("/")
        written = TarFile(name=name, content=content, mode=mode, uid=owner[0], gid=owner[1])
        for cid, where, files in self.archives:
            if cid == container_id and where == directory:
                files.append(written)
                return
        self.archives.append((container_id, directory, [written]))

    def exec_exposure(self) -> str:
        """Everything every exec carried in its environment and arguments, joined: where a
        secret must never be (review round 1)."""
        return "\n".join(
            "\n".join([*cmd, *(f"{k}={v}" for k, v in env.items())])
            for _cid, cmd, env in self.execs.values()
        )

    def _mint(self, prefix: str) -> str:
        """A 64-character hex-ish id, distinct for every object.

        Distinct matters: a mint that truncated a padded counter gave every object the same id,
        and the tests that compared two networks or listed two boxes then passed or failed for
        reasons that had nothing to do with the backend.
        """
        self._next += 1
        return f"{prefix}{self._next:0{64 - len(prefix)}x}"

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if not self.reachable:
            raise httpx.ConnectError("no such file or directory", request=request)
        path = request.url.path
        if not path.startswith(f"/{API_VERSION}/"):
            # A real daemon refuses a version below its minimum; this one serves exactly the pin.
            return httpx.Response(400, json={"message": f"unexpected API version in {path}"})
        path = path.removeprefix(f"/{API_VERSION}")
        query = parse_qs(request.url.query.decode())
        body: Any = None
        if request.content and request.headers.get("content-type", "").startswith(
            "application/json"
        ):
            body = json.loads(request.content)
        self.calls.append((request.method, path, query, body))
        return self._route(request, path, query, body)

    def _route(
        self, request: httpx.Request, path: str, query: dict[str, list[str]], body: Any
    ) -> httpx.Response:
        if path.startswith("/images/") and path.endswith("/json") and request.method == "GET":
            ref = path.removeprefix("/images/").removesuffix("/json")
            if ref in self.missing_images:
                return httpx.Response(404, json={"message": f"No such image: {ref}"})
            return httpx.Response(200, json={"Id": "sha256:" + "f" * 64, "RepoDigests": [ref]})
        if path == "/images/create" and request.method == "POST":
            ref = f"{query['fromImage'][0]}@{query['tag'][0]}"
            if self.pull_error:
                stream = b'{"status":"Pulling from repository"}\n{"error":"manifest unknown"}\n'
                return httpx.Response(200, content=stream)
            self.missing_images.discard(ref)
            return httpx.Response(200, content=b'{"status":"Downloaded newer image"}\n')
        if path.endswith("/exec") and path.startswith("/containers/"):
            container_id = path.removeprefix("/containers/").removesuffix("/exec")
            if container_id not in self.containers:
                return httpx.Response(404, json={"message": "no such container"})
            if self.containers[container_id]["State"].get("Paused"):
                return httpx.Response(409, json={"message": "container is paused"})
            exec_id = self._mint("e")
            env = dict(item.split("=", 1) for item in body.get("Env") or [])
            self.execs[exec_id] = (container_id, list(body["Cmd"]), env)
            if "User" in body:
                self.exec_users[exec_id] = str(body["User"])
            return httpx.Response(201, json={"Id": exec_id})
        if path.startswith("/exec/") and path.endswith("/start"):
            exec_id = path.removeprefix("/exec/").removesuffix("/start")
            self._run_exec(exec_id)
            if exec_id in self.exec_errors:
                return httpx.Response(500, json={"message": "exec failed"})
            output = self.exec_outputs.get(exec_id, b"")
            # Docker's stream framing: stdout, three zero bytes, the size, then the bytes.
            framed = b"\x01\x00\x00\x00" + len(output).to_bytes(4, "big") + output
            return httpx.Response(200, content=framed if output else b"")
        if path.startswith("/exec/") and path.endswith("/json"):
            exec_id = path.removeprefix("/exec/").removesuffix("/json")
            return httpx.Response(200, json={"ExitCode": self.exec_exits.get(exec_id, 0)})
        if path == "/_ping":
            return httpx.Response(200, text="OK")
        if path == "/networks/create":
            return self._create_network(body)
        if path == "/networks" and request.method == "GET":
            return httpx.Response(200, json=self._list_networks(query))
        if path.startswith("/networks/") and path.endswith("/connect"):
            network_id = path.removeprefix("/networks/").removesuffix("/connect")
            if network_id not in self.networks:
                return httpx.Response(404, json={"message": "no such network"})
            wanted = str(body["Container"])
            known = self.external | {c["Name"].lstrip("/") for c in self.containers.values()}
            if wanted not in known and wanted not in self.containers:
                return httpx.Response(404, json={"message": "no such container"})
            aliases = list(((body.get("EndpointConfig") or {}).get("Aliases")) or [])
            self.networks[network_id].setdefault("Containers", {})[wanted] = {
                "Name": wanted,
                # The last host of the subnet: never the box's, which takes the first after the
                # bridge's.
                "IPv4Address": self._last_host(network_id),
                "Aliases": aliases,
            }
            return httpx.Response(200)
        if path.startswith("/networks/") and request.method == "GET":
            network_id = path.removeprefix("/networks/")
            if network_id not in self.networks:
                return httpx.Response(404, json={"message": "no such network"})
            return httpx.Response(
                200, json={**self.networks[network_id], "Containers": self._endpoints(network_id)}
            )
        if path.startswith("/networks/") and path.endswith("/disconnect"):
            network_id = path.removeprefix("/networks/").removesuffix("/disconnect")
            if network_id not in self.networks:
                return httpx.Response(404, json={"message": "no such network"})
            attached = self.networks[network_id].setdefault("Containers", {})
            if attached.pop(str(body["Container"]), None) is None:
                return httpx.Response(403, json={"message": "container is not connected"})
            return httpx.Response(200)
        if path.startswith("/networks/") and request.method == "DELETE":
            network_id = path.removeprefix("/networks/")
            if network_id not in self.networks:
                return httpx.Response(404, json={"message": "no such network"})
            if self._endpoints(network_id):
                return httpx.Response(403, json={"message": "network has active endpoints"})
            del self.networks[network_id]
            return httpx.Response(204)
        if path == "/volumes/create":
            name = str(body["Name"])
            if name in self.volumes:
                return httpx.Response(409, json={"message": "volume exists"})
            self.volumes[name] = {
                "Name": name,
                "Driver": body.get("Driver", "local"),
                "Labels": dict(body.get("Labels") or {}),
                "Options": dict(body.get("DriverOpts") or {}),
            }
            return httpx.Response(201, json=self.volumes[name])
        if path == "/volumes" and request.method == "GET":
            wanted = json.loads(query["filters"][0])["label"] if "filters" in query else []
            found = [
                v
                for v in self.volumes.values()
                if all(label in {f"{k}={x}" for k, x in v["Labels"].items()} for label in wanted)
            ]
            return httpx.Response(200, json={"Volumes": found, "Warnings": []})
        if path.startswith("/volumes/") and request.method == "DELETE":
            name = path.removeprefix("/volumes/")
            if name not in self.volumes:
                return httpx.Response(404, json={"message": "no such volume"})
            if any(m.get("Name") == name for c in self.containers.values() for m in c["Mounts"]):
                return httpx.Response(409, json={"message": "volume is in use"})
            del self.volumes[name]
            return httpx.Response(204)
        if path == "/containers/create":
            return self._create_container(query, body)
        if path == "/containers/json":
            return httpx.Response(200, json=self._list_containers(query))
        for action in ("pause", "unpause"):
            if path.startswith("/containers/") and path.endswith(f"/{action}"):
                container_id = path.removeprefix("/containers/").removesuffix(f"/{action}")
                found = self.containers.get(container_id)
                if found is None:
                    return httpx.Response(404, json={"message": "no such container"})
                if bool(found["State"].get("Paused")) == (action == "pause"):
                    return httpx.Response(409, json={"message": f"cannot {action}"})
                found["State"]["Paused"] = action == "pause"
                return httpx.Response(204)
        if path.startswith("/containers/") and path.endswith("/wait"):
            container_id = path.removeprefix("/containers/").removesuffix("/wait")
            if container_id not in self.containers:
                return httpx.Response(404, json={"message": "no such container"})
            self.containers[container_id]["State"]["Running"] = False
            return httpx.Response(200, json={"StatusCode": self.capture_exit})
        if path.endswith("/start"):
            container_id = path.removeprefix("/containers/").removesuffix("/start")
            if self.fail_container_start is not None:
                return httpx.Response(self.fail_container_start, json={"message": "no"})
            if container_id not in self.containers:
                return httpx.Response(404, json={"message": "no such container"})
            self.containers[container_id]["State"] = {"Running": True, "ExitCode": 0}
            return httpx.Response(204)
        if path.endswith("/json") and path.startswith("/containers/"):
            container_id = path.removeprefix("/containers/").removesuffix("/json")
            found = self.containers.get(container_id)
            if found is None:
                return httpx.Response(404, json={"message": "no such container"})
            if self.fail_inspect_running is not None and found["State"]["Running"]:
                return httpx.Response(self.fail_inspect_running, json={"message": "no"})
            return httpx.Response(200, json=found)
        if path.endswith("/archive"):
            container_id = path.removeprefix("/containers/").removesuffix("/archive")
            if container_id not in self.containers:
                return httpx.Response(404, json={"message": "no such container"})
            if request.method == "GET":
                return self._capture(container_id, query["path"][0])
            if self.containers[container_id]["HostConfig"].get("ReadonlyRootfs"):
                # What Docker 29 answers, tmpfs target or not (measured on a real daemon).
                return httpx.Response(400, json={"message": "container rootfs is marked read-only"})
            self.archives.append((container_id, query["path"][0], read_tar(request.content)))
            return httpx.Response(200)
        if path.startswith("/containers/") and request.method == "DELETE":
            if self.fail_container_remove is not None:
                return httpx.Response(self.fail_container_remove, json={"message": "no"})
            container_id = path.removeprefix("/containers/")
            # The daemon takes a name wherever it takes an id.
            container_id = next(
                (cid for cid, c in self.containers.items() if c["Name"] == f"/{container_id}"),
                container_id,
            )
            if self.containers.pop(container_id, None) is None:
                return httpx.Response(404, json={"message": "no such container"})
            return httpx.Response(204)
        return httpx.Response(501, json={"message": f"the fake daemon has no {path}"})

    def _run_exec(self, exec_id: str) -> None:
        """Interpret the runner's two file-writing commands; anything else exits 0 and does
        nothing."""
        container_id, cmd, env = self.execs[exec_id]
        if self.fail_exec is not None:
            self.exec_exits[exec_id] = self.fail_exec
            return
        if cmd[:2] == ["mkdir", "-m"] and len(cmd) == 4:
            user = self.exec_users.get(exec_id, self.containers[container_id]["Config"]["User"])
            uid, _, gid = user.partition(":")
            owner = (int(uid), int(gid or uid))
            self.steps.append((container_id, "mkdir", cmd[3], int(cmd[2], 8), owner))
            self.dirs[(container_id, cmd[3])] = (int(cmd[2], 8), *owner)
            return
        if cmd[:2] != ["sh", "-c"] or len(cmd) not in (5, 6):
            if self.exec_answer is not None:
                answer = self.exec_answer(container_id, cmd)
                if answer == "error":
                    self.exec_errors.add(exec_id)
                    return
                code, output = answer if isinstance(answer, tuple) else (answer, b"")
                self.exec_exits[exec_id] = int(code)
                self.exec_outputs[exec_id] = output
            return
        script, target = cmd[2], cmd[4]
        if script.startswith("tar -x"):
            archive = self.parts.pop((container_id, target), b"")
            self.workspaces[container_id] = {
                f.name: f.content for f in read_tar(archive) if f.isreg
            }
            return
        if "OAF_TAR_0" in script:
            key = (container_id, target)
            names = sorted((k for k in env if k.startswith("OAF_TAR_")), key=lambda k: int(k[8:]))
            data = b"".join(base64.b64decode(env[k]) for k in names)
            self.parts[key] = self.parts.get(key, b"") + data
            return
        key = (container_id, target)
        if "base64 -d >>" in script:
            self.parts[key] = self.parts.get(key, b"") + base64.b64decode(env["OAF_FILE_B64"])
        elif script.startswith(("chmod 0400", "chmod 0444")) and "mv -f" in script:
            content = self.parts.pop(key)
            directory, _, name = target.rpartition("/")
            user = self.exec_users.get(exec_id, self.containers[container_id]["Config"]["User"])
            uid, _, gid = user.partition(":")
            mode = 0o444 if script.startswith("chmod 0444") else 0o400
            written = TarFile(
                name=name, content=content, mode=mode, uid=int(uid), gid=int(gid or uid)
            )
            for cid, where, files in self.archives:
                if cid == container_id and where == directory:
                    files.append(written)
                    return
            self.archives.append((container_id, directory, [written]))

    def _capture(self, container_id: str, path: str) -> httpx.Response:
        """A capture container's tar of its box's workspace, wrapped in the archive endpoint's
        own tar as a file named after ``path``."""
        pid_mode = str(self.containers[container_id]["HostConfig"].get("PidMode") or "")
        if not pid_mode.startswith("container:"):
            return httpx.Response(404, json={"message": "no such file"})
        box = pid_mode.removeprefix("container:")
        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode="w") as archive:
            root = tarfile.TarInfo(".")
            root.type = tarfile.DIRTYPE
            archive.addfile(root)
            for name, content in sorted(self.workspaces.get(box, {}).items()):
                info = tarfile.TarInfo(f"./{name}")
                info.size = len(content)
                info.uid = info.gid = 10001
                info.mtime = 1_700_000_000
                archive.addfile(info, io.BytesIO(content))
        outer = io.BytesIO()
        with tarfile.open(fileobj=outer, mode="w") as archive:
            info = tarfile.TarInfo(path.rsplit("/", 1)[-1])
            info.size = len(inner.getvalue())
            archive.addfile(info, io.BytesIO(inner.getvalue()))
        return httpx.Response(200, content=outer.getvalue())

    def _create_network(self, body: Any) -> httpx.Response:
        subnets = [c["Subnet"] for c in body["IPAM"]["Config"]]
        for existing in self.networks.values():
            if existing["Name"] == body["Name"]:
                return httpx.Response(409, json={"message": "already exists"})
            for config in (existing.get("IPAM") or {}).get("Config") or []:
                for subnet in subnets:
                    if ipaddress.ip_network(subnet).overlaps(
                        ipaddress.ip_network(config["Subnet"])
                    ):
                        return httpx.Response(403, json={"message": "Pool overlaps with other one"})
        network_id = self._mint("net")
        self.networks[network_id] = {**body, "Id": network_id}
        if self.drop_network_isolation:
            self.networks[network_id].update(Internal=False, Options={})
        return httpx.Response(201, json={"Id": network_id, "Warning": ""})

    def _list_networks(self, query: dict[str, list[str]]) -> list[dict[str, Any]]:
        wanted = json.loads(query["filters"][0])["label"] if "filters" in query else []
        found = []
        for network in self.networks.values():
            pairs = {f"{k}={v}" for k, v in (network.get("Labels") or {}).items()}
            if all(label in pairs for label in wanted):
                found.append(network)
        return found

    def _create_container(self, query: dict[str, list[str]], body: Any) -> httpx.Response:
        if self.fail_container_create is not None:
            return httpx.Response(self.fail_container_create, json={"message": "no"})
        name = query["name"][0]
        if any(c["Name"] == f"/{name}" for c in self.containers.values()):
            return httpx.Response(409, json={"message": "already in use"})
        if body.get("Image") in self.missing_images:
            # The daemon does not pull on create.
            return httpx.Response(404, json={"message": f"No such image: {body['Image']}"})
        container_id = self._mint("ctr")
        network_name = body["HostConfig"]["NetworkMode"]
        address = self.address_override
        if address is None:
            address = self._address_in(network_name)
        self.containers[container_id] = {
            "Id": container_id,
            "Name": f"/{name}",
            "Config": {
                "Image": body["Image"],
                "User": body["User"],
                "Env": body["Env"],
                "Labels": body["Labels"],
            },
            "HostConfig": body["HostConfig"],
            "Mounts": [dict(m) for m in self.image_mounts]
            + [
                # The daemon's record of a named volume mount (P4-4d).
                {"Type": "volume", "Name": m["Source"], "Destination": m["Target"]}
                for m in body["HostConfig"].get("Mounts") or []
                if m.get("Type") == "volume"
            ],
            "Created": 1_700_000_000 + self._next,
            "State": {"Running": False, "ExitCode": 0},
            "NetworkSettings": {"Networks": {network_name: {"IPAddress": address}}},
        }
        return httpx.Response(201, json={"Id": container_id, "Warnings": []})

    def _endpoints(self, network_id: str) -> dict[str, Any]:
        """What the daemon reports on the network: containers connected to it explicitly (the
        broker), and every **running** container started on it -- a real daemon lists a box on its
        network and refuses to remove the network while it runs."""
        network = self.networks[network_id]
        found = dict(network.get("Containers") or {})
        for container_id, c in self.containers.items():
            if (c.get("State") or {}).get("Running") and network.get("Name") in (
                (c.get("NetworkSettings") or {}).get("Networks") or {}
            ):
                found[container_id] = {"Name": str(c["Name"]).lstrip("/")}
        return found

    def _last_host(self, network_id: str) -> str:
        for config in (self.networks[network_id].get("IPAM") or {}).get("Config") or []:
            subnet = ipaddress.ip_network(config["Subnet"])
            return f"{list(subnet.hosts())[-1]}/{subnet.prefixlen}"
        return ""

    def plant_container(self, name: str, labels: dict[str, str], *, running: bool = True) -> str:
        """A container somebody else started (compose's broker under its project name)."""
        container_id = self._mint("ctr")
        self.containers[container_id] = {
            "Id": container_id,
            "Name": f"/{name}",
            "Config": {"Image": "planted", "User": "", "Env": [], "Labels": labels},
            "HostConfig": {},
            "Mounts": [],
            "Created": 1_700_000_000 + self._next,
            "State": {"Running": running, "ExitCode": 0},
            "NetworkSettings": {"Networks": {}},
        }
        return container_id

    def _address_in(self, network_name: str) -> str:
        for network in self.networks.values():
            if network.get("Name") != network_name:
                continue
            for config in (network.get("IPAM") or {}).get("Config") or []:
                hosts = ipaddress.ip_network(config["Subnet"]).hosts()
                next(hosts, None)  # the first address is the bridge's
                address = next(hosts, None)
                if address is not None:
                    return str(address)
        return ""

    def _list_containers(self, query: dict[str, list[str]]) -> list[dict[str, Any]]:
        wanted = json.loads(query["filters"][0])["label"] if "filters" in query else []
        found = []
        for container in self.containers.values():
            labels = container["Config"]["Labels"] or {}
            pairs = {f"{k}={v}" for k, v in labels.items()}
            if all(label in pairs for label in wanted):
                found.append(
                    {
                        "Id": container["Id"],
                        "Names": [container["Name"]],
                        "Labels": labels,
                        "Created": container["Created"],
                        # The list endpoint answers State as a word, unlike inspect's object.
                        "State": "running" if container["State"]["Running"] else "exited",
                        "NetworkSettings": container["NetworkSettings"],
                    }
                )
        return found


def read_tar(content: bytes) -> list[TarFile]:
    found: list[TarFile] = []
    with tarfile.open(fileobj=io.BytesIO(content), mode="r") as archive:
        for info in archive.getmembers():
            handle = archive.extractfile(info)
            found.append(
                TarFile(
                    name=info.name,
                    content=handle.read() if handle is not None else b"",
                    mode=info.mode,
                    uid=info.uid,
                    gid=info.gid,
                    isreg=info.isreg(),
                )
            )
    return found


def api(daemon: FakeDaemon) -> Any:
    """A :class:`~oaf_runner.backends.docker_api.DockerApi` wired to ``daemon``."""
    from oaf_runner.backends.docker_api import DockerApi

    return DockerApi("unix:///var/run/docker.sock", transport=daemon.transport())
