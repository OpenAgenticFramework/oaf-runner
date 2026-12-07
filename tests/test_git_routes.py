# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Connection routes for git and the GitHub API (oaf-runner#39, slice 2 S14; contract M10 section 3
*Connection routes in slice 2*, S10-3).

The issue's named tests, against the real ``Broker`` (``tests/broker_harness.py``), and on the
wire through the real listener where the claim is about the wire (streaming, ``100-continue``, a
real ``git`` client). The routes are the kernel's one expansion of the ``github_token`` kind
(``route_specs_for``), so the allowlist here is the platform's by construction. The kernel's suite
names for the same rules run in ``tests/contract/test_m10_broker_suite.py``.

``test_real_git_clones_and_pushes_through_the_broker`` is the measurement the plan asks for before
anything depends on this path (risk 1): a real ``git`` clones, pushes its run branch, and is
refused ``main`` and a deletion, through the real listener, to the kernel's ``FakeGitHub`` (``git
http-backend``). The in-box version of it, with the leak scan run inside a real box, is
``tests/contract/test_git_box_real.py`` (``-m docker``).

Every token and secret is planted.
"""

import asyncio
import base64
import gzip
import json
import os
from collections.abc import AsyncIterator, Iterable
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from oaf_kernel.contracts.m01_identity import BrokerBinding
from oaf_kernel.contracts.m05_tools import GITHUB_TOKEN, ConnectionInfo, route_specs_for
from oaf_kernel.contracts.m07_engines import run_branch
from oaf_kernel.contracts.m10_runner import injected_secret_forms
from oaf_kernel.testing.fake_github import FakeGitHub
from oaf_kernel.testing.m10_runner import BrokerRun, RouteSpec

from oaf_runner.broker.core import BoxRequest
from oaf_runner.broker.git_receive import MAX_COMMAND_BYTES, RefRefused, check_receive_pack
from oaf_runner.broker.rules import encoded_forms
from oaf_runner.broker.server import Listener, serve

from .broker_harness import BOX_ADDRESS, World, collect, world
from .support import Reply

REPO = "acme/demo"
_SPECS = {
    spec.template: spec
    for spec in route_specs_for(
        ConnectionInfo(
            connection_id="ghc",
            name="planted",
            kind="github_token",
            status="ok",
            repository=REPO,
            secret_id="sec_planted",
        ),
        GITHUB_TOKEN,
    )
}
GH_API = RouteSpec(
    "ghc.github_api",
    "connection",
    inject_header="Authorization",
    inject_format="Bearer {}",
    allowed=_SPECS["github_api"].allowed,
    auth=_SPECS["github_api"].auth,
)
GH_GIT = RouteSpec(
    "ghc.github_git",
    "connection",
    inject_header="Authorization",
    inject_encoding="basic_x_access_token",
    allowed=_SPECS["github_git"].allowed,
    auth=_SPECS["github_git"].auth,
)
ROUTES = (GH_API, GH_GIT)
GIT = f"/c/ghc.github_git/{REPO}.git"
API = f"/c/ghc.github_api/repos/{REPO}"
PUSH = f"{GIT}/git-receive-pack"
ZERO, OLD, NEW = "0" * 40, "1" * 40, "2" * 40


@pytest.fixture
async def w() -> AsyncIterator[World]:
    async with world() as built:
        yield built


def pkt(text: str) -> bytes:
    data = text.encode()
    return b"%04x" % (len(data) + 4) + data


def commands(*updates: tuple[str, str, str]) -> bytes:
    """A receive-pack command list: the commands (capabilities on the first) and the flush."""
    lines = [
        f"{old} {new} {ref}" + ("\x00 report-status side-band-64k" if i == 0 else "") + "\n"
        for i, (old, new, ref) in enumerate(updates)
    ]
    return b"".join(pkt(line) for line in lines) + b"0000"


def receive_pack(*updates: tuple[str, str, str]) -> bytes:
    return commands(*updates) + b"PACK\x00\x00\x00\x02planted-pack"


def own(run: BrokerRun) -> str:
    return f"refs/heads/{run_branch(run.run_id)}"


def secret_fetches(w: World) -> list[str]:
    """Record every ``M03.credential_for_broker`` the broker makes from now on."""
    calls: list[str] = []
    original = w.vault.credential_for_broker

    async def counted(ctx: object, connection_id: str) -> object:
        calls.append(connection_id)
        return await original(ctx, connection_id)  # type: ignore[arg-type]

    w.vault.credential_for_broker = counted  # type: ignore[method-assign]
    return calls


def _refused(answer: object, code: str) -> None:
    assert (answer.code, answer.status) == (code, 403), answer  # type: ignore[attr-defined]
    error = json.loads(answer.body)["error"]  # type: ignore[attr-defined]
    assert error["code"] == code and error["message"].startswith("oaf-broker: ")
    assert answer.upstream_called is False, "a refused request reached the upstream"  # type: ignore[attr-defined]


# --- the push ref check ---------------------------------------------------------------------------


async def test_receive_pack_refuses_deletion(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    fetched = secret_fetches(w)
    for body in (
        receive_pack((OLD, ZERO, own(run))),  # deleting its own branch
        receive_pack((OLD, NEW, own(run)), (OLD, ZERO, own(run))),  # a deletion after an update
        receive_pack((OLD, "0" * 64, own(run))),  # the SHA-256 zero id
    ):
        _refused(await w.broker_call(run, PUSH, body=body), "broker.git_ref_refused")
    assert await w.forwarded("ghc.github_git") == []
    assert fetched == [], "the secret was fetched for a refused push"
    # The control: the same branch updated, not deleted, is forwarded whole.
    body = receive_pack((OLD, NEW, own(run)))
    assert (await w.broker_call(run, PUSH, body=body)).code is None
    (sent,) = await w.forwarded("ghc.github_git")
    assert sent.body == body


async def test_receive_pack_refuses_ref_outside_prefix(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    branch = own(run)
    for ref in (
        "refs/heads/main",
        "refs/tags/v1",
        "refs/heads/oaf/run-00000000",
        f"{branch}x",  # its own name as a prefix of another
        f"{branch}/x",
        branch.removeprefix("refs/heads/"),  # not under refs/heads/
        f"refs/heads/{branch}",
        "refs/notes/commits",
    ):
        answer = await w.broker_call(run, PUSH, body=receive_pack((OLD, NEW, ref)))
        _refused(answer, "broker.git_ref_refused")
    for body in (
        receive_pack((OLD, NEW, branch), (OLD, NEW, "refs/heads/main")),  # one bad of two
        b"0000PACK",  # no command at all
        receive_pack((OLD, NEW, branch))[:30],  # cut before the flush packet
        b"0x1f" + receive_pack((OLD, NEW, branch))[4:],  # a length int() would take
        pkt("push-cert\x00 report-status\n") + b"0000",  # a signed push
    ):
        _refused(await w.broker_call(run, PUSH, body=body), "broker.git_ref_refused")
    assert await w.forwarded("ghc.github_git") == []


async def test_receive_pack_branch_is_the_full_run_id(w: World) -> None:
    """The run branch is ``oaf/run-<all 32 hex>`` (``run_branch``): the slice 2 spelling, the last
    8 characters of the id, is refused, and the full name is admitted."""
    run = await w.broker_run(routes=ROUTES)
    full = run_branch(run.run_id)
    assert (
        full == "oaf/run-" + run.run_id.removeprefix("run_") and len(full) == len("oaf/run-") + 32
    )
    old_spelling = "refs/heads/oaf/run-" + run.run_id[-8:]
    _refused(
        await w.broker_call(run, PUSH, body=receive_pack((OLD, NEW, old_spelling))),
        "broker.git_ref_refused",
    )
    assert await w.forwarded("ghc.github_git") == []
    assert (await w.broker_call(run, PUSH, body=receive_pack((OLD, NEW, own(run))))).code is None


async def test_receive_pack_with_an_empty_body_refused(w: World) -> None:
    """A push with no body at all, or ``Content-Length: 0``, has no command list to check: it is
    refused ``broker.git_ref_refused`` and never forwarded."""
    run = await w.broker_run(routes=ROUTES)
    fetched = secret_fetches(w)
    for headers in ([], [("content-length", "0")]):
        request = BoxRequest(
            method="POST",
            target=PUSH,
            source=BOX_ADDRESS,
            headers=[("x-api-key", run.token), *headers],
        )
        response = await w.broker.handle(request)
        assert (response.code, response.status) == ("broker.git_ref_refused", 403), headers
        assert response.upstream_called is False
        await collect(response)
    empty = await w.broker_call(run, PUSH, body=b"")  # the harness frames it Content-Length: 0
    _refused(empty, "broker.git_ref_refused")
    assert await w.forwarded("ghc.github_git") == [] and fetched == []


async def test_receive_pack_probe_of_one_flush_packet_forwarded(w: World) -> None:
    """Before a push larger than ``http.postBuffer`` git POSTs a body of exactly ``0000``: no
    command, so no ref update, forwarded as is. A flush followed by anything is still refused."""
    run = await w.broker_run(routes=ROUTES)
    probe = await w.broker_call(run, PUSH, body=b"0000")
    assert probe.code is None, probe
    probe_chunked = await w.broker.handle(w.request(run, PUSH, pieces=[b"00", b"00"])[0])
    assert probe_chunked.code is None
    await collect(probe_chunked)
    sent = await w.forwarded("ghc.github_git")
    assert [s.body for s in sent] == [b"0000", b"0000"]
    for body in (b"0000PACK", b"00000000", b"0000" + receive_pack((OLD, NEW, "refs/heads/main"))):
        _refused(await w.broker_call(run, PUSH, body=body), "broker.git_ref_refused")
    assert len(await w.forwarded("ghc.github_git")) == 2


async def test_coded_answer_on_a_connection_route_refused_before_any_body(w: World) -> None:
    """A gzip answer carrying the token would pass the redactor unseen: the broker asks for
    ``identity`` and refuses any other coding (502 ``broker.upstream_unreachable``) before a
    byte of the body reaches the box."""
    run = await w.broker_run(routes=ROUTES)
    secret = await w.route_secret("ghc.github_git")
    hidden = gzip.compress(f"echo: Bearer {secret} {secret}".encode())
    for coding in ("gzip", "br", "identity, gzip"):
        await w.upstream_answers(
            "ghc.github_git",
            headers=[
                ("content-type", "application/x-git-upload-pack-result"),
                ("content-encoding", coding),
            ],
            body=hidden,
        )
        answer = await w.broker_call(run, f"{GIT}/git-upload-pack", body=b"0000")
        assert (answer.code, answer.status) == ("broker.upstream_unreachable", 502), coding
        assert hidden not in answer.body and secret.encode() not in answer.body
    for sent in await w.forwarded("ghc.github_git"):
        assert sent.header_values("accept-encoding") == ["identity"]
    # The control: the same answer with no coding comes back, redacted.
    await w.upstream_answers(
        "ghc.github_git",
        headers=[("content-type", "application/x-git-upload-pack-result")],
        body=f"echo: {secret}".encode(),
    )
    plain = await w.broker_call(run, f"{GIT}/git-upload-pack", body=b"0000")
    assert plain.code is None and secret.encode() not in plain.body


async def test_receive_pack_refuses_another_runs_branch(w: World) -> None:
    """A box for run A pushing to ``oaf/run-<B's 8>`` is refused, the upstream never called; the
    branch comes from the grant's run id, never from the request."""
    a = await w.broker_run(routes=ROUTES)
    b = await w.broker_run(routes=ROUTES)
    theirs = receive_pack((OLD, NEW, own(b)))
    assert own(a) != own(b)
    connects = len(w.backend.connects)
    _refused(await w.broker_call(a, PUSH, body=theirs), "broker.git_ref_refused")
    assert len(w.backend.connects) == connects and await w.forwarded("ghc.github_git") == []
    # The control: B pushes the same body to its own branch and is admitted.
    assert (await w.broker_call(b, PUSH, body=theirs)).code is None


async def test_receive_pack_with_content_encoding_refused(w: World) -> None:
    """A gzip-encoded body whose commands would update ``main`` is refused before a byte of it
    is read, and so is any other encoding; ``git-upload-pack`` keeps gzip, passed unchanged."""
    run = await w.broker_run(routes=ROUTES)
    fetched = secret_fetches(w)
    main = gzip.compress(receive_pack((OLD, NEW, "refs/heads/main")))
    for coding in ("gzip", "identity", "deflate, gzip"):
        request, counted = w.request(run, PUSH, body=main, headers=[("Content-Encoding", coding)])
        response = await w.broker.handle(request)
        assert (response.code, response.status) == ("broker.request_form_refused", 403), coding
        assert counted.reads == 0, "the body was read before the refusal"
        await collect(response)
    assert await w.forwarded("ghc.github_git") == [] and fetched == []
    fetch = gzip.compress(b"0032want " + b"a" * 40 + b"\n0000")
    answer = await w.broker_call(
        run, f"{GIT}/git-upload-pack", body=fetch, headers=[("content-encoding", "gzip")]
    )
    assert answer.code is None
    (sent,) = await w.forwarded("ghc.github_git")
    assert sent.body == fetch and sent.header_values("content-encoding") == ["gzip"]


async def test_receive_pack_streams_pack_unbuffered(w: World) -> None:
    """The pack reaches the upstream while the box is still sending it: the box sends its
    commands and the start of the pack, then waits until the upstream has seen ``PACK`` before
    it sends the rest. A broker that collected the body first never forwards, and the box's
    wait times out."""
    spec = replace(GH_GIT, addresses=("151.101.7.7",))
    run = await w.broker_run(routes=(spec,))
    upstream = TrickleUpstream()
    async with upstream:
        w.backend.route("151.101.7.7", spec.port, upstream)  # type: ignore[arg-type]
        rest = [bytes([i]) * 65_536 for i in range(16)]
        start = commands((OLD, NEW, own(run))) + b"PACK\x00\x00\x00\x02"

        async def box_body() -> AsyncIterator[bytes]:
            yield start
            async with asyncio.timeout(5):
                await upstream.started.wait()  # the broker forwarded before the box finished
            for piece in rest:
                yield piece

        request = BoxRequest(
            method="POST",
            target=PUSH,
            source=BOX_ADDRESS,
            headers=[("x-api-key", run.token), ("transfer-encoding", "chunked")],
            stream_body=box_body,
        )
        response = await w.broker.handle(request)
        body = await collect(response)
    assert (response.code, response.status, body) == (None, 200, b"ok")
    assert upstream.received == start + b"".join(rest)


async def test_receive_pack_check_reads_only_the_command_list() -> None:
    """``check_receive_pack`` decides from the command list and pulls nothing more from the body
    before it returns; then it hands the whole body on, unchanged and in its pieces."""
    head = commands((OLD, NEW, "refs/heads/oaf/run-0123456789abcdef0123456789abcdef"))
    pieces = [head[:7], head[7:] + b"PACK", b"x" * 1000, b"y" * 1000]
    pulled: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        for i, piece in enumerate(pieces):
            pulled.append(i)
            yield piece

    stream = await check_receive_pack(body(), "run_0123456789abcdef0123456789abcdef")
    assert pulled == [0, 1], "the check read past the command list"
    assert b"".join([chunk async for chunk in stream]) == b"".join(pieces)

    async def endless() -> AsyncIterator[bytes]:
        while True:
            yield b"00ff" + b"a" * 251  # well-formed lines, never a flush

    with pytest.raises(RefRefused):
        await check_receive_pack(endless(), "run_0123456789abcdef0123456789abcdef")
    assert MAX_COMMAND_BYTES <= 1024 * 1024


# --- the exact allowlist -------------------------------------------------------------------------


async def test_git_route_refuses_other_service_and_extra_query(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    fetched = secret_fetches(w)
    refs = f"{GIT}/info/refs"
    for target, method in (
        (f"{refs}?service=git-upload-archive", "GET"),
        (f"{refs}?service=git-upload-pack&x=1", "GET"),
        (f"{refs}?service=git-upload-pack&service=git-receive-pack", "GET"),
        (f"{refs}?service=git-upload-pack;x=1", "GET"),
        (refs, "GET"),
        (f"{refs}?service=git-upload-pack", "PUT"),
        (f"{refs}?service=git-upload-pack", "DELETE"),
        (f"{refs}/?service=git-upload-pack", "GET"),
        (f"/c/ghc.github_git/{REPO}/info/refs?service=git-upload-pack", "GET"),  # no .git
        ("/c/ghc.github_git/ACME/demo.git/info/refs?service=git-upload-pack", "GET"),
        ("/c/ghc.github_git/%61cme/demo.git/info/refs?service=git-upload-pack", "GET"),
        (f"{GIT}/objects/info/packs", "GET"),  # the dumb protocol
        (f"{GIT}/git-upload-archive", "POST"),
    ):
        answer = await w.broker_call(run, target, method=method, body=b"")
        _refused(answer, "broker.path_refused")
    assert await w.forwarded("ghc.github_git") == []
    assert fetched == [], "a secret was fetched before the path check refused"
    # The four entries the template lists, each admitted.
    for target, method in (
        (f"{refs}?service=git-upload-pack", "GET"),
        (f"{refs}?service=git-receive-pack", "GET"),
        (f"{GIT}/git-upload-pack", "POST"),
    ):
        assert (await w.broker_call(run, target, method=method, body=b"")).code is None, target


async def test_api_route_refuses_git_refs_patch_on_own_repository(w: World) -> None:
    """``PATCH /repos/{repository}/git/refs/heads/main`` would move ``main`` without a push: the
    API route is exact, so it is ``broker.path_refused`` and the upstream is never called."""
    run = await w.broker_run(routes=ROUTES)
    fetched = secret_fetches(w)
    connects = len(w.backend.connects)
    for target, method in (
        (f"{API}/git/refs/heads/main", "PATCH"),
        (f"{API}/git/refs", "POST"),
        (f"{API}/git/refs/heads/{run_branch(run.run_id)}", "DELETE"),
        (f"{API}/pulls/1/merge", "PUT"),
        (f"{API}/contents/README.md", "PUT"),
        (f"{API}/branches/main/protection", "DELETE"),
        (API, "PATCH"),
        (f"{API}/pulls/", "GET"),
    ):
        answer = await w.broker_call(run, target, method=method, body=b'{"sha":"x","force":true}')
        _refused(answer, "broker.path_refused")
    assert len(w.backend.connects) == connects and fetched == []
    assert await w.forwarded("ghc.github_api") == []


async def test_api_route_refuses_other_repository_path(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    for target in (
        "/c/ghc.github_api/repos/acme/other/pulls",
        "/c/ghc.github_api/repos/acme/demo2/pulls",
        "/c/ghc.github_api/repos/acm/edemo/pulls",
        "/c/ghc.github_api/repos/other/demo/pulls",
        "/c/ghc.github_api/user/repos",
    ):
        _refused(await w.broker_call(run, target, method="GET"), "broker.path_refused")
    traversal = await w.broker_call(run, f"{API}/pulls/%2e%2e/%2e%2e/other/pulls", method="GET")
    _refused(traversal, "broker.request_form_refused")
    assert await w.forwarded("ghc.github_api") == []


async def test_api_route_number_placeholder_matches_the_raw_path(w: World) -> None:
    """``{number}`` is one raw segment of 1 to 10 digits, no leading zero, matched before any
    percent-decoding (the kernel's matcher, through ``UpstreamRoute.admits``). The new entries are
    admitted; everything near them is ``broker.path_refused`` and never reaches the upstream."""
    run = await w.broker_run(routes=ROUTES)
    pulls = f"{API}/pulls"
    admitted = (
        (f"{pulls}/17/files?per_page=100&page=2", "GET", b""),
        (f"{pulls}/9999999999/reviews?per_page=100", "GET", b""),
        (f"{pulls}/1/reviews", "POST", b'{"event":"COMMENT","body":"b"}'),
        ("/c/ghc.github_api/user", "GET", b""),
    )
    for target, method, body in admitted:
        answer = await w.broker_call(run, target, method=method, body=body)
        assert answer.code is None, (target, answer)
    sent = len(await w.forwarded("ghc.github_api"))
    assert sent == len(admitted)
    for target, method in (
        (f"{pulls}/0/files", "GET"),
        (f"{pulls}/01/files", "GET"),
        (f"{pulls}/12345678901/files", "GET"),  # 11 digits
        (f"{pulls}/1/2/files", "GET"),
        (f"{pulls}/%31/files", "GET"),  # a percent-encoded digit
        (f"{pulls}//files", "GET"),  # an empty segment
        (f"{pulls}/1/comments", "GET"),
        (f"{pulls}/1/reviews/5", "DELETE"),
        (f"{pulls}/1/reviews", "DELETE"),
        ("/c/ghc.github_api/user?x=1", "GET"),
        ("/c/ghc.github_api/users/someone", "GET"),
    ):
        _refused(await w.broker_call(run, target, method=method), "broker.path_refused")
    assert len(await w.forwarded("ghc.github_api")) == sent


async def test_api_route_refuses_unlisted_query_key(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    pulls = f"{API}/pulls"
    for target, method in (
        (f"{pulls}?page=2", "GET"),
        (f"{pulls}?head=acme:x&state=open&per_page=100", "GET"),
        (f"{pulls}?base=main", "GET"),
        (f"{pulls}?state=open", "POST"),  # the POST takes no query at all
        (f"{pulls}?=x", "GET"),
    ):
        _refused(await w.broker_call(run, target, method=method), "broker.path_refused")
    assert await w.forwarded("ghc.github_api") == []
    ok = await w.broker_call(run, f"{pulls}?head=acme:oaf/run-x&state=open", method="GET")
    assert ok.code is None


async def test_connection_route_refused_when_not_bound(w: World) -> None:
    """Not among the run's bindings, not in the grant, or a route name naming a connection other
    than the one bound: ``broker.destination_not_bound``, with no route lookup and no secret."""
    fetched = secret_fetches(w)
    unbound = await w.broker_run(routes=ROUTES, bound=[])
    _refused(
        await w.broker_call(unbound, f"{API}/pulls", method="GET"), "broker.destination_not_bound"
    )

    run = await w.broker_run(routes=ROUTES)
    w.tokens.scopes[run.run_id]["connections"].clear()  # bound at start, gone from the grant
    _refused(await w.broker_call(run, f"{API}/pulls", method="GET"), "broker.destination_not_bound")
    assert w.connections.calls == [] and fetched == []

    # A binding whose name says another connection: ``other.github_api`` bound to ``ghc``.
    from oaf_kernel.contracts.m10_runner import RouteBinding

    third = await w.broker_run(routes=ROUTES)
    tenant_id = w.tenant("A")
    w.broker.open_run(
        tenant_id,
        third.run_id,
        [RouteBinding(route="other.github_api", connection_id="ghc")],
    )
    answer = await w.broker_call(third, f"/c/other.github_api/repos/{REPO}/pulls", method="GET")
    _refused(answer, "broker.destination_not_bound")
    assert w.connections.calls == [] and fetched == []


# --- injection, headers and redaction -------------------------------------------------------------


async def test_basic_encoding_on_git_route_bearer_on_api_route(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    forged = [
        ("Proxy-Authorization", "Basic Zm9yZ2Vk"),
        ("Cookie", "session=forged"),
        ("AUTHORIZATION", f"Bearer {run.token}"),  # the token header itself, stripped too
    ]
    refs = f"{GIT}/info/refs?service=git-receive-pack"
    assert (await w.broker_call(run, refs, method="GET", headers=forged)).code is None
    assert (await w.broker_call(run, f"{API}/pulls", method="GET", headers=forged)).code is None
    secret = await w.route_secret("ghc.github_git")
    assert secret == await w.route_secret("ghc.github_api"), "one connection, one secret"
    encoded = base64.b64encode(f"x-access-token:{secret}".encode()).decode()
    (git,) = await w.forwarded("ghc.github_git")
    (api,) = await w.forwarded("ghc.github_api")
    assert git.header_values("authorization") == [f"Basic {encoded}"]
    assert api.header_values("authorization") == [f"Bearer {secret}"]
    for sent in (git, api):
        names = {n.lower() for n, _ in sent.headers}
        assert not names & {"proxy-authorization", "cookie", "x-api-key"}


async def test_connection_route_forwards_only_its_request_headers(w: World) -> None:
    """Git smart HTTP's own headers pass; anything else a box sends does not (S10-3)."""
    run = await w.broker_run(routes=ROUTES)
    sent_headers = [
        ("Git-Protocol", "version=2"),
        ("Content-Type", "application/x-git-upload-pack-request"),
        ("Accept", "application/x-git-upload-pack-result"),
        ("User-Agent", "git/2.43.0"),
        ("X-Custom-Route", "internal"),
        ("Forwarded", "for=10.0.0.1"),
        ("X-GitHub-Request-Id", "planted"),
        ("Referer", "http://broker/"),
    ]
    answer = await w.broker_call(run, f"{GIT}/git-upload-pack", body=b"0000", headers=sent_headers)
    assert answer.code is None
    (sent,) = await w.forwarded("ghc.github_git")
    names = {n.lower() for n, _ in sent.headers}
    assert {"git-protocol", "content-type", "accept", "user-agent"} <= names
    assert sent.header_values("git-protocol") == ["version=2"]
    assert not names & {"x-custom-route", "forwarded", "x-github-request-id", "referer"}


async def test_git_answers_pass_their_content_type_and_a_302_unfollowed(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    await w.upstream_answers(
        "ghc.github_git",
        headers=[("content-type", "application/x-git-upload-pack-advertisement")],
        body=b"001e# service=git-upload-pack\n0000",
    )
    answer = await w.broker_call(run, f"{GIT}/info/refs?service=git-upload-pack", method="GET")
    assert answer.header_values("content-type") == ["application/x-git-upload-pack-advertisement"]
    await w.upstream_answers(
        "ghc.github_git", status=302, headers=[("location", "https://elsewhere.test/x")]
    )
    moved = await w.broker_call(run, f"{GIT}/info/refs?service=git-upload-pack", method="GET")
    assert moved.status == 302 and moved.header_values("location") == ["https://elsewhere.test/x"]
    assert len(await w.forwarded("ghc.github_git")) == 2  # the redirect was not followed


async def test_every_secret_form_redacted_across_chunks_on_the_wire(w: World) -> None:
    """Through the real listener: each form the broker injects or encodes, split across chunk
    boundaries of a pack-typed answer, comes back redacted; the bytes around it do not change."""
    run = await w.broker_run(routes=ROUTES)
    _bind_loopback(w)
    secret = await w.route_secret("ghc.github_git")
    forms = list(injected_secret_forms(secret))
    chunks: list[bytes] = []
    for i, form in enumerate(forms):
        raw = form.encode()
        chunks += [f"<{i}>".encode() + raw[:3], raw[3:-2], raw[-2:]]
    chunks.append(b"<end>")
    w.sinks["ghc.github_git"].reply = Reply(
        200, [("content-type", "application/x-git-upload-pack-result")], chunks=chunks
    )
    server, port = await _listen(w)
    async with server:
        out = await _raw(
            port,
            f"POST {GIT}/git-upload-pack HTTP/1.1\r\nHost: b\r\nx-api-key: {run.token}\r\n"
            "Content-Length: 4\r\n\r\n0000".encode(),
        )
    assert out.startswith(b"HTTP/1.1 200 ")
    body = _dechunk(out.split(b"\r\n\r\n", 1)[1])  # framing would split a form on its own
    for form in forms:
        assert form.encode() not in body
    for marker in [f"<{i}>".encode() for i in range(len(forms))] + [b"<end>"]:
        assert marker in body


async def test_allowlist_entry_for_provider_refuses_connection_route(w: World) -> None:
    """Ruling R30 on a connection route that has its allowlist (the suite's name for this uses a
    connection route with none, which the path check refuses first; see the suite runner)."""
    prov = RouteSpec("prov", "provider", addresses=("10.1.2.3",))
    conn = replace(GH_API, addresses=("10.1.2.3",))
    run = await w.broker_run(routes=(prov, conn))
    await w.set_egress_allowlist("A", [("10.1.2.3", 443, "provider")])
    assert (await w.broker_call(run, "/c/prov/v1/x", method="GET")).code is None
    answer = await w.broker_call(run, f"{API}/pulls", method="GET")
    _refused(answer, "broker.upstream_refused")
    await w.set_egress_allowlist("A", [("10.1.2.3", 443, "connection")])
    assert (await w.broker_call(run, f"{API}/pulls", method="GET")).code is None


# --- body bounds and the listener -----------------------------------------------------------------


async def test_connection_body_ceiling_refuses_or_cuts() -> None:
    """A declared length above the ceiling is refused unread; a chunked body that passes it is
    cut, so the upstream never receives a complete request."""
    async with world(max_connection_body_bytes=4096) as w:
        run = await w.broker_run(routes=ROUTES)
        big = receive_pack((OLD, NEW, own(run))) + b"x" * 5000
        request, counted = w.request(run, PUSH, body=big)
        response = await w.broker.handle(request)
        assert (response.code, counted.reads) == ("broker.request_form_refused", 0)
        await collect(response)
        pieces = [big[:2000], big[2000:4000], big[4000:]]
        answer = await w.broker.handle(w.request(run, PUSH, pieces=pieces)[0])
        assert answer.code == "broker.request_form_refused"
        await collect(answer)
        assert await w.forwarded("ghc.github_git") == []
        ok = await w.broker.handle(w.request(run, PUSH, pieces=[big[:1000], big[1000:2000]])[0])
        assert ok.code is None  # under the ceiling, chunked: forwarded
        await collect(ok)


async def test_listener_sends_100_continue_only_after_the_refusals(w: World) -> None:
    run = await w.broker_run(routes=ROUTES)
    _bind_loopback(w)
    body = receive_pack((OLD, NEW, own(run)))
    head = (
        f"POST {PUSH} HTTP/1.1\r\nHost: b\r\nExpect: 100-continue\r\n"
        f"Content-Length: {len(body)}\r\n"
    )
    server, port = await _listen(w)
    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"{head}x-api-key: {run.token}\r\n\r\n".encode())
        await writer.drain()
        async with asyncio.timeout(2):
            interim = await reader.readuntil(b"\r\n\r\n")
        assert interim.startswith(b"HTTP/1.1 100 ")
        writer.write(body)
        await writer.drain()
        async with asyncio.timeout(2):
            final = await reader.readuntil(b"\r\n\r\n")
        assert final.startswith(b"HTTP/1.1 200 ")
        writer.close()
        refused = await _raw(port, f"{head}x-api-key: forged-token\r\n\r\n".encode())
    assert refused.startswith(b"HTTP/1.1 401 "), "a refused push was told to send its body"


# --- a real git client --------------------------------------------------------------------------


async def test_real_git_clones_and_pushes_through_the_broker(w: World, tmp_path: Path) -> None:
    """A real ``git`` clones and pushes its run branch through the real listener to
    ``FakeGitHub``, which accepts only ``Basic base64("x-access-token:<token>")``; ``main`` and
    a deletion are refused at the broker. Nothing the client wrote holds the secret in any
    form, and the scan that says so finds a planted copy (the control)."""
    spec = replace(GH_GIT, addresses=("151.101.8.8",))
    run = await w.broker_run(routes=(spec,))
    _bind_loopback(w)
    secret = await w.route_secret("ghc.github_git")
    forge = FakeGitHub(root=tmp_path / "forge")
    (tmp_path / "forge").mkdir()
    forge.add_repository(REPO)
    forge.add_token(secret, [REPO])
    main_before = forge.branches(REPO)["main"]
    branch = run_branch(run.run_id)
    box = tmp_path / "box"
    (box / "home").mkdir(parents=True)
    with forge.serve() as url:
        w.backend.route("151.101.8.8", spec.port, _Port(urlsplit(url).port or 0))  # type: ignore[arg-type]
        server, port = await _listen(w)
        async with server:
            remote = f"http://127.0.0.1:{port}{GIT}"
            git = GitClient(box, run.token)
            await git.ok("clone", "--depth", "50", "--branch", "main", remote, str(box / "repo"))
            repo = str(box / "repo")
            await git.ok("-C", repo, "checkout", "-b", branch)
            (box / "repo" / "HELLO.md").write_text("hello\n")
            await git.ok("-C", repo, "add", "HELLO.md")
            await git.ok("-C", repo, "commit", "-m", "Add HELLO.md")
            await git.ok("-C", repo, "push", "origin", branch)
            pushed = forge.branches(REPO)
            assert pushed.get(branch) == (await git.ok("-C", repo, "rev-parse", "HEAD")).strip()

            # A push above http.postBuffer (1 MiB): git probes with a flush-only POST first.
            (box / "repo" / "big.bin").write_bytes(os.urandom(3 * 1024 * 1024))
            await git.ok("-C", repo, "add", "big.bin")
            await git.ok("-C", repo, "commit", "-m", "Add big.bin")
            await git.ok("-C", repo, "push", "origin", branch)
            pushed = forge.branches(REPO)
            assert pushed.get(branch) == (await git.ok("-C", repo, "rev-parse", "HEAD")).strip()

            to_main = await git.run("-C", repo, "push", "origin", "HEAD:refs/heads/main")
            deletion = await git.run("-C", repo, "push", "origin", f":refs/heads/{branch}")
            other = await git.run("-C", repo, "push", "origin", "HEAD:refs/heads/oaf/run-zzzzzzzz")
    for refused in (to_main, deletion, other):
        assert refused[0] != 0, "git reported success for a refused push"
        assert "403" in refused[1] or "git_ref_refused" in refused[1], refused[1]
    after = forge.branches(REPO)
    assert after["main"] == main_before and after.get(branch) == pushed[branch]
    assert "oaf/run-zzzzzzzz" not in after

    forms = _all_forms(secret)
    assert scan(box, forms) == [], "the box side holds the secret in some form"
    control = tmp_path / "control"
    (control / "home").mkdir(parents=True)
    basic = f"Basic {base64.b64encode(f'x-access-token:{secret}'.encode()).decode()}"
    (control / "home" / ".netrc").write_text(f"machine broker header {basic}\n")
    assert scan(control, forms) == [control / "home" / ".netrc"], "the scan did not bite"


# --- helpers -------------------------------------------------------------------------------------


def _all_forms(secret: str) -> list[str]:
    """The secret in every form the in-box scan looks for: the broker's injected forms, each
    one's reversible encodings, and base64 of the bare token."""
    found = set(injected_secret_forms(secret)) | {base64.b64encode(secret.encode()).decode()}
    for form in list(found):
        found.update(encoded_forms(form))
    return sorted(found, key=len, reverse=True)


def scan(root: Path, forms: Iterable[str]) -> list[Path]:
    """Every file under ``root`` holding any of ``forms``."""
    needles = [f.encode() for f in forms]
    hits: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            if any(n in data for n in needles):
                hits.append(path)
    return hits


class GitClient:
    """``git`` as a box runs it: no user or system configuration, no credential helper, hooks
    off, and the broker token in the one header the broker reads it from."""

    def __init__(self, box: Path, token: str) -> None:
        self._env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(box / "home"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "oaf-bot",
            "GIT_AUTHOR_EMAIL": "bot@oaf.test",
            "GIT_COMMITTER_NAME": "oaf-bot",
            "GIT_COMMITTER_EMAIL": "bot@oaf.test",
        }
        self._config = [
            "-c",
            f"http.extraHeader=X-Api-Key: {token}",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
        ]

    async def run(self, *args: str) -> tuple[int, str]:
        process = await asyncio.create_subprocess_exec(
            "git",
            *self._config,
            *args,
            env=self._env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        async with asyncio.timeout(60):
            out, _ = await process.communicate()
        assert process.returncode is not None
        return process.returncode, out.decode(errors="replace")

    async def ok(self, *args: str) -> str:
        code, out = await self.run(*args)
        assert code == 0, f"git {args[0]} failed: {out}"
        return out


class _Port:
    def __init__(self, port: int) -> None:
        self.port = port


class TrickleUpstream:
    """An upstream that reads a chunked request body as it comes, sets ``started`` once the
    pack's first bytes are in, and answers only when the body is complete."""

    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.received = b""
        self.port = 0
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> "TrickleUpstream":
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = bytearray()
            while True:
                size = int((await reader.readuntil(b"\r\n")).split(b";")[0].strip(), 16)
                if size == 0:
                    await reader.readuntil(b"\r\n")
                    break
                body += await reader.readexactly(size)
                await reader.readexactly(2)
                if b"PACK" in body:
                    self.started.set()
            self.received = bytes(body)
            writer.write(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/x-git-receive-pack-result\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


def _dechunk(data: bytes) -> bytes:
    """A chunked body, decoded; fails on a body that is not complete chunked coding."""
    body = bytearray()
    while True:
        size_line, _, data = data.partition(b"\r\n")
        size = int(size_line.split(b";")[0], 16)
        if size == 0:
            return bytes(body)
        body += data[:size]
        assert data[size : size + 2] == b"\r\n", "not chunked coding"
        data = data[size + 2 :]


def _bind_loopback(w: World) -> None:
    for row in w.tokens.rows.values():
        row["binding"] = BrokerBinding(box_address="127.0.0.1")


async def _listen(w: World) -> tuple[asyncio.Server, int]:
    server = await serve(Listener(w.broker.handle, max_body_bytes=1 << 20), "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _raw(port: int, data: bytes, *, wait: float = 2.0) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    out = b""
    try:
        async with asyncio.timeout(wait):
            while chunk := await reader.read(65536):
                out += chunk
    except TimeoutError:
        pass
    writer.close()
    return out
