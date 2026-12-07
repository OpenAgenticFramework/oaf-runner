---
title: Development
nav_order: 4
---

# Development

## Layout

```text
src/oaf_runner/
  __main__.py               the oaf-runner entry point: settings, start-up checks, two listeners
  app.py                    create_app (:8002) and create_internal_app (:9000)
  operator_routes.py        GET/PUT /v1/operator/egress-allowlist and the M13 audit client
  settings.py               OAF_* settings and the start-up refusals
  egress/address_check.py   the address check
  egress/proxy.py           proxy_fetch
  egress/allowlist.py       allowlist matcher, validation and store
  migrations/versions/      0001_egress_allowlist .. 0004_maintenance_login (schema m10_runner)
tests/                      address check, proxy rules, start-up and bind; proxy_fetch and the
                            database functions against a real Postgres
scripts/db_setup.sh         prepares a Postgres for the database tests from a pinned oaf-api image
ci/oaf-api-image            the oaf-api image (by digest) and commit the database tests use
Dockerfile                  the service image
.github/workflows/
  test.yml                  lint, format, types, oaf-lint, unit tests; db-tests against postgres:16
  image.yml                 builds the image; pushes it to the private registry on main and tags
  kernel-contract.yml       the whole suite against a named oaf-kernel commit, nightly and on dispatch
```

## Set up

Python 3.12 and [uv](https://docs.astral.sh/uv/). oaf-kernel is a private git dependency, so
`uv sync` needs SSH access to the `oaf-kernel` repository.

```bash
uv sync --frozen
```

## Lint, format and types

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run oaf-lint src        # the kernel's data-access lint
```

## Test

Tests that need no database (this is what the `test` CI job runs):

```bash
uv run pytest -q --ignore=tests/test_proxy_fetch.py --ignore=tests/test_egress_definers.py
```

The database tests need a Postgres 16 prepared the way an install prepares it: oaf-api's bootstrap
and migrations from the pinned oaf-api image, then this repository's `m10_runner` migrations, run by
that image's `oaf-migrate` so its guard checks them. With a Postgres 16 of your own whose superuser
is `postgres`/`postgres`:

```bash
scripts/db_setup.sh "$(sed -n 's/^image=//p' ci/oaf-api-image)" 127.0.0.1 <port> "$PWD/.secrets"
CI=true OAF_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:<port>/oaf \
  OAF_TEST_SECRETS_DIR="$PWD/.secrets" uv run pytest -q
```

The password files bootstrap writes stay in the directory you name and are never copied into an
image. Database and contract runs are expected to show 0 skipped.

### The box tests that need a real Docker daemon

The isolation names of `M10BackendSuite` assert what a process **inside** a box can reach, which
needs a container. They carry the `docker` marker and are **deselected** by every other run
(`addopts = -m 'not docker'` in `pyproject.toml`), so the default count shows them as deselected
rather than skipped. On a Docker host — `the build host` or `the runner host`, never `the coordinator host`:

```bash
uv run pytest tests/contract/test_m10_real.py -m docker -v
```

They pull a small probe image (`busybox:1.36`, or `OAF_TEST_BOX_IMAGE`) and cut their networks from
`172.31.240.0/20` (`OAF_TEST_BOX_SUBNET_POOL`), not from the runner's own pool, so a failed run
cannot collide with a live runner on the same host. Selected with `-m docker` and no daemon, they
**fail** rather than skip: the run was asked for on purpose, so "no daemon" is a result nobody got.

Everything else about the Docker backend — the whole of the hardening, the subnet pool, the tmpfs
files, the start order and the teardown — is in `tests/boxes`, which answers the Docker Engine API
over HTTP and needs no daemon. Those read the body the backend actually sends, so they say what it
asks for; only the run above says whether the kernel honours it.

## Run it

The service needs a prepared database, oaf-api's internal listener and a service token, so the
practical way to run it is the whole platform: `docker compose up` from the glue repository, as in
[getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html).
The settings it reads (prefix `OAF_`):

| Variable | Meaning |
|---|---|
| `OAF_BIND_ADDRESS` | Required. The one address both listeners bind to; never an unspecified address. |
| `OAF_EGRESS_PLATFORM_NETWORKS` | Required. JSON list of the installation's own networks; must cover `172.28.0.0/16` and `172.30.0.0/16`. |
| `OAF_SERVICE_TOKEN_FILE` | This service's token, for calls to oaf-api's internal listener. |
| `OAF_API_INTERNAL_URL` | oaf-api's internal listener (compose: `http://api-internal:9000`). |
| `OAF_FILES_CONTENT_URL` | Where the runner sends a workspace snapshot's upload and download links (M18's content routes): oaf-api's service port as the runner reaches it, default `http://api:8000`. Only the link's path and query are kept. |
| `OAF_DATABASE_HOST`, `_PORT`, `_NAME`, `_USER`, `_PASSWORD_FILE` | The database; the login is `oaf_worker`. |
| `OAF_MAINTENANCE_PASSWORD_FILE` | The password file of the maintenance login, `oaf_runner_maintenance` (bootstrap writes `oaf_runner_maintenance.password`). Same host, port and database as above. Unset, the sweeper's row pass and the tenancy consumer do not run. |
| `OAF_PORT`, `OAF_INTERNAL_PORT` | Default `8002` and `9000`. |

## Build the image

```bash
docker build --ssh default -t oaf-runner .
```

The build fetches oaf-kernel through the BuildKit SSH mount, so no key is ever written into a
layer; CI checks that a build without the mount fails. The image runs as an unprivileged user
(uid 10001) and exposes `8002` and `9000`.

## Releases and tags

A release is a `v*` tag, created by a maintainer. The `image.yml` workflow builds every pull request
and, on a push to `main` or a tag, pushes `ghcr.io/openagenticframework/oaf-runner` to the
organisation's private registry, prints the digest and smoke-tests the pushed image. A platform
release then pins that image **by digest** in the glue repository's `release.yaml`; `v0.1.0` is
pinned in platform release `v0.1.0`. The package version in `pyproject.toml` (`0.0.1`) has not
followed the tag.

oaf-kernel is pinned by commit in `[tool.uv.sources]`; a pin change is its own pull request.
`kernel-contract.yml` runs this repository's whole suite against a named kernel commit nightly
(03:30 UTC) and on dispatch, which is what the kernel's release gate reads.

## Design rules

These hold for every change in this repository. A change that cannot keep one of them is a design question, not a patch.

1. **No secret ever enters a box**, except a connection a tenant admin marked "enters the box", injected
   at start on a local backend only, and gone with the box. Brokered first, minted (≤ 1 h) second,
   injected last. **Only M10 injects.** Remote runners never get an injected secret.
2. **The broker token is not a platform credential.** M1 issues it; M10 holds it only in transit and
   caches lookups ≤ 60 s. It is refused until its binding to the box address (or runner id) is
   recorded. No platform endpoint accepts it; the broker accepts nothing else.
3. **A box has no host mounts, no privileged mode, an unprivileged user, `NET_RAW` dropped,
   `no_new_privs`, a read-only root, default seccomp**, and one internal network per run with no host
   address. It reaches nothing but the broker and the API relay. Platform images only, pinned by digest.
4. **Every outbound connection to a tenant-supplied or builder-allowed address passes the address
   check** and connects only to the address it checked. The broker never follows a redirect. Refused
   and unreachable look the same (`egress.unreachable`). An allowlist entry admits only its tenants and
   route kinds.
5. **Run end order is M9's:** `stop_box` drains in-flight broker calls (≤ 10 s) and writes their usage
   before it returns; M9 revokes credentials after. Teardown without a run credential is the sweeper's
   job, through M10's own definers, with no tenant data returned.
6. **No tenant data crosses tenants**, in a cache, a sweeper result, a health count, an operator list or
   a log. Hold per-run and per-job state in one object dropped at its end.
7. **Never log a body or a secret.** Refusals log the route kind and the refused range only. Telemetry
   carries ids, timings and counts only.
8. **Contracts are design.** `M10BackendSuite` is one suite for every backend; a backend that needs the
   suite changed needs a contract change first.
