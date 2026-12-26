---
title: How it works
nav_order: 2
---

# How it works

This page describes what `oaf-runner` does at `v0.1.0`: egress. The boxes, the broker and remote
runners are design, described in the [specification](SPEC.md) and summarised under
[What comes next](#what-comes-next).

## One process, two listeners

The image's command is `oaf-runner` (`oaf_runner.__main__:main`). It reads its settings, runs the
start-up checks, and then serves two FastAPI apps from one process, **both bound to one address**:

| Listener | Port | App | Serves | Who reaches it |
|---|---|---|---|---|
| Service port | `8002` | `oaf_runner.app:create_app` | `GET`/`PUT /v1/operator/egress-allowlist`, `/healthz` | oaf-api's gateway, forwarding an operator's call |
| Internal listener | `9000` | `oaf_runner.app:create_internal_app` | `POST /internal/m10/v1/proxy_fetch` (`RunnerInternalV1`) | oaf-api, with its service token |

Neither app publishes an OpenAPI document. The runner sits on two compose networks, `internal` and
`edge`; `edge` is for its outbound fetches only, so it binds to its one `internal` address rather
than to every interface. That keeps both listeners out of reach of anything on `edge`.

### Start-up refusals

The process refuses to start, logs the reason and exits with code `78` when:

- `OAF_BIND_ADDRESS` is unset, is not an IP address, or is an unspecified address (`0.0.0.0`, `::`,
  or `::ffff:0.0.0.0`), or is not one of the process's own addresses;
- `OAF_EGRESS_PLATFORM_NETWORKS` is unset, malformed, or does not cover the two fixed platform
  ranges (`172.28.0.0/16` for the compose networks, `172.30.0.0/16` for the per-run pool), every
  own address the address check would not already refuse, and the whole connected subnet of each.

A refusal with no reason in the log reads as a crash; this makes a misconfiguration readable.
Without `OAF_SERVICE_TOKEN_FILE` the process does not start at all (neither listener, so no
`proxy_fetch` either), because the allowlist routes cannot audit without the service's own token.
That case exits with a traceback rather than the logged code-78 refusal above.

## Packages

| Module | Holds |
|---|---|
| `oaf_runner/__main__.py` | The entry point: settings, start-up checks, the two servers. |
| `oaf_runner/settings.py` | `Settings` (environment variables with the `OAF_` prefix), the start-up checks, the database URL built from a password file. |
| `oaf_runner/app.py` | `create_internal_app` (mounts `RunnerInternalV1` through the kernel's adapter) and `create_app` (operator routes, health). |
| `oaf_runner/operator_routes.py` | `getEgressAllowlist` and `updateEgressAllowlist`, and the M13 audit client. |
| `oaf_runner/egress/address_check.py` | The address check: classify every address a name resolves to. |
| `oaf_runner/egress/proxy.py` | `EgressProxy.proxy_fetch`: the fetch, hop by hop, over the address check. |
| `oaf_runner/egress/allowlist.py` | The in-memory matcher, write-time validation (at most 500 entries) and the store over `m10_runner`. |
| `oaf_runner/migrations/` | Alembic revisions `0001_egress_allowlist`, `0002_allowlist_grant_oaf_worker`, `0003_boxes`, `0004_maintenance_login` (the maintenance definers move to `oaf_runner_maintenance`), `0005_no_file_link_walls`, `0006_chat_delivery_route_kind`, `0007_sweep_needs_claim` (a sweep completes only a row it holds a lease on) and `0008_narrow_bypass_reads` (the roles that bypass the tenant wall read only the columns their bodies name), run by the kernel's `oaf-migrate` as module `m10_runner`. |

## `proxy_fetch`

oaf-api calls `proxy_fetch` when it has to reach an address a tenant gave it; today that is M4's
provider key test (route kind `key_test`). The operation is declared in oaf-kernel as
`RunnerInternalV1`: caller `api` only, credential kinds `session` and `api_key`, a request body of at
most 512 KiB, and marked as carrying secrets, so neither request nor response is ever logged.

```mermaid
sequenceDiagram
  participant A as oaf-api (M4)
  participant L as oaf-runner :9000 (kernel adapter)
  participant P as EgressProxy
  participant D as DNS
  participant U as Upstream
  A->>L: POST /internal/m10/v1/proxy_fetch<br/>Service token, forwarded credential, OAF-Deadline
  L->>L: service token, caller allow-list, credential kind (kernel)
  L->>P: proxy_fetch(OutboundRequest) in the caller's tenant scope
  P->>P: route kind admitted from this caller? (key_test: api only)
  P->>P: load allowlist entries for this tenant and route kind
  loop each hop, at most 5 redirects
    P->>D: resolve the host once
    P->>P: address check on every address returned
    P->>U: connect to a checked address (SNI and Host keep the name)
    U-->>P: response or redirect
  end
  alt refused or failed, for any reason
    P-->>A: egress.unreachable (no details)
  else
    P-->>A: OutboundResponse (allow-listed headers, bounded body)
  end
```

### The address check

The check resolves a host once and classifies **every** address the name resolves to. If any one is
refused, the whole name is refused, so a second DNS answer cannot rebind the connection to
somewhere else.

1. **Always refused**, whatever the allowlist says: loopback, link-local, unspecified, multicast,
   reserved and special-purpose blocks, `fec0::/10`, the cloud metadata addresses, and the
   installation's own networks (`OAF_EGRESS_PLATFORM_NETWORKS`).
2. **Private** (RFC 1918, `fc00::/7`, `100.64.0.0/10`): refused unless an allowlist entry admits that
   address and port for this tenant and this route kind.
3. **Public**: everything else. An IPv4 destination is admitted; a genuine IPv6 destination still
   needs an allowlist entry. Without one, that IPv6 address is dropped from the host's addresses
   rather than refusing the host, so a dual-stack host is reached over its IPv4 addresses only. A
   host with nothing left is refused. Dropping applies to public IPv6 alone: one always-refused or
   unlisted private address still refuses the whole name.

An IPv6 address that embeds an IPv4 address (IPv4-mapped, NAT64, 6to4, Teredo) is classified as that
IPv4 address as well, and refused if either reading refuses it. A host spelled as a number that is
not a canonical IP literal (`0x7f000001`, `0177.0.0.1`) is refused before it is resolved.

### Fetch rules

- The socket opens to an address the check returned; the URL's host is kept for TLS SNI,
  certificate verification and `Host`. Each hop gets a fresh connection pool.
- At most 5 redirects, each re-checked. A hop to another origin drops the injected headers for
  good; a 307 or 308 to another origin is returned unresolved; 301, 302 and 303 continue as a
  body-less `GET`.
- No cookie jar, no environment proxy, and no switch that turns certificate checks off: the HTTP
  layer is `httpcore` driven directly.
- `Accept-Encoding: identity` is sent; one `gzip` or `deflate` coding is decoded within the body
  limit (4 MiB after decoding; upstream headers at most 16 KiB).
- Each connect within 5 s, the whole fetch within 20 s or the time left on the call's
  `OAF-Deadline`, whichever is less.
- **Refused and unreachable look the same** to the caller: one `egress.unreachable`. The log line
  carries the route kind and the refused range, or the exception's type; never a URL, a header or
  a body.

## The operator egress allowlist

An installation that needs the platform to reach a private address (an on-premises model server,
say) lists it here. Each entry names a target (host name, IP or range), a port, the tenants it
admits (or `all`), the route kinds it admits and a reason. It can never admit an always-refused
address or overlap the platform's own networks.

```mermaid
sequenceDiagram
  participant O as Operator
  participant G as oaf-api gateway
  participant R as oaf-runner :8002
  participant DB as Postgres (m10_runner)
  participant M as oaf-api :9000 (M13)
  O->>G: PUT /v1/operator/egress-allowlist
  G->>G: operator check (gateway's job)
  G->>R: forward with service token and the operator's credential hash
  R->>DB: verify service token: caller must be api
  R->>DB: scope the transaction to the forwarded session
  R->>DB: egress_allowlist_entries() - refuses a non-operator before the body is read
  R->>R: read and validate the body (at most 500 entries)
  R->>DB: replace_egress_allowlist(entries) - refuses overlap with platform networks
  R->>M: record_installation_audit (runner.egress_allowlist.updated)
  R->>DB: COMMIT (only after the audit succeeded)
  R-->>G: the new list
```

An audit that fails rolls the change back: no change is ever left unaudited.

## Data it owns

Schema `m10_runner`, migrated by `oaf-migrate upgrade --module m10_runner --migrations
oaf_runner.migrations` (the compose one-shot `migrate-runner`, run as the schema owner):

| Table | Scope | Contents |
|---|---|---|
| `egress_allowlist` | Installation (no `tenant_id`) | Position, target, port, all-tenants flag or tenant ids, route kinds, reason, who and when. |
| `egress_platform_networks` | Installation | The platform's own ranges, seeded with `172.28.0.0/16` and `172.30.0.0/16`, so the database itself refuses an overlapping entry. |

The list is read whole and written only through two database functions owned by the role
`oaf_egress_writer`: `m10_runner.egress_allowlist_entries()` and
`m10_runner.replace_egress_allowlist(jsonb)`. Both refuse any caller that is not an operator. The
service's own login, `oaf_worker`, holds `USAGE` on the schema, `SELECT` on the four columns the
address check needs and on `egress_platform_networks.cidr`, and `EXECUTE` on the two functions
above; it has no direct write on either table.

## Security boundaries

- **Every platform-side fetch of a tenant-supplied address** goes through the address check, and
  connects only to the address it checked.
- **No reason leaks.** Refused and unreachable are the same answer.
- **An allowlist entry for one tenant never admits another**, and no entry lifts an always-refused
  or platform address.
- **Only service `api` may call** the internal operation and the operator routes; the operator
  check is the gateway's, and the database repeats it.
- **No secret or body in a log.** Injected header values are held in the kernel's `MaskingFilter`
  for the request's life.
- **Bound to one address**, so the listeners are unreachable from `edge`.

## What comes next

The phase 2 work adds boxes on the Docker backend with one internal network per run, the sweeper,
the runner check and capacity, and the credential broker with its API relay. The compose file
already mounts the container engine socket into `runner` for that purpose; the `v0.1.0` code does
not use it. Phase 6 adds remote-runner registration and the mutual-TLS runner gateway. See
[In the platform](platform.md#place-in-the-phase-roadmap).

## Exact interfaces

- [M10 Runner contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M10-runner.html)
- [M13 Observability contract](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M13-observability.html) (the audit call)
- [ADR 0019, credential broker](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0019-credential-broker.html)
- [ADR 0020, internal service calls](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0020-internal-service-calls.html)
- [ADR 0014, tenant isolation](https://openagenticframework.github.io/OpenAgenticFramework/architecture/adr/0014-tenant-isolation.html)
- [Rulings](https://openagenticframework.github.io/OpenAgenticFramework/architecture/rulings.html)
