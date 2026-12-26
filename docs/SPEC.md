# oaf-runner — specification slice

> Section numbers below ("6.10", "8.2") refer to the platform design. The design is
> summarised in the [architecture documents](https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md):
> one contract per module, plus the ADRs that decided each shape.


This is the part of the OpenAgenticFramework design that `oaf-runner` builds. It summarises; the
authority is the contract [M10][m10], the design ([6.3][d63], [6.10][d610]) and the ADRs and rulings
named below. When this file and those disagree, they win; say so on the issue.

[m10]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M10-runner.md
[m09]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/contracts/M09-orchestrator.md
[d63]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md
[d610]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md
[arch]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/README.md
[rulings]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/blob/main/docs/architecture/rulings.md
[adr]: https://github.com/OpenAgenticFramework/OpenAgenticFramework/tree/main/docs/architecture/adr

## 1. Purpose and scope

**Owns (module M10, platform side):**

- **Boxes**: start, stop, attach and inspect the container(s) a run executes in, on a backend that
  satisfies one backend contract: Docker (phase 2), an in-memory fake remote backend (phase 2), the
  remote backend (phase 6), Kubernetes (phase 6). One internal network per run.
- **The box sweeper**: tears down boxes whose claim is stale, whose tenant is suspended or deleted, or
  that have no row — with no run credential (installation maintenance, ruling R6). The maintenance
  jobs (A86 tenancy consumer, A87, A88, the live-row check) log in as their own login,
  `oaf_runner_maintenance` (`OAF_MAINTENANCE_PASSWORD_FILE`; oaf-api#406), never as `oaf_maint`.
- **The credential broker** (ADR 0019): the only way a box reaches an outside service. It injects the
  credential on the way out, so the secret never enters the box. Plus the **API relay** that carries the
  box's calls to the public API.
- **The address check and `proxy_fetch`** (rulings R8, R18): every platform-side outbound call to a
  tenant-supplied or builder-allowed address, from any process, goes through here. From phase 1.
- **The egress allowlist** (operator, per tenant and route kind, R30).
- **Runner health**: `runner_check` (first-run step 6) and `capacity` (platform health).
- **Remote runners, platform side** (phase 6): registration tokens, runners, groups, the job claim, the
  mutual-TLS gateway at `/runner/v1`, the remote backend.

**Does not own (and must not do):**

- The run lifecycle, claims, leases, fencing, the ledger and run events: **M9** (`oaf-orchestrator`).
  M10 writes no run events; it reports box facts with `M09.report_box_state`.
- Issuing or storing broker tokens and run credentials: **M1** (`oaf-api`, ruling R1). M10 requests,
  passes and binds; it stores nothing.
- Holding secrets, the runner CA key and signing: **M3** (`oaf-api` only, R23). M10 asks per request.
- Provider routes and usage records: **M4** supplies routes; the broker writes usage through
  `M04.record_usage`. Connection routes and trust policy: **M5**.
- What runs inside a box (the box agent, the step executor, the code runner): `oaf-box` and
  `oaf-engines`. The program installed on other machines: `oaf-remote-runner`.
- Screens (runners pages, setup step 6, health): `oaf-ui` over the public API.
- Refusing "enters the box" connections for remote targets **at publish**: M6 and M8. The claim-time
  refusal is M10's.

## 2. Modules and design sections

| Piece | Design | Contract | ADRs and rulings |
|---|---|---|---|
| Boxes and backends | [6.10][d610] the box | [M10 section 2][m10] *Boxes*, *Backend contract* | 0019 (one network per run), 0004 (two-container box), 0002 rules 5 and 11, 0006, 0014 *Runner* |
| Sweeper | 6.10 | [M10 *The box sweeper*][m10] | R6, fix I9 |
| Broker and API relay | [6.3][d63] the credential broker | [M10 section 3 *The broker*][m10] | 0019, 0001 rules 7–8, R1, R2, R3, R22; phase 2 Gaps G4 (relay) |
| Address check, `proxy_fetch`, allowlist | 6.9, 6.10 | [M10 *The address check*, *Platform-side fetches*, *Egress allowlist*][m10] | R8, R18, R28, R30 |
| Health | 6.15 step 6 | [M10 *Health*][m10] | phase 2 Gaps G21 (ten problem codes) |
| Remote runners (platform side) | 6.10 remote runners | [M10 *Remote runners*, *The remote-runner endpoint*][m10] | 0017, 0022, L28, L33 |

## 3. Diagrams

### Where it sits

```mermaid
flowchart LR
  subgraph platform[Platform network]
    API[oaf-api<br/>M1 M3 M4 M5 M12 M13 M18]
    ORCH[oaf-orchestrator<br/>M9]
    TRIG[oaf-triggers<br/>M11]
    RUN[oaf-runner<br/>boxes, sweeper, proxy_fetch, gateway]
    PG[(Postgres<br/>m10_runner)]
  end
  subgraph runnet[One internal network per run, no host address]
    BOX[Box<br/>engine or step executor]
    BRK[broker :8080<br/>API relay :8081]
  end
  OUT[(Outside services)]
  REM[oaf-remote-runner<br/>on another machine]

  ORCH -- start_box / stop_box / attach_box --> RUN
  RUN -- report_box_state, claim_is_current, get_run_pins --> ORCH
  API -- proxy_fetch (key tests, MCP, OAuth, webhooks) --> RUN
  TRIG -- proxy_fetch (watcher polls) --> RUN
  RUN -- broker tokens, credentials, routes, usage, audit --> API
  RUN --> PG
  RUN -- creates --> runnet
  BOX -- /c/route/... + broker token --> BRK
  BOX -- /v1/... + run token --> BRK
  BRK -- injected credential, address-checked --> OUT
  BRK -- relay, no credential added --> API
  RUN -- address-checked fetch --> OUT
  REM -- mutual TLS /runner/v1 --> RUN
```

### A run's box, start to end

```mermaid
sequenceDiagram
  participant O as oaf-orchestrator (M9)
  participant R as oaf-runner (M10)
  participant I as oaf-api (M1, M3, M4, M5)
  participant B as broker
  participant X as box
  O->>R: start_box(ctx=run credential, BoxSpec)
  R->>I: get_provider_route / route_specs (route table, R3)
  R->>R: create per-run network (isolated, subnet from OAF_BOX_SUBNET_POOL)
  R->>I: issue_broker_token
  R->>X: start box (run token + fencing on tmpfs /run/oaf, OAF_BROKER_TOKEN)
  R->>I: bind_broker_token(box address)
  R-->>O: Box(running)
  X->>B: /c/prv_x/v1/chat + broker token
  B->>I: resolve_broker_token (cached ≤ 60 s)
  B->>I: credential_for_broker_provider(run, provider) (≤ 60 s)
  B->>B: address check, strip incoming credentials, inject
  B-->>X: response (headers by allow-list, injected value redacted)
  B->>I: record_usage(run hash, version_ref from grant)
  O->>R: stop_box(ctx=run credential)
  R->>B: drain in-flight calls (≤ 10 s), write their usage
  R->>R: destroy box and network
  R->>I: revoke_broker_tokens
  R-->>O: done (then M9 revokes run credential and minted credentials)
```

### `proxy_fetch` and the address check

```mermaid
sequenceDiagram
  participant C as caller (oaf-api or oaf-triggers)
  participant P as proxy_fetch
  participant D as DNS
  participant U as upstream
  C->>P: OutboundRequest (ctx: session, api_key or job, or none in oauth_exchange)
  P->>D: resolve host once
  P->>P: refuse if ANY address is private, loopback, link-local, metadata, CGNAT, multicast, unspecified, platform-internal (IPv4 embedded in IPv6 checked as IPv4) unless allowlisted for this tenant and route kind
  P->>U: connect to the checked IP (SNI = original host)
  U-->>P: 30x?
  P->>P: re-check each hop (≤ 5), cross-origin hop drops Authorization, cookies, injected headers, no 307/308 across origins
  P-->>C: response, or egress.unreachable (refused and unreachable look the same)
```

### Box states (`m10_runner.boxes.status`)

```mermaid
stateDiagram-v2
  [*] --> creating: start_box
  creating --> running: backend started
  running --> stopping: stop_box, stale claim, tenant suspended or deleted
  creating --> stopping: start failed
  stopping --> gone: backend object destroyed (complete_box_sweep, under a live sweep lease)
  running --> gone: stop_box completes
  gone --> [*]
```

### Remote runner and job (phase 6)

```mermaid
stateDiagram-v2
  state "Runner" as RN {
    [*] --> idle: register (one-time token)
    idle --> busy: poll returns an assignment
    busy --> idle: job ends
    idle --> offline: no request for 45 s
    busy --> offline: no request for 45 s (leases expire, box reported lost)
    offline --> idle: next request
    idle --> revoked: removeRunner / ephemeral job ended
    busy --> revoked: removeRunner
  }
```

## 4. Interfaces

### Produces

Internal operations (`oaf_kernel.contracts.m10`, `/internal/m10/v1/…`; ADR 0020). Boxes never route
to the internal listener.

| Operation | Callers | Kinds | Phase | Contract |
|---|---|---|---|---|
| `Boxes.start_box`, `stop_box`, `attach_box`, `get_box` | oaf-orchestrator | run | 2 | [M10 *Boxes*][m10] |
| `Boxes.check_runner_labels` | oaf-api (M6, M8, M14) | session, api_key, delegation | 2 (real rows 6) | [M10 *Boxes*][m10] |
| `RunnerHealth.runner_check`, `capacity` | oaf-api (M17, M13) | none | 2 | [M10 *Health*][m10] |
| `EgressFetch.proxy_fetch` | oaf-api (M4 from phase 1; M5 phase 3; M12 phase 5), oaf-triggers (M11) | session, api_key (1); job (2); none in mode `oauth_exchange` (3); run for route kind `mint` from oaf-api (6) | 1 | [M10 *Platform-side fetches*][m10] |
| `RemoteRunners.*` (`create_registration_token`, `list_runners`, `update_runner`, `remove_runner`, `create_runner_group`, `update_runner_group`, `delete_runner_group`) | oaf-api (gateway forward) | session, api_key; session (operator) | 6 | [M10 *Remote runners*][m10] |
| `RunnerBackend` (`create_network`, `create_box`, `destroy_box`, `list_boxes`, `probe_isolation`) | internal to M10 | — | 2 | [M10 *Backend contract*][m10] |

Public operations (served here, routed by M12's gateway in `oaf-api`; operator checks are the
gateway's, ruling N2):

| operationId | Path | Phase |
|---|---|---|
| `getEgressAllowlist`, `updateEgressAllowlist` | `GET`/`PUT /v1/operator/egress-allowlist` | 1 |
| `createRunnerRegistrationToken`, `listRunners`, `getRunner`, `updateRunner`, `removeRunner` | `/v1/runner-registration-tokens`, `/v1/runners…` | 6 |
| `createRunnerGroup`, `listRunnerGroups`, `updateRunnerGroup`, `deleteRunnerGroup` | `/v1/runner-groups…` | 6 |
| `createInstallationRunnerRegistrationToken`, `listInstallationRunners`, `updateInstallationRunner`, `removeInstallationRunner`, `createInstallationRunnerGroup`, `updateInstallationRunnerGroup`, `deleteInstallationRunnerGroup` | `/v1/operator/runner…` | 6 |

Other surfaces ([M10 section 3][m10]):

- **The broker** (`:8080`, on each per-run network, not under `/v1`): `/c/<route>/…` only. Route kinds
  `header`, `sign_sigv4` (phase 3), `credential_free` (phase 3), `minted` (phase 6).
- **The API relay** (`:8081`, phase 2 Gaps G4): forwards only `/v1/…` to `OAF_PUBLIC_API_URL`, adds no
  credential, refuses a broker token and `CONNECT`.
- **The runner gateway** (`/runner/v1`, its own hostname, mutual TLS; phase 6): `register`, `renew`,
  `poll`, `heartbeat`, `forward/…`.
- **Events** (module outbox `m10_runner.outbox`, R10): `runner.runner.registered`,
  `runner.runner.went_offline`, `runner.runner.came_online`, `runner.runner.revoked`,
  `runner.label.mismatch_flagged`, `runner.box.swept`, `runner.broker.refused`. No run events.
- **Definers** written and migrated here: `m10_runner.on_tenant_lifecycle(uuid)` (A86),
  `m10_runner.claim_box_sweep(int)` (A87), `m10_runner.complete_box_sweep(uuid)` (A88),
  `m10_runner.read_outbox`, `m10_runner.enqueue_event_job`, `m10_runner.purge_tenant_rows` (phase 2);
  `oaf.consume_runner_registration(text)` (A37), `oaf.assign_remote_job(uuid)` (A38) and the five
  gateway definers `m10_runner.resolve_runner_channel`, `record_runner_contact`,
  `rotate_runner_fingerprint`, `complete_remote_job`, `mark_offline_runners` (A112–A116, owner
  `m10_runner_gateway`; phase 6).
- **Errors**: `box.*`, `runner.*`, `runner_group.*`, `broker.*` (with an `oaf-broker:` message),
  `egress.unreachable`, `egress.allowlist_entry_invalid` — [M10 section 5][m10], each in `en` and `es`.

### Consumes

| Call | From | Why |
|---|---|---|
| `M01.issue_broker_token`, `bind_broker_token`, `revoke_broker_tokens`, `resolve_broker_token`, `bind_run_credential` | oaf-api | broker token life (R1); runner-bound credentials (phase 6, fix I10) |
| `M01.authorize`, `M01.require_operator` | oaf-api | runner administration (phase 6) |
| `M03.credential_for_broker`, `credential_for_broker_provider`, `mint_for_run`, `injection_for_run`, `sign_runner_certificate` | oaf-api | per-request credentials (≤ 60 s cache), minted ≤ 1 h, injection, runner certificates |
| `M04.get_provider_route`, `record_usage`, `get_prices`, `get_run_spend` | oaf-api | provider routes (no secret handle, R22); usage of record (R2); max spend: a call reserves its ceiling at `get_prices` (held per run 60 s, oaf-runner#74) before it is forwarded, its cost is the `estimated_cost` `record_usage` answers, and the run's total starts from `get_run_spend` plus the spend journal's uncertain reservations (P3-5e) |
| `M05.route_specs`, `package_mounts`, `get_trust_policy` | oaf-api | connection routes; extension mounts; trust root (R15) |
| M05 MCP server route (not yet in the contracts; oaf-runner#77) | oaf-api | a pinned MCP server's registered endpoint and its connection's injection (R29), for the broker route `mcps_<id>`; until served, every MCP route is `broker.destination_not_bound` |
| `M09.report_box_state`, `claim_is_current`, `get_run_pins` | oaf-orchestrator | box facts; the sweeper's lease check (definer `oaf.claim_is_current`, no credential); package pins |
| `M13.record_audit`, `record_installation_audit` | oaf-api | audit, asynchronous for broker secret use |
| `M18.get_installation_object_for_run` | oaf-api | extension archives for box start |
| `M18.create_run_file`, `get_file`, `issue_download_link` (`FilesInternalV1`), then the link's `PUT` or `GET` | oaf-api | the workspace snapshot's store and restore, under the run credential (oaf-kernel#181) |
| Events `tenancy.tenant.suspended`, `.deleted` (M2); `vault.secret.changed` (`what = "value"`), `vault.secret.deleted` (M3); `identity.broker_token.revoked` (M1) | outboxes in oaf-api | stop the tenant's boxes; drop broker cache entries |

## 5. Data it owns

Schema `m10_runner` (ADR 0010). Tenant tables carry `tenant_id` with RLS `ENABLE` and `FORCE` and one
pinned policy (ADR 0014); installation tables have no `tenant_id` and are written only through
operator-authorised paths. **No M10 table admits the `job` credential.** No foreign key leaves the schema.

| Table | Scope | Phase |
|---|---|---|
| `egress_allowlist` (target, port, `tenants` or `all`, `route_kinds`, reason, by, at) | installation | 1 |
| `boxes` (run, fencing, backend, runner, image digest, limits, status, network, address, exit reason) | tenant | 2 |
| `box_routes` (route name, connection, kind, upstream, injection rule, method and path limits) | tenant | 2 |
| `outbox` | tenant | 2 |
| `runners`, `installation_runners`; `runner_registration_tokens`, `installation_runner_registration_tokens`; `runner_groups`, `installation_runner_groups`; `remote_jobs` | tenant and installation | 6 |

Not M10's: broker tokens (`oaf.broker_tokens`, M1), the runner CA key (M3). Images are platform images
pinned by digest per release (ADR 0021); tenants bring none.

## 6. Security rules

- **Credential order** (design 6.3): brokered if possible; else minted (≤ 1 h) through M3; injected only
  for a connection a tenant admin marked "enters the box", local backends only (ADR 0017 point 12,
  L28). Only M10 injects. An injected secret is written to the box's tmpfs and nowhere else.
- **Broker token**: issued by M1 (R1), bound to the box's source address (or the runner's mutual-TLS
  identity), refused until the binding is recorded, dead at run end and with its claim. When the run
  credential hash it resolves to is dead, every route answers `broker.run_ended`.
- **Broker refusals** with their own status and an `oaf-broker:` message: no or forged token (401), run
  ended (401), unbound destination (403), upstream refused (403), other source (403), `CONNECT`,
  absolute-form and anything outside `/c/` (403), `..` and encoded forms (403), method or path limits
  (403), max spend (403). Unauthenticated requests are refused before the body is read; header size is
  capped; refusals are rate-limited per source and logged without bodies.
- **Stripping and redaction**: every incoming credential header (broker token, `Authorization`,
  `x-api-key`, `Proxy-Authorization`, cookies) is stripped case-insensitively, with duplicates, before
  injection; response headers pass by allow-list; responses are scanned for the exact injected value.
- **Address check** on every connection the broker or `proxy_fetch` opens (R18); the broker never
  follows a redirect; `proxy_fetch` follows ≤ 5, re-checking each, and drops credentials on a
  cross-origin hop; mode `oauth_exchange` and route kind `oauth` (the token refresh,
  oaf-kernel#187) follow none.
- **Isolation**: no host mounts, privileged mode or host network; unprivileged; `NET_RAW` dropped; no
  route to the database, the internal listeners, the host or another box. A host that cannot use the
  isolated network mode needs a firewall rule dropping box subnets' traffic to the host. Workflow box
  (P4-4d, `backends/docker_workflow.py`): two containers from the one workflow image on one tmpfs
  scratch volume at `/scratch` (owned `10002:10001`, `0750`, bounded); the executor (`10001:10001`)
  on the run's network with the broker and run tokens and the workflow's pinned packages and
  connection routes, as an agent box; the code container (`10002:10002`, `oaf-coderunner`) with no
  token, an empty environment and `--network none`; both with every hardening above. A per-box
  random channel secret goes into each container's own `/run/oaf/channel_secret` (`0400`) through
  the exec writer's stdin, before the executor's run token. The two containers and the volume are
  removed together by `stop_box` and the sweeper; a workflow box has no `/w` workspace.
- **Tenant wall**: the sweeper's definers return `(box_id, backend_ref, reason)` only; health and the
  operator runner list carry no tenant data; the broker token cache never crosses tenants (ADR 0014 open
  bug class); an allowlist entry for tenant A never admits tenant B.
- **Remote runners** (phase 6): identity from a client certificate chained to the runner CA and the
  fingerprint recorded on the runner row; tenant and scope from the token row, never the request; a
  token is accepted only on the channel of the runner it is bound to.

## 7. Non-functional requirements

| What | Value | Source |
|---|---|---|
| Broker added latency | p95 ≤ 10 ms on a cache hit, ≤ 40 ms on a miss | ADR 0019 Decision 7 |
| Broker caches (token lookups, credentials) | TTL ≤ 60 s; invalidated on run end, revocation, rotation | ADR 0019 rule 7 |
| `stop_box` drain | ≤ 10 s, then cut, usage written either way | M10 *Boxes* |
| Sweeper | every 10 s; a stale or row-less box gone within two passes | P2-2 |
| Box limit defaults | CPU 1, memory 1,024 MB, disk 2,048 MB, run time 3,600 s | phase 2 Gaps G11 |
| Box limit maximums | CPU 4, memory 8,192 MB, disk 20,480 MB, run time 7 days | phase 2 Gaps G11 |
| Per-run subnets | `OAF_BOX_SUBNET_POOL`, default `172.30.0.0/16` in `/28`s (4,096 networks) | phase 2 Gaps G16 |
| Runner identity on the daemon | `OAF_RUNNER_ID`, default `local`; runners sharing one Docker daemon must each set their own (the sweeper removes only its own runner's boxes and networks, and adopts managed ones with no runner label) | P2-2 |
| Minted credentials | ≤ 1 h; GitHub tokens re-minted when < 300 s remain | design 6.3; P6-1d |
| `proxy_fetch` redirects | ≤ 5 | M10 |
| Code container | `--pids-limit 128`; half the box's CPU and memory (the executor the rest); disk split: scratch volume half, each `/tmp` a quarter | P4-4d |
| Registration token | 1 h, single use, shown once, sha256 stored, `oaf_rrt_` prefix | ADR 0017; P6-1b |
| Runner certificate | 7 days, ECDSA P-256, renewed under half-life; previous fingerprint kept ≤ 24 h | ADR 0017 |
| Poll / heartbeat / offline | hold ≤ 30 s (2 s backstop); heartbeat 10 s; offline after 45 s silent; sweeper 5 s | ADR 0017 |
| Remote detection | p99 ≤ 60 s with 200 idle runners | P6-1j |

## 8. Decisions that bind it

- **ADR 0019** — a small own proxy with connection-scoped routes and a broker-only, run-scoped,
  source-bound token; one network per run.
- **ADR 0017** — remote runners: outbound HTTPS long-poll over mutual TLS, certificate identity from a
  one-time token, jobs claimed in Postgres.
- **ADR 0022** — the remote-runner program (its own repository).
- **ADR 0004** — the code node runs in a second, token-less container with no network.
- **ADR 0002** rules 5 and 11 — packages mounted read-only with a runner-supplied trust root;
  `credential_free` routes. Rule 10 — a pinned MCP server is reached only through its broker route
  `mcps_<id>` (`OAF_ROUTE_MCPS_<ID>`): `POST` to its registered endpoint, its secret injected at the
  broker, address check route kind `mcp` (oaf-runner#77).
- **ADR 0001** rules 7–8 — the broker is the usage of record; SigV4 signing for Bedrock in the broker.
- **ADR 0006** — boxes reach files only through the API; extension archives through M18.
- **ADR 0010** — schema `m10_runner`; `oaf-migrate` per module, after `oaf-api`'s.
- **ADR 0012** — Kubernetes in phase 6 after the phase 5 probe (the spend is a deployment decision, D7, still open).
- **ADR 0014** *Runner* — boxes and broker tokens inside the tenant wall; the open bug class.
- **ADR 0020** — internal calls with a per-service token; boxes never reach `:9000`.
- **R1** M1 issues the broker token. **R2** the broker records usage with the forwarded run hash.
  **R3** M10 owns the route table. **R6** work with no user is a job or maintenance. **R8, R18** every
  outside fetch through the egress proxy. **R22** provider keys per request, refused outside the run's
  scope. **R28** `oauth_exchange` mode. **R30** allowlist per tenant and route kind. **L28** no
  injection on remote runners. **N2** (phase 1) the operator check is the gateway's.

## 9. Open questions touching this repository

- M10 OQ 2 (run token delivery) — ruled in phase 2 Gaps G4: tmpfs `/run/oaf`, through the API relay;
  written into M10 by P2-0h.
- M10 OQ 5 (`attach_box`) — ruled in G17: only a live box at the current fencing; else `None`.
- M10 OQ 6 (network-per-run cost) — ruled in G16; measured in P2-2.
- M10 OQ 7 (native macOS jobs, TLS-intercepting proxies) — phase 6 Gaps G16: unsupported.
- Phase 2 G9: M5 does not exist in phase 2; connection routes come from the kernel M05 fake.
- Phase 2 G24: usage of record starts in phase 2 (P2-2b), not phase 3.
- Phase 3 gap 11: IMAP/SMTP cannot be brokered; `imap_smtp` is injection-only and refused on remote runners.
- Phase 3 gap 28: minted credentials have no phase 3 built-in user.
- Phase 6 G1: GitHub tokens are minted and delivered brokered (`minted` route kind).
- Phase 6 G8: the box → broker hop on Kubernetes is encrypted by the CNI, checked fail-closed
  (`cni_encryption_missing`); mutual TLS (P6-4e kernel, P6-4f here) only if that fails.
- Phase 6 G11 and G13: five gateway definers; tenant runners in a group take only that group's work.
- Open decision D7: the phase 5 cluster probe P5-13 that P6-4 waits on is a spend decision.
