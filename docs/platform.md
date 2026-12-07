---
title: In the platform
nav_order: 3
---

# In the platform

## Module it implements

`oaf-runner` implements the platform side of **M10 Runner**:
[contract M10](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M10-runner.html).
At `v0.1.0` that is the contract's address check, platform-side fetches (`proxy_fetch`) and egress
allowlist. The program installed on other machines to run jobs is a different repository,
[oaf-remote-runner](https://openagenticframework.github.io/oaf-remote-runner/).

It calls one operation of
[M13 Observability](https://openagenticframework.github.io/OpenAgenticFramework/architecture/contracts/M13-observability.html)
(`record_installation_audit`). The M10 types and the `RunnerInternalV1` declaration it serves come
from [oaf-kernel](https://openagenticframework.github.io/oaf-kernel/).

## Who calls it, and what it calls

| With | Direction | Through | What |
|---|---|---|---|
| [oaf-api](https://openagenticframework.github.io/oaf-api/) (M4) | calls oaf-runner | Internal listener, HTTP on `:9000`, service token | `proxy_fetch` for provider key tests (`key_test`) |
| [oaf-api](https://openagenticframework.github.io/oaf-api/) (M12 gateway) | calls oaf-runner | HTTP forward to the service port `:8002` | `getEgressAllowlist`, `updateEgressAllowlist`, after the gateway's operator check |
| [oaf-api](https://openagenticframework.github.io/oaf-api/) (M13) | oaf-runner calls | oaf-api's internal listener, `http://api-internal:9000`, with the runner's service token | `record_installation_audit` for every allowlist change |
| Postgres | oaf-runner calls | Database, login `oaf_worker` | Schema `m10_runner`; the `oaf.*` functions oaf-api creates (service token check, credential kind, current subject) |
| Outside services | oaf-runner calls | HTTPS or HTTP, address-checked | The fetch `proxy_fetch` was asked for |
| [oaf-kernel](https://openagenticframework.github.io/oaf-kernel/) | imported | Library, pinned by commit | Contract types, the internal adapter, `scoped_transaction`, `oaf-migrate`, `oaf-lint`, log masking |

```mermaid
flowchart LR
  API[oaf-api]
  RUN[oaf-runner]:::me
  K[oaf-kernel<br/>library]
  PG[(Postgres)]
  OUT[(Outside)]
  ORCH[oaf-orchestrator<br/>planned caller, phase 2]
  TRIG[oaf-triggers<br/>planned caller, phase 2]
  API -- "proxy_fetch, :9000" --> RUN
  API -- "operator routes, :8002" --> RUN
  RUN -- "M13 audit, :9000" --> API
  RUN --> PG
  RUN --> OUT
  K -. import .-> RUN
  ORCH -. "start_box, stop_box" .-> RUN
  TRIG -. "proxy_fetch for watchers" .-> RUN
  classDef me fill:#2b6cb0,color:#fff,stroke:#1a4971,stroke-width:2px
```

### In docker compose

The glue repository's `compose.yaml` runs two services from the oaf-runner image, both only when the
release pins a runner:

- **`migrate-runner`**, a one-shot that applies the `m10_runner` migrations as the schema owner,
  after oaf-api's own migrations.
- **`runner`**, the service. It starts after `migrate-api`, `first-boot` and `migrate-runner`
  finish. It has a fixed address on the `internal` network (default `172.28.0.10`,
  `OAF_RUNNER_ADDRESS`), is also attached to `edge` for outbound traffic, reads its database
  password and its service token from read-only volume files, and is the only service given the
  container engine socket (for the per-run networks of phase 2).

oaf-api reaches it at `OAF_RUNNER_URL` (`:8002`) and `OAF_RUNNER_INTERNAL_URL` (`:9000`) on that
fixed address.

## Place in the phase roadmap

| Phase | Work in this repository | State |
|---|---|---|
| 1, Foundation | Address check, `proxy_fetch`, egress allowlist and its migrations; nightly kernel contract run | Built, `v0.1.0` |
| 2, Run engine | Docker backend, boxes, one network per run, sweeper, runner check and capacity; credential broker, API relay, `proxy_fetch` for jobs, injection | Planned |
| 3, Agents | Minted credentials, package mounts, credential-free routes, OAuth exchange; running cost, max spend, SigV4, broker load test | Planned |
| 4, Workflows | Two-container workflow box on Docker | Planned |
| 6, Software factory | Minted git and GitHub routes; remote-runner schema and administration API; runner gateway and remote backend; Kubernetes backend; mutual TLS box to broker, only if needed | Planned |

The platform roadmap is on the
[hub](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html), and every
component's status on [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html).
