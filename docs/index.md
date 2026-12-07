---
title: Home
nav_order: 1
---

# oaf-runner

`oaf-runner` is the platform side of module **M10 Runner** in
[OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/). By design it
owns everything about where a run executes: the boxes (the containers a run runs in) and their
backends, one isolated network per run, the box sweeper, the credential broker that lets a box use
an outside service without ever holding the secret, and the platform side of remote runners.

**Today it does one part of that: egress.** Every platform-side fetch of an address a tenant
supplied goes through this service's `proxy_fetch`, which resolves the name once, refuses private,
internal and metadata addresses unless an operator has allowlisted them, connects only to the
address it checked, and answers every refusal with the same `egress.unreachable`. The operator
manages that allowlist through two routes the API gateway forwards here.

## Where it sits

```mermaid
flowchart LR
  OP[Operator<br/>browser or API client]
  API[oaf-api<br/>gateway, M4 key tests, M13 audit]
  RUN[oaf-runner<br/>proxy_fetch, egress allowlist]:::me
  PG[(Postgres<br/>schema m10_runner)]
  OUT[(Outside services<br/>tenant-supplied addresses)]
  OP -- "/v1/operator/egress-allowlist" --> API
  API -- "forward :8002" --> RUN
  API -- "proxy_fetch :9000" --> RUN
  RUN -- "record_installation_audit :9000" --> API
  RUN -- "login oaf_worker" --> PG
  RUN -- "address-checked fetch" --> OUT
  classDef me fill:#2b6cb0,color:#fff,stroke:#1a4971,stroke-width:2px
```

In the platform's docker compose it runs as the service `runner`, at a fixed address on the
`internal` network (default `172.28.0.10`, set by `OAF_RUNNER_ADDRESS`), with its own service token.
It is also attached to `edge`, for outbound traffic only.

## Status

The runner starts and manages Docker boxes, checks network destinations, and brokers
credentials and outbound requests. The platform release manifest pins its image by digest.

## Where to go next

- [How it works](how-it-works.md): the two listeners, the address check, the fetch rules and the
  allowlist.
- [In the platform](platform.md): the M10 contract, who calls it, what it calls, and the phase
  roadmap.
- [Development](development.md): layout, set-up, tests, the image and releases.
- [Specification](SPEC.md): the full design of this repository, most of which is planned.
- The platform: [overview](https://openagenticframework.github.io/OpenAgenticFramework/),
  [how the platform works](https://openagenticframework.github.io/OpenAgenticFramework/how-it-works.html),
  [all components](https://openagenticframework.github.io/OpenAgenticFramework/components.html),
  [getting started](https://openagenticframework.github.io/OpenAgenticFramework/getting-started.html).
