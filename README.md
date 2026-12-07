# oaf-runner

`oaf-runner` is the platform side of module M10 Runner in
[OpenAgenticFramework](https://openagenticframework.github.io/OpenAgenticFramework/). By design it
owns the boxes runs execute in, one isolated network per run, the credential broker and the platform
side of remote runners. Today it starts each run's box on a network of its own, runs the credential
broker that adds provider keys to a box's outbound calls, and runs the egress proxy: every
platform-side fetch of a tenant-supplied address goes through its address check, and operators
manage the egress allowlist through it. Remote runners are not built yet.

## Where it fits

```mermaid
flowchart LR
  API[oaf-api] -- "proxy_fetch :9000" --> RUN[oaf-runner]
  API -- "operator allowlist routes :8002" --> RUN
  RUN -- "M13 audit" --> API
  RUN --> PG[(Postgres m10_runner)]
  RUN -- "address-checked fetch" --> OUT[(Outside services)]
```

## Status

The runner starts and manages Docker boxes, checks network destinations, and brokers
credentials and outbound requests. The platform release manifest pins its image by digest.

**Testing the platform?** You do not build this repository. Install the whole platform from a
release with the [install guide](https://openagenticframework.github.io/OpenAgenticFramework/operations/install.html), and report problems on the
[main repository](https://github.com/OpenAgenticFramework/OpenAgenticFramework/issues) if you are not sure which component is at fault.

## Quick start

```bash
uv sync --frozen                       # needs SSH access to oaf-kernel
uv run pytest -q --ignore=tests/test_proxy_fetch.py --ignore=tests/test_egress_definers.py
docker build --ssh default -t oaf-runner .
```

To run it with the rest of the platform, use `docker compose up` from the
[glue repository](https://github.com/OpenAgenticFramework/OpenAgenticFramework).

## Documentation

- This component: <https://openagenticframework.github.io/oaf-runner/>
- The platform: <https://openagenticframework.github.io/OpenAgenticFramework/>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. Copyright (c) 2026 AInvirion LLC.
