# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-runner``: serve the service port and the internal listener from one process."""

import asyncio
import logging

import uvicorn

from oaf_runner.app import create_app, create_internal_app
from oaf_runner.settings import SettingError, Settings

log = logging.getLogger("oaf_runner")


async def _serve(settings: Settings) -> None:
    # One address for both listeners (ruling RA3). The generator gives the runner a fixed address
    # on `internal`; its `edge` attachment is for outbound traffic only, so a wildcard bind would
    # leave these listeners reachable from `edge`, where `ui` sits. Binding is the control -- the
    # egress allowlist governs outbound and says nothing about who can reach us.
    public = uvicorn.Server(
        uvicorn.Config(
            create_app(settings),
            host=settings.bind_address,
            port=settings.port,
            log_config=None,
        )
    )
    internal = uvicorn.Server(
        uvicorn.Config(
            create_internal_app(settings),
            host=settings.bind_address,
            port=settings.internal_port,
            log_config=None,
        )
    )
    await asyncio.gather(public.serve(), internal.serve())


def main() -> int:
    """Start, or refuse with the reason in the log and a non-zero exit (ruling RA2).

    The reason is logged rather than left to a traceback: a refusal with no reason in the log is
    the failure mode that reads as a crash, and an operator meeting it cannot tell a misconfigured
    setting from a broken image.
    """
    try:
        settings = Settings()
        settings.check_startup()
        for warning in settings.startup_warnings():
            log.warning("oaf-runner: %s", warning)
    except SettingError as exc:
        log.error("oaf-runner refuses to start: %s", exc)
        return 78  # EX_CONFIG: the configuration is wrong, not the code
    except ValueError as exc:
        log.error("oaf-runner refuses to start: a setting is unset or malformed: %s", exc)
        return 78
    try:
        asyncio.run(_serve(settings))
    except SettingError as exc:
        # Raised while the listeners are built: a setting only they need (the service token the
        # box operations call M01, M09 and the broker with) is missing.
        log.error("oaf-runner refuses to start: %s", exc)
        return 78
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
