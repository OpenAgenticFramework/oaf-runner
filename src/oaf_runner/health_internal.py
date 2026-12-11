# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RunnerHealth`` on the internal listener (ADR 0020): ``runner_check``, ``capacity`` and
``running_images``.

The kernel declares ``RunnerHealth`` (``contracts/m10_runner.py``, *Health (no tenant)*) as a plain
protocol with no wire declaration, and ``RunnerInternalV1`` does not carry its operations. They
are served here the same way ``RunnerInternalV1`` is -- the kernel's adapter, a service token, and
the callers the contract names, ``api`` (M17's first-run step 6 and M13's health screen) and no one
else -- under ``/internal/m10/v1/runner_check``, ``/internal/m10/v1/capacity`` and
``/internal/m10/v1/running_images``.

**No credential** (``kinds=None``, ADR 0020 point 4): no operation takes a tenant context or
returns tenant data, so a forwarded credential is refused rather than ignored. The request of the
first two is an empty object, of ``running_images`` the kernel's ``RunningImagesQuery`` (the image
digests to look for on the host); the answers are the kernel's ``RunnerCheck``, ``RunnerCapacity``
and ``RunningImages``. ``running_images`` answers 503 ``platform.unavailable`` when it cannot tell
what runs.

oaf-api calls them with ``internal_client(RunnerHealthInternalV1, ...)`` once it holds this same
declaration; the paths and the models are the kernel's, so the declaration is the only thing to
share.
"""

from typing import Protocol

from oaf_kernel.contracts.m10_runner import (
    RunnerCapacity,
    RunnerCheck,
    RunnerHealth,
    RunningImages,
    RunningImagesQuery,
)
from oaf_kernel.internal import contract, operation
from pydantic import BaseModel, ConfigDict

__all__ = ["HealthQuery", "RunnerHealthInternal", "RunnerHealthInternalV1"]


class HealthQuery(BaseModel):
    """``runner_check`` and ``capacity`` take no argument: the body is ``{}``, and anything in it
    is refused."""

    model_config = ConfigDict(extra="forbid", frozen=True)


@contract(module="m10", major=1)  # /internal/m10/v1/{runner_check, capacity, running_images}
class RunnerHealthInternalV1(Protocol):
    @operation(
        callers=frozenset({"api"}),  # M17 (first-run step 6)
        kinds=None,
        mutating=False,
        errors=(),
    )
    async def runner_check(self, request: HealthQuery) -> RunnerCheck:
        """As ``RunnerHealth.runner_check``."""
        ...

    @operation(
        callers=frozenset({"api"}),  # M13 (platform health)
        kinds=None,
        mutating=False,
        errors=(),
    )
    async def capacity(self, request: HealthQuery) -> RunnerCapacity:
        """As ``RunnerHealth.capacity``."""
        ...

    @operation(
        callers=frozenset({"api"}),  # M13 (platform health, versions)
        kinds=None,
        mutating=False,
        errors=("platform.unavailable",),
    )
    async def running_images(self, request: RunningImagesQuery) -> RunningImages:
        """As ``RunnerHealth.running_images``."""
        ...


class RunnerHealthInternal:
    """``RunnerHealthInternalV1`` over a ``RunnerHealth``."""

    def __init__(self, health: RunnerHealth) -> None:
        self._health = health

    async def runner_check(self, request: HealthQuery) -> RunnerCheck:
        return await self._health.runner_check()

    async def capacity(self, request: HealthQuery) -> RunnerCapacity:
        return await self._health.capacity()

    async def running_images(self, request: RunningImagesQuery) -> RunningImages:
        return await self._health.running_images(request)
