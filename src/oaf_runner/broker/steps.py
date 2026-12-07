# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run's model limits, enforced by the broker on provider routes (oaf-runner#64).

An engine counts its own model calls and refuses any model but the pinned one inside the box
(engine A's step gate, the minimal engine's ``StepBudget``). A process in the box that reaches the
broker with the broker token skips both. So the broker holds the same two limits per run and
applies them to every call it forwards on a provider route, whatever sent it:

* **The pinned models** (ADR 0001 rule 6, "no silent model switch"): a model call must name one of
  the ``(provider_id, model_name)`` pairs the run's frozen definition pins, its model and its
  resolved fallback list -- the kernel's ``pinned_models``, the same set M9 admits in
  ``run.llm_call.started`` -- on the provider of the route it was sent on. A call that names no
  model the broker can read, or names it twice, is refused the same way: what cannot be checked is
  not forwarded.
* **``max_steps``**: a step is one model call (M07 *The minimal engine*; engine A's gate). The
  broker counts the steps it forwards for the run and refuses the call past the limit
  (403 ``broker.max_steps_reached``). The limit is the engines' own rule: the run's
  ``limits.max_steps``, else the definition's, else :data:`DEFAULT_MAX_STEPS`. The count starts
  at ``BoxSpec.model_calls_used`` (oaf-kernel#179), M9's count of the run's
  ``run.llm_call.started`` events at box start, every earlier box included, so a run restarted in
  a new box does not get its steps back. A model it does not pin is refused with 403
  ``broker.model_not_pinned``.

**Where the limits come from.** ``BoxSpec.engine_spec``, which M9 builds from M6's frozen
definition and hands to ``start_box`` over the internal listener; the runner passes the two limits
to the broker when it opens the run. Nothing the box sends sets or changes them.

**Fail closed** (oaf-runner#64 round 1). A run with provider routes always has limits: M9's
diagnostic box, which runs no frozen definition, gets :meth:`ModelLimits.diagnostic` (at most
:data:`DIAGNOSTIC_MAX_STEPS` model calls, any model of the providers its scope binds, since its
script names the model it tests); M9's system box (a knowledge ingestion run, oaf-runner#87) gets
:meth:`ModelLimits.system` (any model of its scope's one embedding provider, at most
:data:`SYSTEM_MAX_CALLS` calls); ``start_box`` refuses any other box with a provider route and no
engine spec, and the broker refuses a provider call of a run it holds no limits for.

**What a model call is**, per provider protocol, from the method, the path under the route and the
body. Only ``POST`` generates; anything else is not a model call and is neither checked nor counted
(``GET`` of a model listing).

* ``anthropic_messages``: every ``POST``; the model is the body's ``model``. ``…/count_tokens``
  is checked but not counted, as engine A's gate does: it counts a prompt and generates nothing.
* ``gemini``: the model is in the path, ``…/models/<model>:<method>``; ``countTokens`` is checked
  but not counted. A ``POST`` with no model in its path is refused.
* ``bedrock_converse`` (P3-5e, signed by the broker): the model is in the path,
  ``/model/<model id>/<operation>``, percent-decoded (a model id's ``:`` arrives as ``%3A``);
  ``count-tokens`` is checked but not counted. A ``POST`` with no model in its path is refused.
* ``openai_chat``, and any protocol not named here: every ``POST``; the model is the body's
  ``model``.

So a call that generates without naming a model at the top of its body (a batch, a file upload)
is refused, not counted as one step.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any
from urllib.parse import unquote

from oaf_kernel.contracts.m06_agents import AgentLimits, FrozenAgent, pinned_models

__all__ = [
    "DEFAULT_MAX_STEPS",
    "DIAGNOSTIC_MAX_STEPS",
    "SYSTEM_MAX_CALLS",
    "ModelCall",
    "ModelLimits",
    "model_call",
    "per_input_count",
]

#: ``max_steps`` when neither the run nor the agent sets one: the engines' default (M07 *slice 2*,
#: ``oaf_engines.minimal.limits.DEFAULT_MAX_STEPS``).
DEFAULT_MAX_STEPS = 20
#: The diagnostic box's step limit: its script holds at most 50 actions (M9's
#: ``oaf_orchestrator.diagnostic.definition.MAX_ACTIONS``), so it can make no more model calls.
DIAGNOSTIC_MAX_STEPS = 50
#: oaf-runner#87: M9's system box (a knowledge ingestion run) runs no definition and takes no step
#: in M9's sense; its provider route carries only embedding calls, one per batch of chunks. This is
#: the broker's backstop on how many it forwards, so a looping box cannot call without end.
SYSTEM_MAX_CALLS = 10_000

_GEMINI_CALL = re.compile(r"/models/([^/]+):([A-Za-z]+)$")
_BEDROCK_CALL = re.compile(r"/model/([^/]+)/([a-z-]+)")
_NOT_A_STEP = {
    "anthropic_messages": "/count_tokens",
    "gemini": "countTokens",
    "bedrock_converse": "count-tokens",
}


@dataclass(frozen=True)
class ModelLimits:
    """One run's limits: never a value from the box."""

    max_steps: int
    models: frozenset[tuple[str, str]]  # (provider_id, model_name)
    #: The diagnostic box only: any model of the route's provider (the scope still binds which
    #: providers). Never the default.
    any_model: bool = False
    #: oaf-kernel#179: the steps the run took before this box (``BoxSpec.model_calls_used``),
    #: where the broker's count starts. ``0`` only for a first box or the diagnostic box.
    model_calls_used: int = 0
    #: P3-5e: ``BoxSpec.max_spend``, which the broker holds the run's running cost to
    #: (``broker.spend``). ``None``: no spending limit (phase 3 Gaps 4's default).
    max_spend: Decimal | None = None
    #: oaf-runner#94: ``BoxSpec.input_seq``, the long-lived run's current input, which
    #: ``model_calls_used`` counts for; ``0`` for a run with no current input.
    input_seq: int = 0

    def __post_init__(self) -> None:
        if self.max_steps < 1:
            raise ValueError("max_steps is at least 1")
        if type(self.model_calls_used) is not int or self.model_calls_used < 0:
            raise ValueError("model_calls_used is a non-negative int")
        if type(self.input_seq) is not int or self.input_seq < 0:
            raise ValueError("input_seq is a non-negative int")
        if self.max_spend is not None and (
            not isinstance(self.max_spend, Decimal)
            or not self.max_spend.is_finite()
            or self.max_spend < 0
        ):
            raise ValueError("max_spend is a finite Decimal of at least 0")

    @classmethod
    def from_engine_spec(
        cls,
        engine_spec: Mapping[str, Any],
        model_calls_used: int,
        max_spend: Decimal | None = None,
        input_seq: int | None = None,
    ) -> "ModelLimits":
        """The limits of the run whose ``EngineRunSpec`` (without its secrets) this is, counted
        from ``model_calls_used`` (required: an engine box with no count is never started), with
        ``BoxSpec.max_spend``, for ``BoxSpec.input_seq`` (oaf-runner#94)."""
        frozen = FrozenAgent.model_validate(engine_spec["definition"])
        limits = AgentLimits.model_validate(engine_spec.get("limits") or {})
        steps = limits.max_steps or frozen.limits.max_steps or DEFAULT_MAX_STEPS
        return cls(
            max_steps=steps,
            models=pinned_models(frozen),
            model_calls_used=model_calls_used,
            max_spend=max_spend,
            input_seq=input_seq or 0,
        )

    @classmethod
    def diagnostic(
        cls, model_calls_used: int = 0, max_spend: Decimal | None = None
    ) -> "ModelLimits":
        """M9's diagnostic box: its script's step bound, any model it names. M9 sets no count
        for it, so it starts at zero unless the spec carries one."""
        return cls(
            max_steps=DIAGNOSTIC_MAX_STEPS,
            models=frozenset(),
            any_model=True,
            model_calls_used=model_calls_used,
            max_spend=max_spend,
        )

    @classmethod
    def system(cls, max_spend: Decimal | None = None) -> "ModelLimits":
        """M9's system box (oaf-runner#87): any model of the providers its scope binds (only the
        embedding model's provider, ``RunScope.providers``; ``BoxSpec`` names no model), at most
        :data:`SYSTEM_MAX_CALLS` calls, counted from zero: M9 counts no step for it."""
        return cls(
            max_steps=SYSTEM_MAX_CALLS,
            models=frozenset(),
            any_model=True,
            max_spend=max_spend,
        )

    def admits(self, provider_id: str, protocol: str, model: str | None) -> bool:
        """Whether ``model`` is pinned for ``provider_id``. ``None`` (no model read) never is."""
        if model is None:
            return False
        if self.any_model:
            return True
        if protocol == "gemini":
            named = _gemini_name(model)
            return any(p == provider_id and _gemini_name(m) == named for p, m in self.models)
        return (provider_id, model) in self.models


@dataclass(frozen=True)
class ModelCall:
    """A provider-route request that is a model call: the model it names (``None`` when none can
    be read) and whether it is a step."""

    model: str | None
    step: bool


def model_call(protocol: str, method: str, path: str, body: bytes | None) -> ModelCall | None:
    """The model call ``method path`` with ``body`` makes on a route of ``protocol``, or ``None``
    when the request is not one (see the module docstring)."""
    if method.upper() != "POST":
        return None
    if protocol == "gemini":
        match = _GEMINI_CALL.search(path)
        if match is None:
            return ModelCall(model=None, step=True)
        model, verb = unquote(match.group(1)), match.group(2)
        return ModelCall(model=model or None, step=verb != _NOT_A_STEP["gemini"])
    if protocol == "bedrock_converse":
        found = _BEDROCK_CALL.fullmatch(path)
        if found is None:
            return ModelCall(model=None, step=True)
        named = unquote(found.group(1))
        return ModelCall(
            model=named or None, step=found.group(2) != _NOT_A_STEP["bedrock_converse"]
        )
    step = not (protocol == "anthropic_messages" and path.endswith(_NOT_A_STEP[protocol]))
    return ModelCall(model=_body_model(body), step=step)


class _Duplicate(Exception):
    pass


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key == "model" and key in seen:
            # Two parsers may read two different models from one body: refused, never guessed.
            raise _Duplicate
        seen[key] = value
    return seen


def _body_model(body: bytes | None) -> str | None:
    """The top-level ``model`` of a JSON object body, or ``None``."""
    if not body:
        return None
    try:
        document = json.loads(body, object_pairs_hook=_pairs)
    except (ValueError, UnicodeDecodeError, _Duplicate, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    model = document.get("model")
    return model if isinstance(model, str) and model else None


def _gemini_name(model: str) -> str:
    return model.removeprefix("models/")


def per_input_count(
    held_steps: int, held_input: int, model_calls_used: int, input_seq: int
) -> tuple[int, int]:
    """The step count and input a run is counted for once M9 names ``input_seq`` with its count
    ``model_calls_used`` (M10 section 3 *Steps*, oaf-runner#94), from what the broker holds.

    The same input keeps the larger of the two counts: calls a box made without reporting them are
    in the broker's count only, and a late or retried word from M9 never discards a counted call.
    A greater input takes M9's count for it. A smaller one changes nothing: the broker already
    counts a newer input. ``0`` is "no input" on either side.
    """
    if input_seq > held_input:
        return model_calls_used, input_seq
    if input_seq < held_input:
        return held_steps, held_input
    return max(held_steps, model_calls_used), input_seq
