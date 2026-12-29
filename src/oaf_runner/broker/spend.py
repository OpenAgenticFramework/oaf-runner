# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run's running cost and its max spend (contract M10 section 3 *Usage of record*; ADR 0001
rule 7; oaf-runner#6, P3-5e).

The broker holds every provider call of a run with a ``max_spend`` (``BoxSpec.max_spend``) to that
limit, and refuses with 403 ``broker.max_spend_reached`` any call it cannot show stays inside it.
Spend is LLM spend: connection and ``credential_free`` routes cost nothing and are never refused for
it; a run with no ``max_spend`` is never refused for spend and never priced.

**Reserve before forwarding** (review round 1 of oaf-runner#73). Admitting a call because the total
so far is under the limit lets that call, and every call in flight beside it, carry the run past
the limit. So each call reserves, before anything is forwarded, the most it can cost:

* **input**: the request body's length in bytes, priced as input tokens (a token covers at least
  one byte of the text it encodes, so the byte count bounds the token count), at the dearer of the
  input and cached-input prices;
* **output**: the output bound the request itself sets (:func:`output_bound`), times the number of
  answers it asks for, priced as output tokens;
* at M04's prices for the model the request names (``PriceSource``, M04's ``get_prices``).

It is admitted only if ``recorded total + outstanding reservations + this reservation <=
max_spend``; the check and the reservation are one step under the run's lock, so concurrent calls
cannot all pass. When the call's usage row is stored, its reservation is released and the cost M04
worked out for the row (``estimated_cost``) is added to the total.

**Refused, as unprovable** (each 403 ``broker.max_spend_reached``, logged with which rule):

* the run's total has reached its limit (checked before the body is read);
* the model has no input or output price at M04, or the request sets no output bound: the call's
  cost has no upper bound;
* the run has a recorded call M04 could not price (``unpriced_calls`` in ``get_run_spend``, or a
  stored row whose ``estimated_cost`` is null): its spend is unknown, so no billable call is made
  without a price while a spend limit is set.

**Where the total comes from.** M04's ``get_run_spend``, read under the run's own credential before
the run's first call in this broker (``usage.run_not_found`` is M04 saying nothing is recorded:
zero), and read again whenever a call's usage write ends with its outcome unknown (every attempt
lost in transit, or refused): until that re-read succeeds every provider call of the run is
refused. The unknown call's reservation stays counted on top of every later total -- if its row
did land, it is counted twice, which is the safe side of a limit. A total that cannot be read
refuses the call with 502 ``broker.upstream_unreachable`` and is tried again on the next call; it
never reads as zero. A run opened again in the same broker keeps everything it holds, as its
step count does.

**The ceiling** (oaf-runner#74 item 1, :func:`ceiling`): input a body only points at or that a
provider adds (media, files, server-side tools, stored context) has no bound the broker can read,
so a limited run's call naming it is refused; tools add a fixed allowance; a cache write, a long
context and a priority tier price the call up to twice as high.

**Durable** (oaf-runner#74 item 2, ``broker.journal``): each reservation is on disk before its call
is forwarded, so a broker that restarts counts the calls the old process had in flight.

**Merged** (oaf-runner#74 item 3): a total read from M04 again is merged with the costs settled
while it was being read and with the total already held; it never overwrites them.

Worker rulings:

- **The answered model.** The reservation uses the price of the model the request names; M04
  prices the model that answered, and M04's listener names no other model the route may answer
  with. A row whose answered model is another one and whose cost passed its reservation sets
  ``overrun``: the run gets no further billable call, so the ceiling's one miss is its last.
- **Prices** come from M04's ``get_prices`` (oaf-kernel#187), held per run for ``PRICE_TTL_S``.
  One M04 cannot answer refuses the call (502); none known refuses it (403).
"""

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from oaf_kernel.contracts.m04_providers import ModelPrice

from oaf_runner.broker.journal import JournalUnavailable, MemoryJournal, SpendJournal

__all__ = [
    "Ceiling",
    "Recorded",
    "Reservation",
    "RunSpend",
    "SpendRefused",
    "SpendUnknown",
    "ceiling",
    "max_cost",
    "output_bound",
]


class SpendUnknown(Exception):
    """The run's recorded spend could not be read. ``cause`` is a rule, never a value."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


class SpendRefused(Exception):
    """The call is refused for spend. ``rule`` names why, for the log line; never a value."""

    def __init__(self, rule: str) -> None:
        super().__init__(rule)
        self.rule = rule


@dataclass(frozen=True)
class Recorded:
    """What M04 holds for the run: its total cost and how many calls it could not price."""

    total: Decimal
    unpriced_calls: int = 0


@dataclass(eq=False)
class Reservation:
    """One admitted call's reserved maximum, released once, when its row's outcome is known.
    ``entry`` is its line in the spend journal (``broker.journal``)."""

    amount: Decimal
    settled: bool = False
    entry: str | None = None
    #: Holds the run's one billable slot (``RunSpend._slot``) until it settles or is released.
    slot: bool = False


@dataclass(eq=False)
class RunSpend:
    """One run's running cost against its ``max_spend``. Never a value from the box."""

    max_spend: Decimal | None = None
    #: The total M04 holds plus every cost recorded since; ``None`` until read from M04.
    spent: Decimal | None = None
    #: The reservations of admitted calls whose row is not stored yet.
    reserved: Decimal = Decimal(0)
    #: Reservations of calls whose row's outcome stayed unknown: counted on every later total.
    uncertain: Decimal = Decimal(0)
    #: A call's outcome is unknown: the total is read again from M04 before the next call.
    stale: bool = False
    #: A call of the run has no cost M04 could work out: no further billable call.
    unpriced: bool = False
    #: A call was answered by another model than the one it named and cost more than its
    #: reservation: the ceiling did not hold for this route, so no further billable call.
    overrun: bool = False
    #: Where reservations are made durable, and under which (tenant, run) (``Broker.open_run``).
    journal: SpendJournal = field(default_factory=MemoryJournal, repr=False)
    key: tuple[str, str] = ("", "")
    #: A total is being read from M04: a cost settled meanwhile is merged into the answer, never
    #: overwritten by it (oaf-runner#74 item 3).
    _loading: bool = False
    #: One billable call in flight at a time (review round 1 of oaf-runner#78): a call that
    #: overruns its reservation sets ``overrun`` before the next one is admitted, so the ceiling
    #: misses by one call at most, never by every call that was in flight beside it.
    _slot: asyncio.Semaphore = field(default_factory=lambda: asyncio.Semaphore(1), repr=False)
    #: Unknown outcomes this process can still confirm: the usage write, sent again with the same
    #: ``call_id`` before the total is next read. Only a confirmed row clears its journal entry.
    _pending: list[tuple[Reservation, "Retry"]] = field(default_factory=list, repr=False)
    #: Costs recorded while no total was held (a run given a ``max_spend`` only on a later open):
    #: added on top of the read, which may already count some of them (the safe side).
    _unloaded: Decimal = Decimal(0)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    def limit(self, max_spend: Decimal | None) -> None:
        """Set the run's ``max_spend`` (``open_run``). Everything held is kept."""
        if max_spend is not None and max_spend < 0:
            raise ValueError("max_spend is at least 0")
        self.max_spend = max_spend

    async def _sync(self, load: Callable[[], Awaitable[Recorded]]) -> None:
        if self.spent is not None and not self.stale:
            return
        await self._confirm()
        self._loading = True
        try:
            recorded = await load()
        finally:
            self._loading = False
        # Merged, never overwritten (oaf-runner#74 item 3): a cost settled while M04 was being
        # read (``_unloaded``) may or may not be in its answer, so it is added on top (counted
        # twice at worst, the safe side), and a total already held never goes down.
        merged = recorded.total + self._unloaded + self.uncertain
        self.spent = merged if self.spent is None else max(self.spent, merged)
        self._unloaded = Decimal(0)
        self.stale = False
        if recorded.unpriced_calls:
            self.unpriced = True

    async def _confirm(self) -> None:
        """Send each unknown outcome's usage record again (M04 stores a ``call_id`` once). A row
        answered stored is in the total about to be read, so its reservation stops being carried
        and its journal entry goes. Anything else keeps it, for the next re-read."""
        for pending in list(self._pending):
            reservation, retry = pending
            try:
                kind, cost = await retry()
            except Exception:
                continue
            if kind != "stored":
                continue
            self._pending.remove(pending)
            self.uncertain -= reservation.amount
            if reservation.entry is not None:
                self.journal.drop(reservation.entry)
            if cost is None and self.max_spend is not None:
                self.unpriced = True

    def _free_slot(self, reservation: Reservation) -> None:
        if reservation.slot:
            reservation.slot = False
            self._slot.release()

    def _refuse_unknown(self) -> None:
        if self.unpriced:
            raise SpendRefused("unpriced-call-recorded")
        if self.overrun:
            raise SpendRefused("answered-model-over-reservation")

    async def precheck(self, load: Callable[[], Awaitable[Recorded]]) -> None:
        """Before the body is read: refuse a run already at its limit, or whose spend is unknown.
        Reads the total from M04 first when none is held or it is stale (:class:`SpendUnknown`
        when that fails). A run with no ``max_spend`` passes without a read."""
        if self.max_spend is None:
            return
        async with self._lock:
            await self._sync(load)
            assert self.spent is not None
            self._refuse_unknown()
            if self.spent + self.reserved >= self.max_spend:
                raise SpendRefused("limit-reached")

    async def reserve(
        self,
        load: Callable[[], Awaitable[Recorded]],
        cost: Callable[[], Awaitable[Decimal | None]],
    ) -> Reservation | None:
        """Reserve the call's most it can cost (``cost``: ``None`` when it has no bound) and admit
        it only if the total, the outstanding reservations and this one stay within the limit; one
        step under the run's lock. ``None`` for a run with no ``max_spend``."""
        if self.max_spend is None:
            return None
        # The run's one billable slot, taken before the checks: a call waiting here is checked
        # only after the call before it settled, so it sees that call's ``overrun``.
        await self._slot.acquire()
        holding = True
        try:
            async with self._lock:
                await self._sync(load)
                assert self.spent is not None
                self._refuse_unknown()
                amount = await cost()
                if amount is None:
                    raise SpendRefused("no-cost-bound")
                if amount == 0:
                    # Nothing to journal, but the slot is held to settle all the same: a model
                    # priced at zero can still be answered by a dearer one (``overrun``).
                    holding = False
                    return Reservation(amount, slot=True)
                if self.spent + self.reserved + amount > self.max_spend:
                    raise SpendRefused("would-exceed")
                # Durable before the call is forwarded (oaf-runner#74 item 2): a restart after
                # this point still counts it. Off the event loop: the write waits for the disk.
                try:
                    entry = await asyncio.to_thread(self.journal.reserve, *self.key, amount)
                except JournalUnavailable as unavailable:
                    raise SpendUnknown(unavailable.cause) from None
                self.reserved += amount
                holding = False  # the reservation holds the slot now
                return Reservation(amount, entry=entry, slot=True)
        finally:
            if holding:
                self._slot.release()

    def release(self, reservation: Reservation | None) -> None:
        """The call was never forwarded (refused after its reservation): nothing was spent."""
        if reservation is None:
            return
        self._free_slot(reservation)
        if reservation.settled:
            return
        reservation.settled = True
        self.reserved -= reservation.amount
        if reservation.entry is not None:
            self.journal.drop(reservation.entry)

    def settle(
        self,
        reservation: Reservation | None,
        outcome: "Outcome",
        *,
        substituted: bool = False,
        retry: "Retry | None" = None,
    ) -> None:
        """The call's usage write ended: ``("stored", cost)`` with M04's ``estimated_cost``
        (``None``: M04 could not price it), or ``("unknown", None)``. ``substituted``: the row
        names an answered model other than the requested one. ``retry`` sends the same record
        again, to confirm an unknown outcome later (``_confirm``). The billable slot is freed
        last, so the next call sees everything this one set."""
        try:
            self._settle(reservation, outcome, substituted, retry)
        finally:
            if reservation is not None:
                self._free_slot(reservation)

    def _settle(
        self,
        reservation: Reservation | None,
        outcome: "Outcome",
        substituted: bool,
        retry: "Retry | None",
    ) -> None:
        settling = reservation is not None and not reservation.settled
        if reservation is not None and settling:
            reservation.settled = True
            self.reserved -= reservation.amount
        kind, cost = outcome
        if kind == "unknown":
            self.stale = True
            if reservation is not None and settling:
                if reservation.entry is not None:
                    self.journal.uncertain(reservation.entry)
                if retry is not None:
                    self._pending.append((reservation, retry))
                self.uncertain += reservation.amount
                if self.spent is not None:
                    self.spent += reservation.amount
            return
        if reservation is not None and settling and reservation.entry is not None:
            self.journal.drop(reservation.entry)
        if cost is None:
            if self.max_spend is not None:
                self.unpriced = True
            return
        if (
            substituted
            and reservation is not None
            and self.max_spend is not None
            and cost > reservation.amount
        ):
            # The provider answered with a dearer model than the one priced: this route's
            # ceiling does not hold, so the run gets no further billable call (worker ruling).
            self.overrun = True
        if self.spent is None or self._loading:
            # No total held yet, or one is being read: merged into the answer (``_sync``).
            self._unloaded += cost
        if self.spent is not None:
            self.spent += cost


Outcome = tuple[str, Decimal | None]
Retry = Callable[[], Awaitable[Outcome]]


def max_cost(
    price: ModelPrice | None,
    input_bytes: int,
    output_tokens: int | None,
    *,
    input_factor: int = 1,
    output_factor: int = 1,
) -> Decimal | None:
    """The most a call can cost at ``price``: ``input_bytes`` tokens at the dearer input price and
    ``output_tokens`` at the output price, each times its factor (:class:`Ceiling`). ``None`` when
    a price it needs is unknown or the call sets no output bound."""
    if price is None or output_tokens is None:
        return None
    unit_in = price.price_per_input_token
    unit_out = price.price_per_output_token
    if unit_in is None or unit_out is None:
        return None
    cached = price.price_per_cached_token
    if cached is not None and cached > unit_in:
        unit_in = cached
    return input_bytes * unit_in * input_factor + output_tokens * unit_out * output_factor


# --- the conservative per-call ceiling (oaf-runner#74 item 1) -----------------------------------

#: Input a provider bills that the body does not carry, or carries only by reference: media and
#: files (by URL, id or inline, which providers bill per image, page or second rather than per
#: byte), server-side tools whose results enter the context (search, fetch, code execution, MCP),
#: and stored context (a cache, a previous response). A limited run's call naming any of them has
#: no input bound the broker can read, so it is refused (``input-unbounded``). Keys and ``type``
#: values only: text the box writes is never matched.
UNBOUNDED_KEYS = frozenset(
    {
        # media and files: OpenAI, Anthropic, Gemini, Bedrock
        "image_url",
        "input_image",
        "image",
        "file",
        "file_id",
        "file_data",
        "fileData",
        "input_file",
        "input_audio",
        "audio",
        "video",
        "document",
        "inline_data",
        "inlineData",
        # server-side tools and stored context
        "mcp_servers",
        "container",
        "cachedContent",
        "cached_content",
        "web_search_options",
        "googleSearch",
        "google_search",
        "googleSearchRetrieval",
        "google_search_retrieval",
        "urlContext",
        "url_context",
        "codeExecution",
        "code_execution",
        "fileSearch",
        "file_search",
        "retrieval",
        "enterpriseWebSearch",
        "googleMaps",
        "previous_response_id",
        "guardrailConfig",
    }
)
UNBOUNDED_TYPES = frozenset(
    {"image", "document", "file", "input_image", "input_file", "input_audio", "image_url"}
)
UNBOUNDED_TYPE_PREFIXES = (
    "web_search",
    "web_fetch",
    "code_execution",
    "bash_code_execution",
    "text_editor_code_execution",
    "tool_search",
    "mcp",
    "container_upload",
)
#: Nested subtrees whose keys the box (or the model) names freely -- a tool's schema, a tool
#: call's arguments, metadata -- so a parameter called ``file`` is not a file.
FREE_KEYS = frozenset(
    {
        "input_schema",
        "inputSchema",
        "parameters",
        "schema",
        "json_schema",
        "responseSchema",
        "response_schema",
        "responseJsonSchema",
        "properties",
        "input",
        "args",
        "arguments",
        "metadata",
    }
)
#: Tokens a provider adds when a request defines tools (its tool-use system prompt and each
#: built-in tool's definition), which the body does not carry.
TOOL_OVERHEAD_TOKENS = 4096
#: Above this many body bytes the input may pass a provider's long-context threshold (128k or
#: 200k tokens), where input and output are priced up to twice as high.
LONG_CONTEXT_BYTES = 128_000
#: A cache write is priced up to twice the input price (a one-hour cache).
CACHE_MARKERS = frozenset({"cache_control", "cachePoint"})
#: ``service_tier`` values priced at the standard price or below; any other may be a priority
#: tier, priced up to twice as high.
STANDARD_TIERS = frozenset({"default", "flex", "standard_only"})
_MAX_DEPTH = 64


@dataclass(frozen=True)
class Ceiling:
    """What a call can be billed for at most, in the model's own prices: ``input_tokens`` at the
    input price times ``input_factor``, and its output bound at the output price times
    ``output_factor``."""

    input_tokens: int
    input_factor: int = 1
    output_factor: int = 1


def ceiling(body: bytes | None) -> Ceiling | None:
    """The conservative per-call ceiling of a model call's body, or ``None`` when it has none the
    broker can read (refused for a limited run). Over :func:`max_cost` it bounds:

    * **input**: the body's bytes (a token covers at least one byte), plus
      :data:`TOOL_OVERHEAD_TOKENS` when the body defines tools; ``None`` when the body names input
      it does not carry (:data:`UNBOUNDED_KEYS`), or is not a JSON object;
    * **dearer prices**: times 2 for a cache write (:data:`CACHE_MARKERS`), for a body past
      :data:`LONG_CONTEXT_BYTES`, and for a ``service_tier`` outside :data:`STANDARD_TIERS`.

    Worker ruling: M04's listener gives the runner one model's price and no context window, so the
    ceiling prices the model the request names. A provider that answers with a dearer model is
    caught when the row is stored (``RunSpend.settle``): that run gets no further billable call.
    """
    if not body:
        return Ceiling(0)
    try:
        document = json.loads(body, object_pairs_hook=_no_duplicates)
    except (ValueError, UnicodeDecodeError, _Duplicate, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    tokens = len(body)
    if any(k in document for k in ("tools", "functions", "toolConfig", "tool_config")):
        tokens += TOOL_OVERHEAD_TOKENS
    input_factor = output_factor = 1
    if len(body) > LONG_CONTEXT_BYTES:
        input_factor, output_factor = 2, 2
    tier = document.get("service_tier")
    if tier is not None and tier not in STANDARD_TIERS:
        input_factor, output_factor = input_factor * 2, output_factor * 2
    cache = False
    stack: list[tuple[Any, int]] = [(document, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_DEPTH:
            return None
        if isinstance(node, list):
            stack.extend((item, depth + 1) for item in node)
            continue
        if not isinstance(node, dict):
            continue
        for key, value in node.items():
            if key in UNBOUNDED_KEYS:
                return None
            if key == "type" and isinstance(value, str):
                if value in UNBOUNDED_TYPES or value.startswith(UNBOUNDED_TYPE_PREFIXES):
                    return None
            if key in CACHE_MARKERS:
                cache = True
            if depth == 0 or key not in FREE_KEYS:
                # The top level is the request itself (a Responses-style ``input`` is the
                # conversation), so only nested free subtrees are skipped.
                stack.append((value, depth + 1))
    if cache:
        input_factor *= 2
    return Ceiling(tokens, input_factor, output_factor)


class _Duplicate(Exception):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            # Two parsers may read two different bounds from one body: unbounded, never guessed.
            raise _Duplicate
        seen[key] = value
    return seen


def _count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def output_bound(protocol: str, body: bytes | None) -> int | None:
    """The most output tokens a generating call's body allows, over every answer it asks for, or
    ``None`` when the body sets no bound the broker can read (no field, a duplicated key, not a JSON
    object). Per protocol:

    * ``anthropic_messages``: ``max_tokens``;
    * ``openai_chat`` and any protocol not named: the larger of ``max_completion_tokens``,
      ``max_tokens`` and ``max_output_tokens`` (OpenAI's Responses API on the same route,
      oaf-engines#87), times ``n`` (default 1);
    * ``gemini``: ``generationConfig.maxOutputTokens`` times ``generationConfig.candidateCount``
      (default 1);
    * ``bedrock_converse``: ``inferenceConfig.maxTokens``.
    """
    if not body:
        return None
    try:
        document = json.loads(body, object_pairs_hook=_no_duplicates)
    except (ValueError, UnicodeDecodeError, _Duplicate, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    if protocol == "anthropic_messages":
        return _count(document.get("max_tokens"))
    if protocol == "gemini":
        config = document.get("generationConfig")
        if not isinstance(config, dict):
            return None
        tokens = _count(config.get("maxOutputTokens"))
        answers = _count(config.get("candidateCount", 1))
        return None if tokens is None or not answers else tokens * answers
    if protocol == "bedrock_converse":
        config = document.get("inferenceConfig")
        return _count(config.get("maxTokens")) if isinstance(config, dict) else None
    bounds = [
        _count(document[key])
        for key in ("max_completion_tokens", "max_tokens", "max_output_tokens")
        if key in document
    ]
    if not bounds or any(b is None for b in bounds):
        return None
    answers = _count(document.get("n", 1))
    if not answers:
        return None
    return max(b for b in bounds if b is not None) * answers
