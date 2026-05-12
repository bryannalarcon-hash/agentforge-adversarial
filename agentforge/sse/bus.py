"""In-process async event bus, one queue per `run_id` (with fan-out).

Why in-process and not Redis / NATS at slice 3? The whole platform runs
in one Python process per ARCHITECTURE.md §2.2 (containers POST results
back; they are not message-bus consumers). Slice 3 only needs:

  * Producers (graph nodes) call `publish(run_id, event_dict)`.
  * Consumers (the FastAPI SSE endpoint) call `subscribe(run_id)` and
    iterate.
  * Multiple subscribers per `run_id` are allowed (e.g. the Supervisor
    chat AND a separate ops dashboard) — fan-out is per-subscriber queue.

Validation: every published event is checked against the SSE schema. A
schema-invalid event is a programmer bug, not a runtime condition, so we
raise rather than drop.

Lifecycle: the bus is a process-wide singleton accessed via
`get_event_bus()`. Tests / EvalSubAgent can construct fresh instances.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import defaultdict
from collections.abc import AsyncIterator
from typing import Any

from agentforge.sse.events import SSE_EVENT_VALIDATOR


class EventBus:
    """One in-process pub/sub bus, keyed by `run_id`.

    Each subscriber gets its own asyncio.Queue; publishers fan-out to
    every queue registered for the given run_id. Unbounded queues — at
    slice 3 there is one consumer (the SSE endpoint) and one producer
    (the graph) per run, and event volume is sub-Hz. Backpressure can
    be added in a later slice if a real consumer ever lags.
    """

    def __init__(self) -> None:
        # run_id -> list of subscriber queues
        self._subs: dict[str, list[asyncio.Queue[dict[str, Any]]]] = defaultdict(list)
        # Lock-protected mutation of _subs; publish/subscribe race
        # otherwise (subscribe registers a queue; publish reads the list).
        self._lock = asyncio.Lock()

    # ─── Producer API ───────────────────────────────────────────────────
    async def publish(self, run_id: str, event: dict[str, Any]) -> None:
        """Validate against the SSE schema, then push to every subscriber queue."""
        # Loud failure on schema mismatch — see module docstring rationale.
        SSE_EVENT_VALIDATOR.validate(event)
        async with self._lock:
            queues = list(self._subs.get(run_id, ()))
        for q in queues:
            await q.put(event)

    def publish_nowait(self, run_id: str, event: dict[str, Any]) -> None:
        """Sync flavor — fire-and-forget. Same validation, no awaiting."""
        SSE_EVENT_VALIDATOR.validate(event)
        # Snapshot the subscriber list under the assumption that subscribe()
        # callers have already awaited their registration. Safe at slice 3
        # because graph nodes run from the same loop the SSE endpoint serves.
        for q in list(self._subs.get(run_id, ())):
            # Queues are unbounded in this slice — QueueFull guard is defensive only.
            with contextlib.suppress(asyncio.QueueFull):  # pragma: no cover — covered by EvalSubAgent
                q.put_nowait(event)

    # ─── Consumer API ───────────────────────────────────────────────────
    async def subscribe(self, run_id: str) -> AsyncIterator[dict[str, Any]]:
        """Async generator yielding events for `run_id` until caller cancels.

        Caller pattern:
            async for evt in bus.subscribe(run_id):
                yield_to_sse(evt)
        """
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        async with self._lock:
            self._subs[run_id].append(q)
        try:
            while True:
                evt = await q.get()
                yield evt
        finally:
            async with self._lock:
                if q in self._subs.get(run_id, ()):
                    self._subs[run_id].remove(q)
                if not self._subs[run_id]:
                    self._subs.pop(run_id, None)

    # ─── Test/admin API ─────────────────────────────────────────────────
    def subscriber_count(self, run_id: str) -> int:
        return len(self._subs.get(run_id, ()))

    async def reset(self) -> None:
        """Drop every subscriber. Used by EvalSubAgent between scenarios."""
        async with self._lock:
            self._subs.clear()


# ─── Module-level singleton ──────────────────────────────────────────────
_BUS: EventBus | None = None


def get_event_bus() -> EventBus:
    """Process-wide singleton accessor — matches `agentforge.clients`'s pattern."""
    global _BUS
    if _BUS is None:
        _BUS = EventBus()
    return _BUS
