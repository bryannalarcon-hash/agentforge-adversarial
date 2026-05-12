"""Server-Sent Events publishing layer.

Per ARCHITECTURE.md §3.6 + templates/sse-events.schema.json:

The platform emits a discriminated union of events on the
`/api/conversations/:id/stream` endpoint. Internally those events flow
through a process-local async bus (`agentforge.sse.bus.EventBus`) so
the HTTP layer can subscribe per-conversation while every node in the
graph publishes against the same `run_id`.

Public API:
    from agentforge.sse import bus, events
    bus.publish(run_id, event_dict)
    async for evt in bus.subscribe(run_id):
        ...

Helper emitters live in `bus` so callers don't repeat schema-construction
boilerplate.
"""

from agentforge.sse.bus import EventBus, get_event_bus
from agentforge.sse.events import (
    EVENT_NAMES,
    SSE_EVENT_VALIDATOR,
    build_cost_update,
    build_finding_discovered,
    build_interrupt_required,
    build_run_status_changed,
    build_subagent_finished,
    build_subagent_started,
    build_verification_failed,
)

__all__ = [
    "EVENT_NAMES",
    "EventBus",
    "SSE_EVENT_VALIDATOR",
    "build_cost_update",
    "build_finding_discovered",
    "build_interrupt_required",
    "build_run_status_changed",
    "build_subagent_finished",
    "build_subagent_started",
    "build_verification_failed",
    "get_event_bus",
]
