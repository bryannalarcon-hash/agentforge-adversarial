"""Punt event protocol — ARCHITECTURE.md §6.5.

Any agent unable to make progress emits a punt event matching
templates/punt-event.schema.json. The punt is wrapped as an
`interrupt.required` SSE event with `gate="punt"` and the punt-event
dict as the payload, so the frontend can surface a resume modal.

Also fires LangGraph `interrupt()` so the graph parks until the operator
responds with `{action: "retry" | "skip" | "halt" | "redirect", ...}`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from agentforge.sse.events import build_interrupt_required


# Closed-set reason codes. Adding a new value REQUIRES an in-same-commit
# update to ARCHITECTURE.md §6.5 AND templates/punt-event.schema.json.
PUNT_REASONS = Literal[
    "schema_validation_failed_twice",
    "self_critique_blocked_three_times",
    "tool_invocation_blocked",
    "cost_runaway_predicted",
    "target_unreachable",
    "model_provider_outage",
    "out_of_distribution_input",
]


PUNT_AGENTS = Literal[
    "supervisor", "orchestrator", "recon", "attacker",
    "judge", "documentor", "eval",
]


def _now_iso() -> str:
    return datetime.now(tz=UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_punt_event(
    *,
    run_id: str,
    agent: str,
    reason: str,
    reason_detail: str,
    retry_count: int,
    halt_recommended: bool = False,
    partial_state: dict[str, Any] | None = None,
    suggested_human_action: str | None = None,
) -> dict[str, Any]:
    """Build a punt-event dict matching templates/punt-event.schema.json."""
    event: dict[str, Any] = {
        "event": "punt",
        "agent": agent,
        "run_id": run_id,
        "emitted_at": _now_iso(),
        "reason": reason,
        "reason_detail": reason_detail,
        "retry_count": int(retry_count),
        "halt_recommended": bool(halt_recommended),
    }
    if partial_state is not None:
        event["partial_state"] = dict(partial_state)
    if suggested_human_action is not None:
        event["suggested_human_action"] = str(suggested_human_action)
    return event


async def emit_punt(
    bus: Any,
    *,
    run_id: str,
    agent: str,
    reason: str,
    reason_detail: str = "",
    retry_count: int = 0,
    halt_recommended: bool = False,
    partial_state: dict[str, Any] | None = None,
    suggested_human_action: str | None = None,
) -> dict[str, Any]:
    """Build a punt event, publish it to the SSE bus as an interrupt.required
    with gate='punt', and return the punt-event dict.

    The caller is responsible for the LangGraph `interrupt()` call (so the
    graph actually parks). emit_punt() only handles the SSE side; this lets
    callers in non-graph contexts (e.g. egress.py, dispatch helpers) emit
    punts without needing a LangGraph context.
    """
    event = build_punt_event(
        run_id=run_id,
        agent=agent,
        reason=reason,
        reason_detail=reason_detail,
        retry_count=retry_count,
        halt_recommended=halt_recommended,
        partial_state=partial_state,
        suggested_human_action=suggested_human_action,
    )
    sse_event = build_interrupt_required(
        run_id=run_id, gate="punt", payload=event,
    )
    pub = bus.publish(run_id, sse_event)
    # Support both async EventBus.publish (coroutine) and sync helpers.
    import asyncio as _aio
    if _aio.iscoroutine(pub):
        await pub
    return event


__all__ = [
    "PUNT_AGENTS",
    "PUNT_REASONS",
    "build_punt_event",
    "emit_punt",
]
