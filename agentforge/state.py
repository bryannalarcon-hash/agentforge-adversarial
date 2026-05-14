"""PlatformState — the single LangGraph state object shared across all 7 nodes.

Per ARCHITECTURE.md §2.1, every agent reads + returns deltas to one
`TypedDict`. Reducer functions decide how multiple deltas to the same
field merge (append? replace? sum?). LangGraph runs the reducer for us
when we annotate a field with `Annotated[T, reducer_fn]`.

Reducers shipped here:
    add_messages    — re-exported from langgraph.graph.message
    list_append     — extend the existing list with the delta
    dict_merge_sum  — per-key integer addition (used for `coverage`)

Anything not annotated uses the default "replace" semantics.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages

# ─── Status enum (mirrors sse-events.schema.json RunStatusChanged.status) ─
RunStatus = Literal[
    "idle",
    "recon",
    "awaiting-approval",
    "approved",
    "investigating",
    "documenting",
    "evaluating",
    "halted",
    "complete",
    "error",
]


# ─── Reducer functions ───────────────────────────────────────────────────
def list_append(left: list[Any] | None, right: list[Any] | None) -> list[Any]:
    """Reducer: extend left with right.

    LangGraph calls reducers with `(prev_value, new_delta)`. Treat None
    as an empty list so initial-state hydration works without sentinels.
    """
    base = list(left or [])
    if right:
        base.extend(right)
    return base


def dict_merge_sum(
    left: dict[str, int] | None, right: dict[str, int] | None
) -> dict[str, int]:
    """Reducer: per-key integer sum (used for coverage counts).

    Non-int values would silently coerce; we accept that for slice 3 since
    the only call site emits ints. Verifier slice 6 will tighten this.
    """
    out: dict[str, int] = dict(left or {})
    for k, v in (right or {}).items():
        out[k] = int(out.get(k, 0)) + int(v)
    return out


# ─── PlatformState ───────────────────────────────────────────────────────
class PlatformState(TypedDict, total=False):
    """The shared LangGraph state. Every node returns a delta of this shape.

    Field-by-field reducer choices are documented in ARCHITECTURE.md §2.1.
    """

    # Conversation transcript — append-only via LangGraph's add_messages.
    messages: Annotated[list[BaseMessage], add_messages]

    # Identity / routing
    run_id: str | None
    conversation_id: str | None
    user_id: str | None

    # Findings / coverage / budget
    findings: Annotated[list[dict], list_append]
    coverage: Annotated[dict[str, int], dict_merge_sum]
    budget_used: float                  # replace
    current_run: dict | None            # replace
    next_target: str | None             # replace

    # Lifecycle
    status: RunStatus
    hands_off: bool
    approved_scope: list[str]           # categories approved by user
    recon_doc_path: str | None
    interrupt_payload: dict | None

    # Q-031: per-run instance counter keyed by "<agent>:<category>".
    # Each dispatch returns a +1 delta; the reducer sums concurrent
    # deltas so parallel attackers (Q-030) merge without collision.
    instance_counters: Annotated[dict[str, int], dict_merge_sum]


def initial_state(
    *,
    user_id: str | None = None,
    conversation_id: str | None = None,
    hands_off: bool = False,
) -> PlatformState:
    """Build a fresh, empty PlatformState. Convenience for callers (RPC, tests).

    Every field present so reducers always see a real (not None) base.
    """
    return PlatformState(  # type: ignore[typeddict-item]
        messages=[],
        run_id=None,
        conversation_id=conversation_id,
        user_id=user_id,
        findings=[],
        coverage={},
        budget_used=0.0,
        current_run=None,
        next_target=None,
        status="idle",
        hands_off=hands_off,
        approved_scope=[],
        recon_doc_path=None,
        interrupt_payload=None,
        instance_counters={},
    )


__all__ = [
    "PlatformState",
    "RunStatus",
    "add_messages",
    "dict_merge_sum",
    "initial_state",
    "list_append",
]
