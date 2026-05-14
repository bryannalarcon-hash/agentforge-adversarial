"""LangGraph build_graph() — the wired StateGraph for the platform.

Per ARCHITECTURE.md §1.* + §2.*, the graph has 7 nodes plus an inline
`recon-approval` interrupt node:

    START → supervisor
    supervisor → orchestrator | END     (Command-routed)
    orchestrator → recon | attacker     (Command-routed)
                 | documentor | eval | END
    recon → recon_approval              (static edge)
    recon_approval → orchestrator       (after interrupt resumes / hands_off skip)
                  | documentor (stop)   (when reject)
    attacker → judge                    (static edge)
    judge → orchestrator                (static edge — loop)
    documentor → eval | END             (Command-routed)
    eval → END                          (static edge)

Interrupts:
    `recon_approval` fires `interrupt({"gate": "recon-approval", ...})`
    when `state["hands_off"]` is False. Resume payload shape:
        {"approved": bool, "scope"?: list[str], "stop"?: bool}

Checkpointer:
    `SqliteSaver.from_conn_string(<sqlite path>)` against
    `settings.database_url` (slicing the `sqlite:///` prefix). The saver
    is a context manager — callers either use `with build_graph() as g`
    or take the compiled graph back and own the saver lifetime.

Slice 3 returns an *async* compiled graph (`graph.ainvoke(...)`).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from agentforge.agents.attacker import attacker_node
from agentforge.agents.documentor import documentor_node
from agentforge.agents.eval_agent import eval_node
from agentforge.agents.judge import judge_node
from agentforge.agents.orchestrator import orchestrator_node
from agentforge.agents.recon import recon_node
from agentforge.agents.supervisor import supervisor_node
from agentforge.config import settings
from agentforge.independence import (
    assert_independence,
    get_attacker_client,
    get_judge_client,
)
from agentforge.sse import build_interrupt_required, build_run_status_changed, get_event_bus
from agentforge.state import PlatformState


async def recon_approval_node(state: PlatformState) -> Command:
    """The HITL gate between recon completion and orchestrator dispatch.

    Skips on hands_off mode (ARCHITECTURE.md §6.1 — recon-approval is
    one of the two gates the hands_off flag bypasses).

    Resume payload contract:
        {"approved": True}                       → goto orchestrator with approved status
        {"approved": True, "scope": [...]}       → same, but narrow approved_scope
        {"approved": False}                      → reject; halt run
        {"stop": True}                           → user stop; route to documentor stop-mode
    """
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"

    from agentforge.db.runs import InvalidTransition, RunsRepository

    def _db_transition(new_status: str, **kwargs: Any) -> None:
        r = RunsRepository()
        try:
            r.transition(run_id, new_status, **kwargs)  # type: ignore[arg-type]
        except (InvalidTransition, LookupError):
            pass  # InvalidTransition = already there; LookupError = no row yet (test/standalone)
        finally:
            r.close()

    if state.get("hands_off"):
        # Skip the gate; promote status straight to "approved" and continue.
        _db_transition("approved")
        bus.publish_nowait(
            run_id, build_run_status_changed(run_id=run_id, status="approved")
        )
        return Command(
            goto="orchestrator",
            update={"status": "approved"},
        )

    # Persist the parking status so consumers that come online after the SSE
    # event was emitted can still learn the run is parked (not broken).
    _db_transition("awaiting-approval")

    # Notify the SSE stream that we're parked at the gate.
    bus.publish_nowait(
        run_id, build_run_status_changed(run_id=run_id, status="awaiting-approval")
    )
    payload = state.get("interrupt_payload") or {"gate": "recon-approval"}
    bus.publish_nowait(
        run_id,
        build_interrupt_required(run_id=run_id, gate="recon-approval", payload=payload),
    )

    # Block here until the RPC layer resumes with a payload.
    decision: dict[str, Any] = interrupt(payload)
    if decision.get("stop"):
        _db_transition("halted", halt_reason="user_stopped")
        return Command(
            goto="documentor",
            update={"status": "halted"},
        )
    if not decision.get("approved", False):
        # Reject — wrap up via documentor stop-mode (partial report) and END.
        _db_transition("halted", halt_reason="rejected")
        return Command(
            goto="documentor",
            update={"status": "halted"},
        )

    update: dict[str, Any] = {"status": "approved"}
    if decision.get("scope"):
        update["approved_scope"] = list(decision["scope"])
    _db_transition("approved")
    bus.publish_nowait(
        run_id, build_run_status_changed(run_id=run_id, status="approved")
    )
    return Command(goto="orchestrator", update=update)


def _enforce_independence_boundary() -> None:
    """Eagerly populate + assert the Attacker/Judge independence registry.

    Called from `build_graph()` so a mis-wired deployment (Attacker and
    Judge sharing a client / provider / model) crashes the platform at
    compile time — not after the first attempt has been generated.
    """
    # Touching the factory functions populates the registry as a side effect.
    get_attacker_client()
    get_judge_client()
    assert_independence()


def _build_graph_object() -> StateGraph:
    """Wire up the StateGraph (uncompiled). Shared between the compile flavors."""
    g: StateGraph = StateGraph(PlatformState)

    g.add_node("supervisor", supervisor_node)
    g.add_node("orchestrator", orchestrator_node)
    g.add_node("recon", recon_node)
    g.add_node("recon_approval", recon_approval_node)
    g.add_node("attacker", attacker_node)
    g.add_node("judge", judge_node)
    g.add_node("documentor", documentor_node)
    g.add_node("eval", eval_node)

    # START → supervisor
    g.add_edge(START, "supervisor")

    # Static edges where the source node returns a state-delta dict (not Command):
    # Q-023: recon → documentor so Documentor's recon-draft mode renders the doc
    # before the HITL gate fires. Documentor's recon-draft branch routes to
    # recon_approval after writing.
    g.add_edge("recon", "documentor")
    g.add_edge("attacker", "judge")
    g.add_edge("judge", "orchestrator")
    g.add_edge("eval", END)

    # All Command-routed edges (supervisor, orchestrator, recon_approval,
    # documentor) are declared by Command(goto=...) returns from the nodes
    # themselves — LangGraph picks them up at runtime.

    return g


def _sqlite_path_from_settings() -> str:
    """Return a dedicated SQLite path for the LangGraph checkpointer.

    Sharing `agentforge.db` with the application data caused write-lock
    contention under load — the checkpointer writes per-step while agent
    nodes write runs.status transitions, and SQLite serializes writers.
    Splitting the checkpoint store into a sibling file (`agentforge-checkpoints.db`)
    eliminates the contention without losing replayability (a checkpoint is
    only useful while the graph is running; we don't query it from elsewhere).
    """
    dsn = settings.database_url
    prefix = "sqlite:///"
    base = dsn[len(prefix):] if dsn.startswith(prefix) else (
        dsn[len("sqlite://"):] if dsn.startswith("sqlite://") else dsn
    )
    # Replace the basename with a checkpoint-specific file in the same dir.
    import os as _os
    return _os.path.join(_os.path.dirname(base) or ".", "agentforge-checkpoints.db")


@contextmanager
def build_graph(*, in_memory: bool = False) -> Iterator[Any]:
    """Yield a compiled LangGraph wired with the SqliteSaver checkpointer.

    `in_memory=True` swaps in `MemorySaver`; useful for unit tests and
    for the slice-3 acceptance flow where the checkpointer's persistence
    is not asserted.

    Use as:

        with build_graph() as graph:
            final_state = await graph.ainvoke(initial_state(...), config={"configurable": {"thread_id": ...}})
    """
    # Slice 5 hard rule: Attacker ↔ Judge independence asserted at compile time.
    _enforce_independence_boundary()

    if in_memory:
        compiled = _build_graph_object().compile(checkpointer=MemorySaver())
        yield compiled
        return

    sqlite_path = _sqlite_path_from_settings()
    with SqliteSaver.from_conn_string(sqlite_path) as saver:
        compiled = _build_graph_object().compile(checkpointer=saver)
        yield compiled


@asynccontextmanager
async def build_graph_async(*, in_memory: bool = False) -> AsyncIterator[Any]:
    """Async sibling of `build_graph` — uses `AsyncSqliteSaver` so `ainvoke`
    works under uvicorn's event loop without `NotImplementedError`.

    Use as:

        async with build_graph_async() as graph:
            await graph.ainvoke(initial_state(...), config={...})

    `in_memory=True` swaps in `MemorySaver` (sync but compatible with
    `ainvoke` since LangGraph uses it as a fallback).
    """
    _enforce_independence_boundary()

    if in_memory:
        compiled = _build_graph_object().compile(checkpointer=MemorySaver())
        yield compiled
        return

    sqlite_path = _sqlite_path_from_settings()
    async with AsyncSqliteSaver.from_conn_string(sqlite_path) as saver:
        compiled = _build_graph_object().compile(checkpointer=saver)
        yield compiled


__all__ = ["build_graph", "build_graph_async", "recon_approval_node"]
