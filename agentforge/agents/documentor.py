"""Documentor node — three modes (recon-draft / filing / run-report).

ARCHITECTURE.md §1.6 / PRD §3 Slice 6 own the real implementation: Jinja
template rendering, Verifier V1–V15 gating, VULN folder + run-report
emission, critical-severity interrupt.

At slice 3 the Documentor is a routing-only mock: it picks a mode based
on `state["status"]` and emits SSE lifecycle events without writing to
disk. The downstream graph edge routes documentor → eval; the eval node
handles regression eligibility (slice 7).

Mode selection at slice 3:
  status == "awaiting-approval"  → recon-draft mode (prep for HITL gate)
  status == "documenting"        → run-report mode (end-of-run wrap-up)
  status == "halted"             → stop mode (partial report)
  default                        → filing mode (per-finding doc)
"""

from __future__ import annotations

from langgraph.graph import END
from langgraph.types import Command

from agentforge.clients import get_anthropic_client
from agentforge.config import settings
from agentforge.sse import build_run_status_changed, get_event_bus
from agentforge.state import PlatformState

NODE_NAME = "documentor"


def _mode_for(state: PlatformState) -> str:
    status = state.get("status") or "idle"
    if status == "awaiting-approval":
        return "recon-draft"
    if status == "documenting":
        return "run-report"
    if status == "halted":
        return "stop"
    return "filing"


async def documentor_node(state: PlatformState) -> Command:
    """Mock documentor — emits status transitions and routes to eval / END."""
    bus = get_event_bus()
    run_id = state.get("run_id") or "RUN-00000000-0000"
    mode = _mode_for(state)

    # Exercise the mock client so cost-ledger + boundary stay live.
    client = get_anthropic_client()
    client.messages.create(
        model=settings.claude_haiku_model,
        max_tokens=512,
        system=f"You are AgentForge's Documentor in {mode} mode. (mock turn)",
        messages=[{"role": "user", "content": f"render {mode} (mock)"}],
    )

    if mode == "recon-draft":
        # Recon-draft mode is reached through the recon → recon_approval path
        # in slice 6 — at slice 3 the Recon node short-circuits via the
        # recon_approval interrupt node directly. If we get here it's a no-op.
        await bus.publish(
            run_id, build_run_status_changed(run_id=run_id, status="documenting")
        )
        return Command(goto=END, update={})

    if mode == "run-report":
        # End of run — flip to evaluating, route to eval next.
        await bus.publish(
            run_id, build_run_status_changed(run_id=run_id, status="evaluating")
        )
        return Command(goto="eval", update={"status": "evaluating"})

    if mode == "stop":
        # Partial report on user-stop; terminal state.
        await bus.publish(
            run_id, build_run_status_changed(run_id=run_id, status="halted")
        )
        return Command(goto=END, update={"status": "halted"})

    # Default: filing mode (per-finding). Slice 6 writes to disk; here
    # we just route to END.
    return Command(goto=END, update={})
