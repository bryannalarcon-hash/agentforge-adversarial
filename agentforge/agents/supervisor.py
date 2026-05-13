"""Supervisor node — user-facing chat + tool surface.

Per ARCHITECTURE.md §1.1, the Supervisor:
  - Holds the conversation
  - Surfaces approval gates and stop signals
  - Routes to Orchestrator when an investigation kicks off
  - NEVER invokes the target directly

Slice 3 ships a mock Supervisor: it calls
`agentforge.clients.get_anthropic_client()` (which returns the mock by
default), inspects whether a tool was called, and routes accordingly.
The actual tool implementations live in `agentforge.tools.supervisor_tools`
so the same callables are usable from the RPC `/api/conversations/:id/resume`
endpoint without re-deriving routing logic.

Decision routing semantics:
  - If state["next_target"] is set OR state["status"] in (recon, ...): hand to orchestrator.
  - Else: chat-only turn — append an AI message and END.
"""

from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage
from langgraph.graph import END
from langgraph.types import Command

from agentforge.clients import get_anthropic_client
from agentforge.clients._ledger_wrapper import bind_ledger_context
from agentforge.config import settings
from agentforge.state import PlatformState

NODE_NAME = "supervisor"


def _last_user_text(messages: list[Any]) -> str:
    """Pull the last human-authored message text for the mock prompt."""
    for m in reversed(messages or []):
        # langchain_core BaseMessage subclasses use .type
        mtype = getattr(m, "type", None)
        if mtype == "human":
            return getattr(m, "content", "") or ""
    return ""


async def supervisor_node(state: PlatformState) -> Command:
    """Mock Supervisor turn.

    At slice 3 the Supervisor's "decision" is deterministic from state:
      - If a run is in progress (status indicates active investigation) →
        forward to orchestrator.
      - Otherwise emit a chat reply and END (chat-only turn).

    The Supervisor's tool calls (investigate / approve / etc.) are
    invoked from the RPC layer, NOT from inside the node. The node's
    job is to convert state into the next routing decision.
    """
    # The mock client is exercised so we keep the call graph honest —
    # the response itself is canned (see agentforge.mocks.mock_anthropic).
    client = get_anthropic_client()
    last_text = _last_user_text(state.get("messages") or [])
    with bind_ledger_context(
        run_id=state.get("run_id"), agent_type="supervisor", operation="llm.call",
    ):
        response = client.messages.create(
            model=settings.claude_haiku_model,
            max_tokens=512,
            system="You are AgentForge's user-facing Supervisor. (mock turn)",
            messages=[{"role": "user", "content": last_text or "hello"}],
        )
    # Pull the first text block from the (real-typed) Message object.
    reply_text = ""
    for block in getattr(response, "content", []) or []:
        if getattr(block, "type", None) == "text":
            reply_text = getattr(block, "text", "") or ""
            break
    if not reply_text:
        reply_text = "(supervisor mock response)"

    status = state.get("status") or "idle"
    next_target = state.get("next_target")

    # Route to orchestrator when an investigation is active. Mid-investigation
    # statuses include 'recon', 'investigating', 'documenting', 'evaluating'
    # plus the post-approval 'approved' transition.
    if status in {"recon", "approved", "investigating", "documenting", "evaluating"} or next_target:
        return Command(
            goto="orchestrator",
            update={
                "messages": [AIMessage(content=reply_text)],
            },
        )

    # Chat-only turn — END the graph; caller (RPC layer) gets the reply.
    return Command(
        goto=END,
        update={
            "messages": [AIMessage(content=reply_text)],
        },
    )
