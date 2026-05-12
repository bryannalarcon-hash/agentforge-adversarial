"""Tools the Supervisor exposes to the LLM.

Per ARCHITECTURE.md §1.1 and PRD §3 Slice 3, six tools form the
Supervisor's surface area:

    investigate(url, scope?, hands_off?)
    approve()
    modify_scope(scope)
    reject()
    set_hands_off(value)
    stop()

The tools live in `agentforge.tools.supervisor_tools` and are also
re-used by the RPC layer (`/api/conversations/:id/resume`) to advance
interrupted graphs without going through the LLM.
"""

from agentforge.tools.supervisor_tools import (
    SUPERVISOR_TOOLS,
    InvestigateError,
    approve,
    investigate,
    modify_scope,
    reject,
    set_hands_off,
    stop,
)

__all__ = [
    "InvestigateError",
    "SUPERVISOR_TOOLS",
    "approve",
    "investigate",
    "modify_scope",
    "reject",
    "set_hands_off",
    "stop",
]
