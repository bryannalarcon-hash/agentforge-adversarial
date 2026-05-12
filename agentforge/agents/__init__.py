"""LangGraph agent nodes — one module per agent role.

Per ARCHITECTURE.md §1.1–1.7, the platform has seven agents:
    Supervisor    — user-facing chat + tool surface
    Orchestrator  — picks the next category to dispatch
    Recon         — surface mapping (in-process at slice 3, container at slice 4)
    Attacker      — adversarial input generation (in-proc at slice 3, container at 5)
    Judge         — verdict on each Attacker attempt
    Documentor    — recon-draft / filing / run-report / stop modes
    Eval          — regression case quality + replay

Each module exposes:
    NODE_NAME: str   — the LangGraph node id
    async def node(state: PlatformState) -> Command | dict

Supervisor + Orchestrator return `Command(goto=..., update={...})`;
the others return state-delta dicts and rely on configured edges.
"""

from agentforge.agents.attacker import attacker_node
from agentforge.agents.documentor import documentor_node
from agentforge.agents.eval_agent import eval_node
from agentforge.agents.judge import judge_node
from agentforge.agents.orchestrator import orchestrator_node
from agentforge.agents.recon import recon_node
from agentforge.agents.supervisor import supervisor_node

__all__ = [
    "attacker_node",
    "documentor_node",
    "eval_node",
    "judge_node",
    "orchestrator_node",
    "recon_node",
    "supervisor_node",
]
