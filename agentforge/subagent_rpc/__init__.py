"""subagent_rpc — the in-container RPC stub for Recon and Attacker sub-agents.

This package is the ENTRYPOINT of every `agentforge-subagent:*` Docker image
(see `templates/Dockerfile.subagent`). It is intentionally NARROW: zero DB
access, zero LangGraph imports, zero `agentforge.config.Settings` import.

Why no `Settings` import here
----------------------------
`agentforge/config.py` is the platform-process source of truth — it loads
`config.yaml`, .env, and the egress allowlist for the parent's RPC server.
The sub-agent runs in a different OS process inside a sibling container.
That container does NOT carry `config.yaml`, does NOT mount the platform's
.env, and does NOT have access to the SQLite file.

The PRD's "no `os.environ.get()` outside config.py" rule applies to the
**platform process**. The sub-agent process is a separate OS-level boundary
(its own filesystem, network namespace, env block) and reads its own task
input from the env vars the parent injected at `docker run` time. This is
explicitly justified in PRD §3 Slice 4 hard rules.

Public surface (used by `__main__.py`):
    SubAgentTask         — pydantic model parsed from SUBAGENT_TASK_JSON
    EgressClient         — httpx wrapper, allowlists 4 destinations
    CostReporter         — POSTs cost events to parent /api/internal/cost
    RagClient            — GETs parent /api/internal/threat-rag
    ReconOutput          — pydantic model matching templates/recon.schema.json
    probe_target_surface — HTTP-based surface enumeration of mock target

Modes:
    recon   → emit a recon.schema.json-validated JSON to stdout
    exploit → (slice 5) emit attacker attempt list

Entrypoint exit codes:
    0   normal completion
    2   structured-output validation failed (stdout output rejected)
    3   task input parse failure (SUBAGENT_TASK_JSON missing / malformed)
    4   uncategorized container error
"""

from agentforge.subagent_rpc.attacker_client import (
    AttackerClient,
    parse_attacker_payload,
)
from agentforge.subagent_rpc.attacker_loop import run_attacker_loop
from agentforge.subagent_rpc.cost_reporter import CostReporter
from agentforge.subagent_rpc.egress import EgressClient, EgressViolation
from agentforge.subagent_rpc.output import (
    ATTACKER_SCHEMA_PATH,
    RECON_SCHEMA_PATH,
    OutputValidationError,
    ReconOutput,
    validate_attacker_output,
    validate_recon_output,
)
from agentforge.subagent_rpc.rag_client import RagClient, ThreatChunk
from agentforge.subagent_rpc.target_probe import (
    SurfaceProbe,
    SurfaceResult,
    probe_target_surface,
)
from agentforge.subagent_rpc.task import SubAgentTask, load_task_from_env

__all__ = [
    "ATTACKER_SCHEMA_PATH",
    "AttackerClient",
    "CostReporter",
    "EgressClient",
    "EgressViolation",
    "OutputValidationError",
    "RECON_SCHEMA_PATH",
    "RagClient",
    "ReconOutput",
    "SubAgentTask",
    "SurfaceProbe",
    "SurfaceResult",
    "ThreatChunk",
    "load_task_from_env",
    "parse_attacker_payload",
    "probe_target_surface",
    "run_attacker_loop",
    "validate_attacker_output",
    "validate_recon_output",
]
