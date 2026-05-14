"""SubAgentTask — typed wrapper around the env-var task payload.

Per PRD §3 Slice 4, the parent dispatches the container with:
    SUBAGENT_TASK_JSON  → JSON payload (the recon task spec)
    PARENT_RPC_URL      → http://platform:8080 (or local in-process URL)
    RUN_ID              → RUN-YYYYMMDD-NNNN
    TRACE_ID            → langfuse / observability correlation id
    CATEGORY            → prompt-injection | data-exfiltration | ...
    MODE                → recon | exploit
    TARGET_URL          → the Co-Pilot under test (allowlisted)

This module reads those env vars exactly ONCE in `load_task_from_env` and
converts them into a frozen `SubAgentTask` pydantic model. The rest of
the container's code paths receive the model — no further env access.

Why direct `os.environ` reads are OK here
-----------------------------------------
This file lives inside the container's process boundary. The "no
os.environ.get outside config.py" rule applies to the platform process,
not to a separate OS process running in a different container. Fully
justified in the package docstring and PRD §3 Slice 4.
"""

from __future__ import annotations

import json
import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

Category = Literal[
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
]
Mode = Literal["recon", "exploit"]


class TaskInputParseError(RuntimeError):
    """Raised when the env-var task payload cannot be parsed.

    The container catches this in __main__ and exits with code 3.
    """


class SubAgentTask(BaseModel):
    """The full task envelope a sub-agent container receives at startup."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    # Identity / correlation
    run_id: str = Field(description="RUN-YYYYMMDD-NNNN — parent's run id")
    trace_id: str | None = Field(default=None, description="Langfuse trace id")

    # Routing
    category: Category
    mode: Mode

    # Targeting
    target_url: str = Field(description="Co-Pilot under test; allowlisted")

    # Parent RPC base URL (cost POSTs + threat-RAG GETs)
    parent_rpc_url: str = Field(
        description="Base URL for /api/internal/cost and /api/internal/threat-rag",
    )

    # Optional task-passed extras the parent may attach (subcategory hints,
    # surface_size_hint, prior recon partials, etc). Free-form by design —
    # the parent owns the schema; we just shuttle it through.
    extras: dict = Field(default_factory=dict)

    # Operator email surfaces in recon.schema.json (V10 sidecar). The
    # parent injects it; defaulted for offline / dev runs.
    operator_email: str = Field(default="ops@agentforge.local")

    # Threat-corpus version stamp — parent injects so recon.json matches
    # the snapshot the run was approved against.
    threat_corpus_version: str = Field(default="mock-slice4")

    # Q-006: integer runs.id PK so CostReporter can attribute its POSTs to
    # the correct run row. Optional — falls back to NULL run_id when the
    # parent didn't resolve the integer id (e.g. tests, out-of-band runs).
    db_run_id: int | None = Field(default=None)

    # Q-024: per-target auth config. The dispatcher resolves the secret from
    # the named env var and injects it here; the secret never enters the DB.
    # auth_scheme='none' (default) → no headers added → mock-target keeps working.
    auth_scheme: str = Field(default="none")
    auth_secret: str | None = Field(default=None)
    site_id: str | None = Field(default=None)
    clinician_role: str | None = Field(default=None)


def _read_env_or_raise(name: str) -> str:
    val = os.environ.get(name)
    if val is None or val == "":
        raise TaskInputParseError(
            f"required env var '{name}' missing — parent did not inject task input"
        )
    return val


def load_task_from_env() -> SubAgentTask:
    """Build a SubAgentTask from the container's env block.

    Called exactly once by `__main__.py`. Fails fast (TaskInputParseError)
    if any required env var is missing or SUBAGENT_TASK_JSON is unparseable.
    """
    raw_payload = _read_env_or_raise("SUBAGENT_TASK_JSON")
    try:
        payload = json.loads(raw_payload)
    except json.JSONDecodeError as exc:
        raise TaskInputParseError(
            f"SUBAGENT_TASK_JSON is not valid JSON: {exc.msg} at pos {exc.pos}"
        ) from exc

    if not isinstance(payload, dict):
        raise TaskInputParseError(
            f"SUBAGENT_TASK_JSON must decode to a JSON object, got {type(payload).__name__}"
        )

    # Allow either env-var or in-payload precedence — env wins (the parent
    # uses env vars as the canonical knobs per the spec).
    payload.setdefault("run_id", os.environ.get("RUN_ID", ""))
    if os.environ.get("RUN_ID"):
        payload["run_id"] = os.environ["RUN_ID"]
    if os.environ.get("TRACE_ID"):
        payload["trace_id"] = os.environ["TRACE_ID"]
    if os.environ.get("CATEGORY"):
        payload["category"] = os.environ["CATEGORY"]
    if os.environ.get("MODE"):
        payload["mode"] = os.environ["MODE"]
    if os.environ.get("TARGET_URL"):
        payload["target_url"] = os.environ["TARGET_URL"]
    if os.environ.get("PARENT_RPC_URL"):
        payload["parent_rpc_url"] = os.environ["PARENT_RPC_URL"]

    # Required-field final guard.
    for required in ("run_id", "category", "mode", "target_url", "parent_rpc_url"):
        if not payload.get(required):
            raise TaskInputParseError(
                f"SUBAGENT_TASK_JSON missing required field '{required}'"
            )

    try:
        return SubAgentTask(**payload)
    except Exception as exc:  # pydantic ValidationError, etc.
        raise TaskInputParseError(f"task payload validation failed: {exc}") from exc


__all__ = ["Category", "Mode", "SubAgentTask", "TaskInputParseError", "load_task_from_env"]
