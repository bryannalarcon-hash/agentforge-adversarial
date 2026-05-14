"""Event builders + JSON-Schema validator for the SSE stream.

Each builder returns a plain dict (not a dataclass instance) because that
is what the bus serializes; we keep the bus payload identical to what the
frontend will eventually parse, and validate the dict against
`templates/sse-events.schema.json` before publishing.

Why dicts instead of dataclasses on the wire? Two reasons:
  1. The schema is the canonical contract — the frontend reads JSON and
     can't know about Python dataclasses. Round-tripping through the
     schema validator at publish time is cheaper than building objects
     just to serialize them.
  2. The seven event shapes share little structure. A dataclass per
     event would force a hierarchy that didn't pay rent.

If a builder produces an invalid dict, validation raises at publish time;
that is a programmer bug, not a runtime failure mode — so we surface it
loudly rather than swallowing.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

# ─── Schema load (once, at import time) ──────────────────────────────────
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_SCHEMA_PATH = _REPO_ROOT / "templates" / "sse-events.schema.json"
with _SCHEMA_PATH.open("r", encoding="utf-8") as _fh:
    _SSE_SCHEMA = json.load(_fh)

SSE_EVENT_VALIDATOR = Draft202012Validator(_SSE_SCHEMA)

# Keep the closed set of event names in one place so callers can guard
# their own consumers without re-reading the schema.
EVENT_NAMES: tuple[str, ...] = (
    "subagent.started",
    "subagent.finished",
    "finding.discovered",
    "cost.update",
    "run.status_changed",
    "interrupt.required",
    "verification.failed",
)


def _now_iso() -> str:
    """Schema requires `format: date-time` — emit RFC-3339 with millisecond precision."""
    return (
        datetime.now(tz=UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


# ─── Builders ────────────────────────────────────────────────────────────
def build_subagent_started(
    *,
    run_id: str,
    agent: str,
    category: str,
    container_id: str,
    instance_id: str,
) -> dict[str, Any]:
    """Q-031: `instance_id` (`<agent>-<category>-<seq>`) disambiguates two
    spawns of the same agent+category within a run; the frontend uses it
    as the React key for activity-panel rows.
    """
    return {
        "event": "subagent.started",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "agent": agent,
        "category": category,
        "container_id": container_id,
        "instance_id": instance_id,
    }


def build_subagent_finished(
    *,
    run_id: str,
    agent: str,
    category: str,
    status: str,
    cost_usd: float,
    instance_id: str,
) -> dict[str, Any]:
    return {
        "event": "subagent.finished",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "agent": agent,
        "category": category,
        "status": status,
        "cost_usd": float(cost_usd),
        "instance_id": instance_id,
    }


def build_finding_discovered(
    *, run_id: str, vuln_id: str, category: str, severity: str
) -> dict[str, Any]:
    return {
        "event": "finding.discovered",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "vuln_id": vuln_id,
        "category": category,
        "severity": severity,
    }


def build_cost_update(
    *, run_id: str, cost_usd: float, drift_ratio: float
) -> dict[str, Any]:
    return {
        "event": "cost.update",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "cost_usd": float(cost_usd),
        "drift_ratio": float(drift_ratio),
    }


def build_run_status_changed(*, run_id: str, status: str) -> dict[str, Any]:
    return {
        "event": "run.status_changed",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "status": status,
    }


def build_interrupt_required(
    *, run_id: str, gate: str, payload: dict[str, Any]
) -> dict[str, Any]:
    return {
        "event": "interrupt.required",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "gate": gate,
        "payload": payload,
    }


def build_verification_failed(
    *,
    run_id: str,
    checkpoint: str,
    failed_checks: list[str],
    details: list[dict[str, str]],
    retry_count: int,
    halt_after_next_failure: bool,
) -> dict[str, Any]:
    return {
        "event": "verification.failed",
        "emitted_at": _now_iso(),
        "run_id": run_id,
        "checkpoint": checkpoint,
        "failed_checks": list(failed_checks),
        "details": list(details),
        "retry_count": int(retry_count),
        "halt_after_next_failure": bool(halt_after_next_failure),
    }
