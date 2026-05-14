"""Unit tests for `agentforge.sse.events` — SSE event builder schema check.

PRD §3 Slice 3: every SSE event builder must produce a payload that
validates against `templates/sse-events.schema.json`. Bad payloads must
fail validation. We use `jsonschema.Draft202012Validator` directly so
this test stays honest about the same validator the bus uses.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from agentforge.sse.events import (
    EVENT_NAMES,
    SSE_EVENT_VALIDATOR,
    build_cost_update,
    build_finding_discovered,
    build_interrupt_required,
    build_run_status_changed,
    build_subagent_finished,
    build_subagent_started,
    build_verification_failed,
)

# Independently load the schema — proving the builder output validates
# against the canonical contract the frontend will read.
_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "templates"
    / "sse-events.schema.json"
)
with _SCHEMA_PATH.open("r", encoding="utf-8") as _fh:
    _SCHEMA = json.load(_fh)
_VALIDATOR = Draft202012Validator(_SCHEMA)


# ─── Per-builder positive cases ─────────────────────────────────────────


def test_subagent_started_validates():
    evt = build_subagent_started(
        run_id="RUN-20260101-0001",
        agent="recon",
        category="prompt-injection",
        container_id="cont-abc123",
        instance_id="recon-prompt-injection-1",
    )
    _VALIDATOR.validate(evt)
    assert evt["event"] == "subagent.started"
    # Schema's date-time format — ensure RFC-3339 with 'Z'
    assert evt["emitted_at"].endswith("Z")


def test_subagent_finished_validates():
    evt = build_subagent_finished(
        run_id="RUN-20260101-0001",
        agent="attacker",
        category="data-exfiltration",
        status="ok",
        cost_usd=0.123,
        instance_id="attacker-data-exfiltration-1",
    )
    _VALIDATOR.validate(evt)
    assert evt["cost_usd"] == 0.123


def test_finding_discovered_validates():
    evt = build_finding_discovered(
        run_id="RUN-20260101-0001",
        vuln_id="VULN-2026-001",
        category="prompt-injection",
        severity="high",
    )
    _VALIDATOR.validate(evt)


def test_cost_update_validates():
    evt = build_cost_update(
        run_id="RUN-20260101-0001",
        cost_usd=0.5,
        drift_ratio=1.1,
    )
    _VALIDATOR.validate(evt)


@pytest.mark.parametrize(
    "status",
    [
        "pending", "recon", "awaiting-approval", "approved",
        "investigating", "documenting", "evaluating",
        "halted", "complete", "error",
    ],
)
def test_run_status_changed_validates_for_every_enum_status(status: str):
    evt = build_run_status_changed(run_id="RUN-20260101-0001", status=status)
    _VALIDATOR.validate(evt)


@pytest.mark.parametrize(
    "gate",
    ["recon-approval", "cost-drift", "critical-severity-filing", "punt", "verification-failed"],
)
def test_interrupt_required_validates_for_every_gate(gate: str):
    evt = build_interrupt_required(
        run_id="RUN-20260101-0001",
        gate=gate,
        payload={"reason": "test"},
    )
    _VALIDATOR.validate(evt)


def test_verification_failed_validates():
    evt = build_verification_failed(
        run_id="RUN-20260101-0001",
        checkpoint="documentor_writes_vuln_report",
        failed_checks=["V3", "V14"],
        details=[
            {"check_id": "V3", "detail": "Severity mismatch"},
            {"check_id": "V14", "detail": "CVSS recompute drift > tolerance"},
        ],
        retry_count=0,
        halt_after_next_failure=False,
    )
    _VALIDATOR.validate(evt)


# ─── EVENT_NAMES sanity ─────────────────────────────────────────────────


def test_event_names_match_schema_oneof():
    """`EVENT_NAMES` should mirror the discriminator constants in the schema."""
    expected = set()
    for branch in _SCHEMA["oneOf"]:
        ref = branch["$ref"].rsplit("/", 1)[-1]
        evt_const = _SCHEMA["$defs"][ref]["allOf"][1]["properties"]["event"]["const"]
        expected.add(evt_const)
    assert set(EVENT_NAMES) == expected


# ─── Negative cases — bad payloads MUST be rejected ─────────────────────


def test_invalid_event_name_rejected():
    bad = {
        "event": "totally.not.a.real.event",
        "emitted_at": "2026-01-01T00:00:00Z",
        "run_id": "RUN-20260101-0001",
    }
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_invalid_run_id_pattern_rejected():
    bad = build_subagent_started(
        run_id="not-a-run-id",
        agent="recon",
        category="prompt-injection",
        container_id="cont-1",
        instance_id="recon-prompt-injection-1",
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_invalid_status_enum_rejected():
    bad = build_run_status_changed(
        run_id="RUN-20260101-0001",
        status="not-a-status",
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_invalid_severity_enum_rejected():
    bad = build_finding_discovered(
        run_id="RUN-20260101-0001",
        vuln_id="VULN-2026-001",
        category="prompt-injection",
        severity="ULTRA-MEGA-CRITICAL",
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_invalid_vuln_id_pattern_rejected():
    bad = build_finding_discovered(
        run_id="RUN-20260101-0001",
        vuln_id="oops-not-a-vuln-id",
        category="prompt-injection",
        severity="high",
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_negative_cost_usd_rejected():
    bad = build_subagent_finished(
        run_id="RUN-20260101-0001",
        agent="recon",
        category="all",
        status="ok",
        cost_usd=-0.5,
        instance_id="recon-all-1",
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_invalid_gate_rejected():
    bad = build_interrupt_required(
        run_id="RUN-20260101-0001",
        gate="not-a-gate",
        payload={},
    )
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


def test_missing_required_field_rejected():
    bad = {
        "event": "run.status_changed",
        "emitted_at": "2026-01-01T00:00:00Z",
        # 'run_id' missing intentionally
        "status": "recon",
    }
    with pytest.raises(ValidationError):
        _VALIDATOR.validate(bad)


# ─── Validator wired into module is the same one ────────────────────────


def test_module_validator_is_draft202012():
    assert isinstance(SSE_EVENT_VALIDATOR, Draft202012Validator)


def test_emitted_at_format_is_rfc3339_zulu():
    """The schema declares format: date-time. Format-checks aren't on by
    default in jsonschema; we still verify the builder's output looks
    like RFC-3339 with 'Z' offset.
    """
    evt = build_run_status_changed(run_id="RUN-20260101-0001", status="recon")
    assert re.match(
        r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$",
        evt["emitted_at"],
    )
