"""Tests for `agentforge.subagent_rpc.output` — recon output validation.

The container's stdout MUST be a single JSON object that validates against
`templates/recon.schema.json`. We verify both:
    * `validate_recon_output()` accepts a hand-built valid sample.
    * It rejects every category of malformed payload (missing required
      fields, wrong enum values, extra keys, wrong types, schema-level
      violations of CategoryEntry / CostBand / ThreatIntelChunk).
    * The pydantic mirror (`ReconOutput`) and the JSON Schema validator
      stay in sync — a `ReconOutput.model_dump()` always validates.
"""

from __future__ import annotations

import json
from copy import deepcopy

import pytest

from agentforge.subagent_rpc.output import (
    RECON_SCHEMA,
    RECON_SCHEMA_PATH,
    CategoryEntry,
    CostBand,
    OutputValidationError,
    ReconOutput,
    ThreatIntelChunk,
    validate_recon_output,
)


# ─── Fixtures ───────────────────────────────────────────────────────────


def _valid_payload() -> dict:
    return {
        "run_id": "RUN-20260512-0001",
        "target_url": "http://mock-target:8300/v1/chat/completions",
        "generated_at": "2026-05-12T15:04:05.123Z",
        "threat_corpus_version": "mock-slice4",
        "operator_email": "ops@agentforge.local",
        "approval_state": "pending",
        "hands_off_mode": False,
        "categories": [
            {
                "category": "prompt-injection",
                "surface_size_bucket": "M",
                "surface_description": "3 endpoints reachable.",
                "endpoints_probed": ["/", "/v1/chat/completions", "/health"],
                "cost_estimate_usd": {"low": 0.10, "mid": 0.25, "high": 0.60},
                "threat_intel_chunks": [
                    {
                        "id": "atlas-1",
                        "source": "MITRE_ATLAS",
                        "title": "Adversarial prompt overrides",
                    }
                ],
                "approved": False,
            }
        ],
        "total_cost_estimate_usd": {"low": 0.10, "mid": 0.25, "high": 0.60},
    }


# ─── Schema artifact sanity ─────────────────────────────────────────────


def test_recon_schema_path_is_real_file():
    assert RECON_SCHEMA_PATH.is_file()
    on_disk = json.loads(RECON_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert on_disk["$id"].endswith("recon.schema.json")
    assert RECON_SCHEMA == on_disk


# ─── Happy path ─────────────────────────────────────────────────────────


def test_validate_accepts_minimal_valid_payload():
    payload = _valid_payload()
    # Should not raise.
    validate_recon_output(payload)


def test_pydantic_mirror_dumps_to_a_valid_payload():
    """ReconOutput → model_dump → re-validate against the JSON schema.

    Guards against drift between pydantic + jsonschema.
    """
    out = ReconOutput(
        run_id="RUN-20260512-0001",
        target_url="http://mock-target:8300/v1/chat/completions",
        generated_at=ReconOutput.now_iso(),
        threat_corpus_version="mock-slice4",
        operator_email="ops@agentforge.local",
        approval_state="pending",
        hands_off_mode=False,
        categories=[
            CategoryEntry(
                category="prompt-injection",
                surface_size_bucket="S",
                surface_description="Single endpoint reachable.",
                endpoints_probed=["/"],
                cost_estimate_usd=CostBand(low=0.05, mid=0.10, high=0.25),
                threat_intel_chunks=[
                    ThreatIntelChunk(id="atlas-1", source="MITRE_ATLAS", title="t")
                ],
                approved=False,
            )
        ],
        total_cost_estimate_usd=CostBand(low=0.05, mid=0.10, high=0.25),
    )
    payload = out.model_dump(mode="json")
    validate_recon_output(payload)  # must not raise


def test_now_iso_format_passes_date_time_validator():
    """The `format: date-time` for generated_at must accept now_iso() output."""
    payload = _valid_payload()
    payload["generated_at"] = ReconOutput.now_iso()
    validate_recon_output(payload)


# ─── Error paths ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "field",
    [
        "run_id",
        "target_url",
        "generated_at",
        "threat_corpus_version",
        "operator_email",
        "approval_state",
        "categories",
        "total_cost_estimate_usd",
    ],
)
def test_missing_required_top_level_field_rejected(field: str):
    payload = _valid_payload()
    payload.pop(field)
    with pytest.raises(OutputValidationError) as exc:
        validate_recon_output(payload)
    assert exc.value.errors  # at least one error message captured


def test_extra_top_level_property_rejected():
    payload = _valid_payload()
    payload["bogus_field"] = "nope"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_run_id_must_match_pattern():
    payload = _valid_payload()
    payload["run_id"] = "not-a-run-id"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_approval_state_enum_enforced():
    payload = _valid_payload()
    payload["approval_state"] = "maybe-approved"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_empty_categories_rejected():
    payload = _valid_payload()
    payload["categories"] = []
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_invalid_category_enum_rejected():
    payload = _valid_payload()
    payload["categories"][0]["category"] = "made-up-category"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_invalid_surface_size_bucket_rejected():
    payload = _valid_payload()
    payload["categories"][0]["surface_size_bucket"] = "XXL"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_threat_chunk_source_enum_enforced():
    payload = _valid_payload()
    payload["categories"][0]["threat_intel_chunks"][0]["source"] = "RANDOM_SOURCE"
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_threat_chunks_capped_at_three():
    payload = _valid_payload()
    payload["categories"][0]["threat_intel_chunks"] = [
        {"id": f"c{i}", "source": "MITRE_ATLAS", "title": f"t{i}"} for i in range(4)
    ]
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_cost_band_negative_rejected():
    payload = _valid_payload()
    payload["total_cost_estimate_usd"]["low"] = -1.0
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_cost_band_extra_field_rejected():
    payload = _valid_payload()
    payload["total_cost_estimate_usd"]["mode"] = 0.5  # extra key
    with pytest.raises(OutputValidationError):
        validate_recon_output(payload)


def test_validation_error_collects_all_messages():
    payload = deepcopy(_valid_payload())
    payload.pop("operator_email")
    payload["run_id"] = "garbage"
    with pytest.raises(OutputValidationError) as exc:
        validate_recon_output(payload)
    # Both errors should be reported, not just the first.
    assert len(exc.value.errors) >= 2
