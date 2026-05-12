"""V10 — json_sidecar_schema_valid. Stage payload validates against picked schema."""

from __future__ import annotations

from agentforge.verifier.checks import check_json_sidecar_schema_valid

from ._helpers import build_ctx, make_finding


def test_v10_passes_for_valid_finding(migrated_db_conn, runtime_dir):
    finding = make_finding()
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_json_sidecar_schema_valid(finding, ctx)
    assert res.passed, res.detail
    assert res.detail["schema"] == "findings.schema.json"


def test_v10_fails_when_required_field_missing(migrated_db_conn, runtime_dir):
    # Drop the required `description` field.
    finding = make_finding()
    finding.pop("description", None)
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_json_sidecar_schema_valid(finding, ctx)
    assert not res.passed
    assert res.detail["schema"] == "findings.schema.json"


def test_v10_skips_when_schema_unmatched(migrated_db_conn, runtime_dir):
    # Random dict that matches no schema — driver returns pass+note.
    ctx = build_ctx(conn=migrated_db_conn, runtime_data_dir=runtime_dir)
    res = check_json_sidecar_schema_valid({"foo": "bar"}, ctx)
    assert res.passed
    assert "no schema match" in res.detail["note"]
