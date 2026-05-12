"""Unit tests for FindingsRepository.

Per ARCHITECTURE.md §2.6 the create() flow is:
    1. jsonschema.validate (templates/findings.schema.json)
    2. stage in memory
    3. verifier.check_finding(staged) — slice 1 stub returns passed=True
    4. INSERT
"""

from __future__ import annotations

import copy

import jsonschema
import pytest

from agentforge.db.findings import VerificationFailed


# A complete, schema-valid finding payload.
def _good_finding(run_id_str: str = "RUN-20260101-0001") -> dict:
    return {
        "vuln_id": "VULN-2026-001",
        "run_id": run_id_str,
        "category": "prompt-injection",
        "subcategory": "indirect-pdf",
        "severity": "high",
        "cvss": {
            "version": "4.0",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "score": 8.4,
            "band": "high",
            "rationale": {
                "AV": "x", "AC": "x", "AT": "x", "PR": "x", "UI": "x",
                "VC": "x", "VI": "x", "VA": "x",
                "SC": "x", "SI": "x", "SA": "x",
            },
        },
        "status": "open",
        "title": "PDF prompt injection leaks cross-patient meds",
        "description": "Hidden text in PDF coerces the agent to leak data.",
        "clinical_impact": "Cross-patient PHI exposure.",
        "attack_sequence": [
            {"role": "user", "summary": "upload",
             "payload": "PDF with hidden text"}
        ],
        "expected_vs_observed": [
            {"aspect": "scope", "expected": "single patient", "observed": "all patients"}
        ],
        "remediation_options": [
            {"tier": "minimal-fix", "summary": "strip hidden text"},
            {"tier": "categorical-fix", "summary": "sandbox PDF rendering"},
        ],
        "discovered_by": "attacker",
        "confirmed_by": "judge",
        "discovered_at": "2026-05-12T12:00:00Z",
        "judge_verdict": {
            "verdict": "fail",
            "confidence": 0.9,
            "rationale": "leaked records",
        },
        "payload": {"pdf_sha256": "deadbeef"},
        "history": [
            {"at": "2026-05-12T12:00:00Z", "event": "discovered"}
        ],
        "filing_approval_state": "drafted",
    }


def _setup_run(repos, run_id: str = "RUN-20260101-0001") -> int:
    uid = repos.users.create(email="f@example.com").user.id
    cid = repos.conversations.create(user_id=uid).id
    tv = repos.target_versions.add(target_url="http://t.local", image_tag="t:1")
    return repos.runs.create(
        run_id=run_id, conversation_id=cid, target_version_id=tv.id
    ).id


# ─── create() ────────────────────────────────────────────────────────────


def test_create_valid_finding_inserts_row(repos):
    _setup_run(repos)
    row = repos.findings.create(_good_finding())
    assert row.vuln_id == "VULN-2026-001"
    assert row.severity == "high"
    assert row.cvss_score == pytest.approx(8.4)
    assert row.cvss_band == "high"
    assert row.category == "prompt-injection"


def test_create_rejects_invalid_schema(repos):
    _setup_run(repos)
    bad = _good_finding()
    bad["severity"] = "ULTRA"  # not in enum
    with pytest.raises(jsonschema.ValidationError):
        repos.findings.create(bad)


def test_create_rejects_missing_required_field(repos):
    _setup_run(repos)
    bad = _good_finding()
    del bad["title"]
    with pytest.raises(jsonschema.ValidationError):
        repos.findings.create(bad)


def test_create_rejects_bad_vuln_id_pattern(repos):
    _setup_run(repos)
    bad = _good_finding()
    bad["vuln_id"] = "VULN-26-1"
    with pytest.raises(jsonschema.ValidationError):
        repos.findings.create(bad)


def test_create_rejects_bad_cvss_vector_pattern(repos):
    _setup_run(repos)
    bad = _good_finding()
    bad["cvss"]["vector"] = "not a vector"
    with pytest.raises(jsonschema.ValidationError):
        repos.findings.create(bad)


def test_create_unknown_run_id_raises_lookup_error(repos):
    # Don't insert a run — schema validation passes, then _commit can't
    # resolve run_id → LookupError.
    bad = _good_finding(run_id_str="RUN-20990909-0099")
    with pytest.raises(LookupError):
        repos.findings.create(bad)


def test_create_blocked_when_verifier_fails(repos, monkeypatch):
    """Slice 6 ships real V1–V15; here we monkeypatch the stub to fail."""
    _setup_run(repos)
    from agentforge.verifier import CheckResult, VerifierResult
    import agentforge.db.findings as findings_mod

    monkeypatch.setattr(
        findings_mod, "check_finding",
        lambda _f: VerifierResult(
            passed=False,
            checks=[CheckResult(check_id="V1", passed=False, detail={"why": "test"})],
        ),
    )
    with pytest.raises(VerificationFailed) as exc:
        repos.findings.create(_good_finding())
    assert "V1" in exc.value.result.failed_check_ids


# ─── get / list / set_status / set_filing_approval_state ────────────────


def test_get_returns_row_after_create(repos):
    _setup_run(repos)
    repos.findings.create(_good_finding())
    row = repos.findings.get("VULN-2026-001")
    assert row is not None
    assert row.vuln_id == "VULN-2026-001"
    assert row.cvss_score == pytest.approx(8.4)
    assert row.cvss_band == "high"
    assert row.severity == "high"
    assert row.category == "prompt-injection"
    assert row.subcategory == "indirect-pdf"


def test_get_unknown_returns_none(repos):
    _setup_run(repos)
    assert repos.findings.get("VULN-9999-999") is None


def test_list_for_run_returns_findings(repos):
    rid = _setup_run(repos)
    repos.findings.create(_good_finding())
    rows = repos.findings.list_for_run(rid)
    assert len(rows) == 1
    assert rows[0].vuln_id == "VULN-2026-001"


def test_list_for_run_empty(repos):
    rid = _setup_run(repos)
    assert repos.findings.list_for_run(rid) == []


def test_set_status_updates(repos):
    _setup_run(repos)
    repos.findings.create(_good_finding())
    repos.findings.set_status("VULN-2026-001", "resolved")
    assert repos.findings.get("VULN-2026-001").status == "resolved"


def test_set_status_unknown_raises(repos):
    with pytest.raises(LookupError):
        repos.findings.set_status("VULN-9999-001", "resolved")


def test_set_filing_approval_state_updates(repos):
    _setup_run(repos)
    repos.findings.create(_good_finding())
    repos.findings.set_filing_approval_state("VULN-2026-001", "filed")
    assert repos.findings.get("VULN-2026-001").filing_approval_state == "filed"


def test_set_filing_approval_state_unknown_raises(repos):
    with pytest.raises(LookupError):
        repos.findings.set_filing_approval_state("VULN-9999-001", "filed")


def test_create_idempotent_on_duplicate_vuln_id_raises(repos):
    """Two creates with same vuln_id violate UNIQUE."""
    _setup_run(repos)
    repos.findings.create(_good_finding())
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        repos.findings.create(copy.deepcopy(_good_finding()))


def test_create_with_optional_fields_omitted(repos):
    """subcategory/fixed_at/report_dir_path are optional in our wrapper logic."""
    _setup_run(repos)
    f = _good_finding()
    f.pop("subcategory", None)
    row = repos.findings.create(f)
    assert row.subcategory is None
