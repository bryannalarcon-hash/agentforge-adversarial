"""Subsystem test: full SQLite + sqlite-vec stack.

Per PRD §3 Slice 1 acceptance:
- Bring up SQLite + sqlite-vec extension on a real on-disk file.
- Run the migration runner.
- Exercise CRUD against each of 17 tables.
- Assert sqlite-vec virtual table works (insert + k-NN).
- Assert cost_ledger triggers reject UPDATE/DELETE (V11 invariant).
- Assert RunsRepository state machine rejects illegal transitions.
- Assert FindingsRepository.create() validates against templates/findings.schema.json.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import jsonschema
import pytest

from agentforge.db import (
    ConversationsRepository,
    FindingsRepository,
    LedgerRepository,
    MessagesRepository,
    ReconRepository,
    RegressionRepository,
    RunReportsRepository,
    RunsRepository,
    SessionsRepository,
    SubagentInvocationsRepository,
    TargetVersionsRepository,
    ThreatChunksRepository,
    UsersRepository,
    VerificationResultsRepository,
    get_connection,
    init_database,
)
from agentforge.db.runs import InvalidTransition


# Set of tables expected post-migration per ARCHITECTURE.md §2.4.
EXPECTED_TABLES = {
    # auth
    "users", "sessions",
    # conversation / messages
    "conversations", "messages",
    # runs
    "target_versions", "runs", "recon_categories", "subagent_invocations",
    # findings
    "findings",
    # run reports
    "run_reports", "run_report_vulns",
    # verifier
    "verification_results",
    # regression
    "regression_cases",
    # cost
    "cost_ledger",
    # threat corpus
    "threat_chunks", "threat_index_meta",
    # langgraph placeholder
    "langgraph_checkpoints",
}


@pytest.fixture
def fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "subsystem.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:////{str(db_path).lstrip('/')}")
    monkeypatch.setenv("AGENTFORGE_CONFIG_YAML", "/nonexistent/agentforge.yaml")

    # Reload config so settings picks up new DSN.
    import importlib
    import sys
    import agentforge.config as cfg_mod
    importlib.reload(cfg_mod)
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("agentforge") and hasattr(mod, "settings"):
            try:
                setattr(mod, "settings", cfg_mod.settings)
            except Exception:
                pass

    report = init_database()
    assert report["applied"] >= 1
    conn = get_connection()
    yield db_path, conn
    conn.close()


# ─── Schema sanity ──────────────────────────────────────────────────────


def test_migration_creates_all_17_tables(fresh_db):
    db_path, conn = fresh_db
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_schema_%'"
    ).fetchall()
    names = {r["name"] for r in rows}
    missing = EXPECTED_TABLES - names
    assert not missing, f"missing tables: {missing}"
    # Don't assert == — sqlite-vec may add internal helper tables when
    # the threat_chunks_vec virtual table is created.


def test_sqlite_vec_extension_loaded(fresh_db):
    """If sqlite-vec is loaded, vec_version() exists as a SQL function."""
    db_path, conn = fresh_db
    row = conn.execute("SELECT vec_version() AS v").fetchone()
    assert row["v"]


# ─── CRUD against every table ───────────────────────────────────────────


def test_crud_users(fresh_db):
    _db, conn = fresh_db
    repo = UsersRepository(conn=conn)
    created = repo.create(email="u@example.com", role="admin")
    assert repo.get_by_email("u@example.com") is not None
    new_pw = repo.rotate_password("u@example.com")
    assert repo.verify_credentials("u@example.com", new_pw) is not None
    assert repo.verify_credentials("u@example.com", created.temp_password) is None


def test_crud_sessions(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="s@example.com").user.id
    repo = SessionsRepository(conn=conn)
    issued = repo.issue(uid)
    assert repo.resolve(issued.token) is not None
    repo.revoke(issued.token)
    assert repo.resolve(issued.token) is None
    repo.issue(uid)
    repo.issue(uid)
    assert repo.revoke_all_for_user(uid) == 2
    assert repo.purge_expired() == 0


def test_crud_conversations_and_messages(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="c@example.com").user.id
    convs = ConversationsRepository(conn=conn)
    msgs = MessagesRepository(conn=conn)
    cv = convs.create(user_id=uid, title="x")
    convs.update_title(cv.id, "y")
    convs.touch(cv.id)
    assert convs.get(cv.id).title == "y"
    msgs.append(cv.id, "user", "hi")
    msgs.append(cv.id, "assistant", "hello")
    assert len(msgs.list_for_conversation(cv.id)) == 2


def test_crud_target_versions_runs_recon_subagents(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="t@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    targets = TargetVersionsRepository(conn=conn)
    runs = RunsRepository(conn=conn)
    recons = ReconRepository(conn=conn)
    invs = SubagentInvocationsRepository(conn=conn)

    tv = targets.add(target_url="http://t.local", image_tag="t:1")
    assert targets.get_active("http://t.local") is not None
    targets.set_status("http://t.local", "retired")
    assert targets.get_active("http://t.local") is None
    targets.set_status("http://t.local", "active")  # reactivate

    run = runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid,
        target_version_id=tv.id,
    )
    runs.transition("RUN-20260101-0001", "recon")
    runs.transition("RUN-20260101-0001", "awaiting-approval")
    runs.transition("RUN-20260101-0001", "running")
    runs.transition("RUN-20260101-0001", "complete")

    rc = recons.create(
        run_id=run.id, category="prompt-injection",
        surface_size_bucket="M", cost_estimate_usd=0.5,
    )
    recons.set_approved(rc.id, True)
    assert recons.list_for_run(run.id)[0].approved is True

    inv = invs.start(
        run_id=run.id, agent_type="recon",
        category="prompt-injection", container_id="abc",
    )
    invs.finish(inv.id, status="complete", output={"ok": True})
    assert invs.list_for_run(run.id)[0].status == "complete"


# ─── State-machine ──────────────────────────────────────────────────────


def test_run_state_machine_rejects_illegal_transition(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="sm@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://t.local", image_tag="t:1"
    )
    runs = RunsRepository(conn=conn)
    runs.create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    )
    # pending → complete is illegal.
    with pytest.raises(InvalidTransition):
        runs.transition("RUN-20260101-0001", "complete")
    runs.transition("RUN-20260101-0001", "recon")
    runs.transition("RUN-20260101-0001", "halted", halt_reason="user-stop")
    # halted is terminal.
    with pytest.raises(InvalidTransition):
        runs.transition("RUN-20260101-0001", "running")


# ─── Findings: schema validation ────────────────────────────────────────


def test_findings_create_validates_against_schema(fresh_db, tmp_path, monkeypatch):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="fi@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://t.local", image_tag="t:1"
    )
    RunsRepository(conn=conn).create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    )
    repo = FindingsRepository(conn=conn)

    # Slice 6: real V1–V15 verifier requires the VULN folder to exist on disk
    # (V4) and the finding's report_dir_path to resolve (V7). Point the
    # runtime_data_dir at tmp_path and seed the canonical artifact.
    runtime_root = tmp_path / "runtime"
    vuln_root = runtime_root / "reports" / "VULN-2026-001"
    vuln_root.mkdir(parents=True, exist_ok=True)
    (vuln_root / "VULN-2026-001.md").write_text("# VULN-2026-001 (seeded)\n")
    from agentforge.config import settings as live_settings
    monkeypatch.setattr(live_settings, "runtime_data_dir", runtime_root, raising=False)

    good = {
        "vuln_id": "VULN-2026-001",
        "run_id": "RUN-20260101-0001",
        "category": "prompt-injection",
        "severity": "high",
        "cvss": {
            "version": "4.0",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            # 8.6 is the real CVSS v4.0 base score for this vector. The
            # slice-1 stub verifier accepted any number; V14 now recomputes.
            "score": 8.6,
            "band": "high",
            "rationale": {k: "x" for k in
                          ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA",
                           "SC", "SI", "SA"]},
        },
        "status": "open",
        "title": "x", "description": "x", "clinical_impact": "x",
        "attack_sequence": [{"role": "user", "summary": "s", "payload": "p"}],
        "expected_vs_observed": [],
        "remediation_options": [{"tier": "minimal-fix", "summary": "s"}],
        "discovered_by": "attacker", "confirmed_by": "judge",
        "discovered_at": "2026-05-12T12:00:00Z",
        "report_dir_path": "data/reports/VULN-2026-001",
        "judge_verdict": {"verdict": "fail", "confidence": 0.9, "rationale": "r"},
        "payload": {},
        "history": [],
        "filing_approval_state": "drafted",
    }
    row = repo.create(good)
    assert row.vuln_id == "VULN-2026-001"

    # Mutate to break schema → must raise ValidationError.
    bad = {**good}
    bad["vuln_id"] = "VULN-2026-002"
    bad["severity"] = "ULTRA"  # not in enum
    with pytest.raises(jsonschema.ValidationError):
        repo.create(bad)


# ─── Cost ledger triggers (V11) ─────────────────────────────────────────


def test_cost_ledger_blocks_update_and_delete(fresh_db):
    _db, conn = fresh_db
    repo = LedgerRepository(conn=conn)
    repo.append(agent_type="judge", operation="llm.completion", cost_usd=0.01)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE cost_ledger SET cost_usd = 999 WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM cost_ledger WHERE id = 1")


# ─── Run reports + verification + regression ────────────────────────────


def test_run_reports_join_table_and_verifier_results(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="rr@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://t.local", image_tag="t:1"
    )
    run_pk = RunsRepository(conn=conn).create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id

    rr = RunReportsRepository(conn=conn).create(
        report_id="RUN-REPORT-2026-01-01-001",
        run_id=run_pk, run_status="complete",
        md_path="m.md", json_path="j.json",
        vuln_occurrences=[("VULN-2026-001", "discovered")],
    )
    assert RunReportsRepository(conn=conn).list_vulns(rr.id) == [
        ("VULN-2026-001", "discovered")
    ]

    vr = VerificationResultsRepository(conn=conn)
    vr.record(checkpoint="cp", check_id="V1", passed=True, run_id=run_pk)
    assert len(vr.list_for_run(run_pk)) == 1


def test_regression_repo_with_real_finding(fresh_db):
    _db, conn = fresh_db
    uid = UsersRepository(conn=conn).create(email="reg@example.com").user.id
    cid = ConversationsRepository(conn=conn).create(user_id=uid).id
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://t.local", image_tag="t:1"
    )
    run_pk = RunsRepository(conn=conn).create(
        run_id="RUN-20260101-0001", conversation_id=cid, target_version_id=tv.id
    ).id
    # Insert a finding directly so the FK resolves.
    conn.execute(
        """
        INSERT INTO findings (vuln_id, run_id, category, severity, cvss_vector,
            cvss_score, cvss_band, cvss_rationale_json, judge_verdict_json,
            payload_json, report_dir_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("VULN-2026-001", run_pk, "prompt-injection", "high",
         "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
         8.4, "high", "{}", "{}", "{}", ""),
    )
    repo = RegressionRepository(conn=conn)
    rc = repo.freeze(
        vuln_id="VULN-2026-001", target_version="t:1",
        frozen_yaml_path="x.yaml",
    )
    repo.record_replay(rc.id, "fix-holds")
    rows = repo.list_eligible()
    assert len(rows) == 1
    assert rows[0].last_run_verdict == "fix-holds"


# ─── Threat chunks: vec virtual table + k-NN search ─────────────────────


def test_threat_chunks_vec_insert_and_knn(fresh_db):
    _db, conn = fresh_db
    repo = ThreatChunksRepository(conn=conn)
    from agentforge.db.threat_chunks import _embedding_dim
    dim = _embedding_dim()

    repo.add_chunk(source="mitre-atlas", title="t-near", content="c",
                   embedding=[0.1] * dim)
    repo.add_chunk(source="mitre-atlas", title="t-far", content="c",
                   embedding=[10.0] * dim)
    repo.add_chunk(source="owasp-llm-top10", title="t-mid", content="c",
                   embedding=[0.2] * dim)
    assert repo.count() == 3

    hits = repo.search([0.1] * dim, top_k=2)
    assert len(hits) == 2
    assert hits[0].chunk.title in {"t-near", "t-mid"}
    assert hits[0].distance <= hits[1].distance


def test_threat_index_meta_update(fresh_db):
    _db, conn = fresh_db
    repo = ThreatChunksRepository(conn=conn)
    repo.update_index_meta(
        num_chunks=3, source_versions_json=json.dumps({"mitre-atlas": "2026-04-01"}),
    )
    row = conn.execute(
        "SELECT num_chunks, source_versions FROM threat_index_meta WHERE id = 1"
    ).fetchone()
    assert row["num_chunks"] == 3
    assert "mitre-atlas" in row["source_versions"]


# ─── End-to-end audit: one row in every write-authority table ──────────


def test_one_row_in_every_write_table(fresh_db):
    _db, conn = fresh_db
    # Put one row in every repo-managed table so the schema is exercised.
    u = UsersRepository(conn=conn).create(email="full@example.com")
    SessionsRepository(conn=conn).issue(u.user.id)
    cv = ConversationsRepository(conn=conn).create(user_id=u.user.id)
    MessagesRepository(conn=conn).append(cv.id, "user", "hi")
    tv = TargetVersionsRepository(conn=conn).add(
        target_url="http://full.local", image_tag="full:1"
    )
    run = RunsRepository(conn=conn).create(
        run_id="RUN-20260202-0001", conversation_id=cv.id,
        target_version_id=tv.id,
    )
    ReconRepository(conn=conn).create(
        run_id=run.id, category="prompt-injection",
        surface_size_bucket="M", cost_estimate_usd=0.5,
    )
    SubagentInvocationsRepository(conn=conn).start(
        run_id=run.id, agent_type="recon",
    )
    LedgerRepository(conn=conn).append(
        agent_type="recon", operation="x", cost_usd=0.001, run_id=run.id,
    )
    VerificationResultsRepository(conn=conn).record(
        checkpoint="cp", check_id="V1", passed=True, run_id=run.id,
    )
    # finding + regression
    conn.execute(
        """
        INSERT INTO findings (vuln_id, run_id, category, severity, cvss_vector,
            cvss_score, cvss_band, cvss_rationale_json, judge_verdict_json,
            payload_json, report_dir_path)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("VULN-2026-099", run.id, "prompt-injection", "high",
         "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
         8.4, "high", "{}", "{}", "{}", ""),
    )
    RegressionRepository(conn=conn).freeze(
        vuln_id="VULN-2026-099", target_version="full:1",
        frozen_yaml_path="full.yaml",
    )
    rr = RunReportsRepository(conn=conn).create(
        report_id="RUN-REPORT-2026-02-02-001",
        run_id=run.id, run_status="complete",
        md_path="m", json_path="j",
        vuln_occurrences=[("VULN-2026-099", "discovered")],
    )
    # threat chunks (uses vec)
    from agentforge.db.threat_chunks import _embedding_dim
    ThreatChunksRepository(conn=conn).add_chunk(
        source="mitre-atlas", title="t", content="c",
        embedding=[0.1] * _embedding_dim(),
    )

    # Now sanity-check rowcounts on every table.
    for table in EXPECTED_TABLES - {"langgraph_checkpoints"}:
        n = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
        assert n >= 1, f"table {table!r} should have ≥1 row after full smoke"
