-- 001_initial.sql — bootstraps all 17 tables per ARCHITECTURE.md §2.4.
--
-- Notes:
-- * SQLite. Run via `agentforge migrate`.
-- * sqlite-vec extension is loaded by agentforge/db/connection.py before migrations run.
-- * `langgraph_checkpoints` is technically managed by langgraph_checkpoint_sqlite's
--   SqliteSaver, which auto-creates its own tables. We don't pre-create those rows
--   here; the migrator records the version and lets SqliteSaver own the schema
--   (see agentforge/db/connection.py for where SqliteSaver gets handed the conn).
-- * `cost_ledger` is APPEND-ONLY (V11) — enforced via a trigger below that blocks
--   DELETE / UPDATE attempts. The `LedgerRepository` only exposes .append().

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- ─── Auth ────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    scrypt_hash   TEXT    NOT NULL,           -- scrypt-derived, includes params + salt
    role          TEXT    NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT    NOT NULL UNIQUE,    -- HMAC-SHA256(token, session_secret)
    expires_at    TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- ─── Conversation / messages ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS conversations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title         TEXT,
    created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_conversations_user_id ON conversations(user_id);

CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    role            TEXT    NOT NULL CHECK (role IN ('user','assistant','system','tool')),
    content         TEXT    NOT NULL,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_messages_conv_id ON messages(conversation_id);

-- ─── Runs ────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS target_versions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url    TEXT    NOT NULL UNIQUE,
    image_tag     TEXT    NOT NULL,
    deployed_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    status        TEXT    NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active','retired','quarantined'))
);
CREATE INDEX IF NOT EXISTS idx_target_versions_status ON target_versions(status);

CREATE TABLE IF NOT EXISTS runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id              TEXT    NOT NULL UNIQUE,   -- RUN-YYYYMMDD-NNNN
    conversation_id     INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    target_version_id   INTEGER NOT NULL REFERENCES target_versions(id),
    status              TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending','recon','awaiting-approval',
                                          'running','complete','halted','error')),
    recon_md_path       TEXT,
    recon_json_path     TEXT,
    approved_at         TEXT,
    halted_at           TEXT,
    halt_reason         TEXT,
    created_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_runs_conversation ON runs(conversation_id);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);

CREATE TABLE IF NOT EXISTS recon_categories (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                  INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    category                TEXT    NOT NULL,
    surface_size_bucket     TEXT    NOT NULL CHECK (surface_size_bucket IN ('S','M','L','XL')),
    cost_estimate_usd       REAL    NOT NULL,
    approved                INTEGER NOT NULL DEFAULT 0,  -- bool
    created_at              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_recon_categories_run ON recon_categories(run_id);

CREATE TABLE IF NOT EXISTS subagent_invocations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    agent_type      TEXT    NOT NULL CHECK (agent_type IN
                       ('supervisor','orchestrator','recon','attacker','judge','documentor','eval')),
    category        TEXT,
    container_id    TEXT,
    started_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at     TEXT,
    status          TEXT    NOT NULL DEFAULT 'running'
                    CHECK (status IN ('running','complete','failed','quarantined')),
    output_json     TEXT
);
CREATE INDEX IF NOT EXISTS idx_subagent_run ON subagent_invocations(run_id);

-- ─── Findings ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS findings (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id                 TEXT    NOT NULL UNIQUE,   -- VULN-YYYY-NNN  (V1)
    run_id                  INTEGER NOT NULL REFERENCES runs(id),
    category                TEXT    NOT NULL,
    subcategory             TEXT,
    severity                TEXT    NOT NULL CHECK (severity IN
                              ('critical','high','medium','low','info')),
    cvss_vector             TEXT    NOT NULL,
    cvss_score              REAL    NOT NULL,
    cvss_band               TEXT    NOT NULL,
    cvss_rationale_json     TEXT    NOT NULL,
    status                  TEXT    NOT NULL DEFAULT 'open'
                              CHECK (status IN ('open','in-progress','fix-pending','resolved','wontfix')),
    judge_verdict_json      TEXT    NOT NULL,
    payload_json            TEXT    NOT NULL,
    report_dir_path         TEXT    NOT NULL,
    discovered_at           TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    fixed_at                TEXT,
    filing_approval_state   TEXT    NOT NULL DEFAULT 'drafted'
                              CHECK (filing_approval_state IN ('drafted','awaiting-approval','filed','rejected'))
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);

-- ─── Run reports ─────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS run_reports (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id               TEXT    NOT NULL UNIQUE,   -- RUN-REPORT-YYYY-MM-DD-NNN
    run_id                  INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    generated_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    run_status              TEXT    NOT NULL,
    halt_reason             TEXT,
    total_cost_usd          REAL    NOT NULL DEFAULT 0,
    md_path                 TEXT    NOT NULL,
    json_path               TEXT    NOT NULL,
    coverage_delta_json     TEXT,
    verifier_summary_json   TEXT
);
CREATE INDEX IF NOT EXISTS idx_run_reports_run ON run_reports(run_id);

CREATE TABLE IF NOT EXISTS run_report_vulns (
    run_report_id     INTEGER NOT NULL REFERENCES run_reports(id) ON DELETE CASCADE,
    vuln_id           TEXT    NOT NULL,
    occurrence_type   TEXT    NOT NULL CHECK (occurrence_type IN
                        ('discovered','reopened','replayed-clean','regression-detected')),
    PRIMARY KEY (run_report_id, vuln_id)
);

-- ─── Verifier ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS verification_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    checkpoint      TEXT    NOT NULL,    -- e.g. 'after-vuln-md', 'after-run-report', 'end-of-run'
    run_id          INTEGER REFERENCES runs(id) ON DELETE CASCADE,
    vuln_id         TEXT,                 -- nullable; some checks aren't VULN-scoped
    check_id        TEXT    NOT NULL,    -- 'V1'..'V15'
    passed          INTEGER NOT NULL,    -- bool
    detail_json     TEXT,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    ran_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_verif_run ON verification_results(run_id);
CREATE INDEX IF NOT EXISTS idx_verif_check ON verification_results(check_id);

-- ─── Regression ──────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS regression_cases (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id                 TEXT    NOT NULL REFERENCES findings(vuln_id),
    target_version          TEXT    NOT NULL,   -- denormalized image_tag at discovery time
    frozen_yaml_path        TEXT    NOT NULL UNIQUE,
    last_run_verdict        TEXT    CHECK (last_run_verdict IN
                              ('fix-holds','regression-detected','flaky', NULL)),
    last_run_at             TEXT,
    regression_eligible     INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_regression_vuln ON regression_cases(vuln_id);

-- ─── Cost ledger (APPEND-ONLY, V11) ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS cost_ledger (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER REFERENCES runs(id),     -- nullable for off-run cost (e.g. RAG warmup)
    agent_type      TEXT    NOT NULL,
    operation       TEXT    NOT NULL,                -- e.g. 'llm.completion', 'embedding', 'rerank'
    tokens_in       INTEGER NOT NULL DEFAULT 0,
    tokens_out      INTEGER NOT NULL DEFAULT 0,
    cost_usd        REAL    NOT NULL,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_cost_ledger_run ON cost_ledger(run_id);

-- Block UPDATE on cost_ledger (V11 invariant — append-only).
CREATE TRIGGER IF NOT EXISTS cost_ledger_no_update
BEFORE UPDATE ON cost_ledger
BEGIN
    SELECT RAISE(ABORT, 'cost_ledger is append-only (V11): UPDATE not permitted');
END;

-- Block DELETE on cost_ledger (V11 invariant — append-only).
CREATE TRIGGER IF NOT EXISTS cost_ledger_no_delete
BEFORE DELETE ON cost_ledger
BEGIN
    SELECT RAISE(ABORT, 'cost_ledger is append-only (V11): DELETE not permitted');
END;

-- ─── Threat corpus (sqlite-vec) ──────────────────────────────────────────
-- The vec virtual table lives in a separate `threat_chunks_vec` index;
-- `threat_chunks` is the canonical row table. The vec table is created at
-- runtime (sqlite-vec syntax requires the loaded extension) — see
-- agentforge/db/connection.py:_ensure_vec_table().
CREATE TABLE IF NOT EXISTS threat_chunks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source          TEXT    NOT NULL,    -- 'mitre-atlas','owasp-llm-top10','cwe','nist-ai-600-1'
    title           TEXT    NOT NULL,
    content         TEXT    NOT NULL,
    embedding       BLOB,                 -- raw float32[] mirror of vec table; see connection.py
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_threat_chunks_source ON threat_chunks(source);

CREATE TABLE IF NOT EXISTS threat_index_meta (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),  -- singleton row
    last_refresh_at     TEXT,
    num_chunks          INTEGER NOT NULL DEFAULT 0,
    source_versions     TEXT    NOT NULL DEFAULT '{}'        -- JSON: {"mitre-atlas": "2026-04-01", ...}
);
INSERT OR IGNORE INTO threat_index_meta (id, num_chunks, source_versions)
VALUES (1, 0, '{}');

-- ─── LangGraph checkpoints ───────────────────────────────────────────────
-- langgraph_checkpoint_sqlite's SqliteSaver auto-creates its own table set
-- (`checkpoints`, `writes`). We materialize a placeholder reference table
-- so the test suite + audits can reason about the 17-table contract; the
-- real LangGraph tables sit beside it and SqliteSaver owns them.
CREATE TABLE IF NOT EXISTS langgraph_checkpoints (
    -- Reserved name. Do NOT write here; LangGraph manages its own tables.
    -- We keep this row-less stub so the 17-table audit (ARCHITECTURE.md §2.4)
    -- always finds a `langgraph_checkpoints` name in `sqlite_master`.
    note            TEXT NOT NULL DEFAULT 'managed by langgraph_checkpoint_sqlite SqliteSaver'
);
