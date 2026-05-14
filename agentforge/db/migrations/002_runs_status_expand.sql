-- Migration 002: expand runs.status CHECK constraint to include the full
-- in-graph state machine (approved, investigating, documenting, evaluating).
--
-- SQLite does not support DROP CONSTRAINT. The only way to change a CHECK
-- constraint is the documented 4-step recreate pattern:
--   1. Create a new table with the corrected schema.
--   2. Copy existing data.
--   3. Drop the old table.
--   4. Rename the new table.
-- All inside a single transaction so a crash mid-migration leaves no half-state.
--
-- FK checking is disabled for the duration of the recreation so that
-- DROP TABLE runs does not raise a constraint error from child tables
-- (recon_categories, subagent_invocations, findings, etc. that REFERENCES
-- runs(id) ON DELETE CASCADE). The RENAME restores referential integrity.

PRAGMA foreign_keys = OFF;

BEGIN;

CREATE TABLE IF NOT EXISTS runs_new (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id              TEXT    NOT NULL UNIQUE,
    conversation_id     INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    target_version_id   INTEGER NOT NULL REFERENCES target_versions(id),
    status              TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (status IN (
                            'pending', 'recon', 'awaiting-approval',
                            'approved', 'investigating', 'documenting', 'evaluating',
                            'running',
                            'complete', 'halted', 'error'
                        )),
    recon_md_path       TEXT,
    recon_json_path     TEXT,
    approved_at         TEXT,
    halted_at           TEXT,
    halt_reason         TEXT,
    created_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at          TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO runs_new
    SELECT id, run_id, conversation_id, target_version_id, status,
           recon_md_path, recon_json_path, approved_at, halted_at, halt_reason,
           created_at, updated_at
    FROM runs;

DROP TABLE runs;

ALTER TABLE runs_new RENAME TO runs;

CREATE INDEX IF NOT EXISTS idx_runs_conversation ON runs(conversation_id);
CREATE INDEX IF NOT EXISTS idx_runs_status       ON runs(status);

COMMIT;

PRAGMA foreign_keys = ON;
