-- Migration 004: calibration_runs + feature_flags tables (Q-017).
--
-- calibration_runs persists weekly Judge calibration results.
-- feature_flags is a simple key/value store for runtime gates
-- (production_paused is the first flag).

CREATE TABLE IF NOT EXISTS calibration_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    set_version     TEXT    NOT NULL,
    total           INTEGER NOT NULL,
    correct         INTEGER NOT NULL,
    accuracy        REAL    NOT NULL,
    paused          INTEGER NOT NULL DEFAULT 0,    -- 0 = no, 1 = pause was triggered
    report_json     TEXT,                          -- full report payload
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_calibration_runs_created_at ON calibration_runs(created_at);

CREATE TABLE IF NOT EXISTS feature_flags (
    flag        TEXT    PRIMARY KEY,
    value       INTEGER NOT NULL DEFAULT 0,
    reason      TEXT,
    set_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
