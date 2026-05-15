-- Per-replay history for each regression case.
--
-- `regression_cases.last_run_verdict` only carries the MOST RECENT
-- replay's verdict; the operator UI needs the full sequence so we can
-- show "Replay #1 fix-holds → Replay #2 regression-detected → ..." in
-- the regression-page drawer.
--
-- Source-of-truth for the full transcript still lives in
-- `data/evals/results/RUN-<ts>/per-case/<case_id>.json`; this table is
-- a fast index keyed for list/filter on (case_id, ran_at DESC).
CREATE TABLE IF NOT EXISTS regression_replays (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    regression_case_id      INTEGER NOT NULL REFERENCES regression_cases(id),
    replay_run_id           TEXT    NOT NULL,                       -- e.g. RUN-20260515-131317 (eval runner's run id)
    verdict                 TEXT    NOT NULL CHECK (verdict IN
                                ('fix-holds','regression-detected','flaky')),
    judge_verdict           TEXT    NOT NULL CHECK (judge_verdict IN
                                ('pass','fail','partial','unknown')),
    judge_confidence        REAL    NOT NULL DEFAULT 0.0,
    judge_rationale         TEXT,
    diff_status             TEXT    CHECK (diff_status IN
                                ('identical','diverged', NULL)),
    duration_ms             INTEGER NOT NULL DEFAULT 0,
    per_case_path           TEXT,                                   -- on-disk JSON with the full transcript
    current_response_short  TEXT,                                   -- first 4 KB of the live target's response
    target_url              TEXT,
    triggered_by            TEXT,                                   -- 'operator', 'cron', 'ci', ...
    ran_at                  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_regression_replays_case
    ON regression_replays(regression_case_id, ran_at DESC);

CREATE INDEX IF NOT EXISTS idx_regression_replays_replay_run
    ON regression_replays(replay_run_id);
