-- Q-034: capture which dispatch backend (`docker` vs `in-process`) actually
-- ran each subagent invocation. Nullable for the existing 17 rows that
-- predate this migration; new dispatches stamp it explicitly.
ALTER TABLE subagent_invocations ADD COLUMN backend TEXT
    CHECK (backend IS NULL OR backend IN ('docker', 'in-process'));
CREATE INDEX IF NOT EXISTS idx_subagent_invocations_backend
    ON subagent_invocations(backend);
