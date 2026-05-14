-- Q-031: per-spawn instance identifier on subagent_invocations.
-- Format: <agent>-<category>-<seq> (e.g. "attacker-prompt-injection-1").
-- Nullable for backfill compatibility with rows written before this migration.
ALTER TABLE subagent_invocations ADD COLUMN instance_id TEXT;
CREATE INDEX IF NOT EXISTS idx_subagent_invocations_instance_id
    ON subagent_invocations(instance_id);
