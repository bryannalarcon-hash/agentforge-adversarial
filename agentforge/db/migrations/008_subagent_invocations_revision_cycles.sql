-- Q-029: revision-cycles count on subagent_invocations.
-- Tracks how many Judge → Attacker revision round-trips a container used
-- before exit (0 = single batch, no revisions needed; up to max_revision_cycles).
ALTER TABLE subagent_invocations ADD COLUMN revision_cycles_used INTEGER NOT NULL DEFAULT 0;
