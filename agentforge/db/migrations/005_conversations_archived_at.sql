-- Migration 005: soft-delete column for conversations (Q-022).
--
-- ALTER TABLE ADD COLUMN is supported directly by SQLite for nullable
-- columns with a constant default — no recreate needed. Existing rows
-- get NULL, which list_for_user()'s default filter (archived_at IS NULL)
-- treats as "active".

ALTER TABLE conversations ADD COLUMN archived_at TEXT;
CREATE INDEX IF NOT EXISTS idx_conversations_archived_at ON conversations(archived_at);
