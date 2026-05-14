-- Migration 003: add interrupted_at column to runs.
--
-- SQLite supports ADD COLUMN directly (no recreate needed for a nullable column
-- with no DEFAULT referencing other columns). The column is nullable so existing
-- rows are unaffected.

ALTER TABLE runs ADD COLUMN interrupted_at TEXT;
