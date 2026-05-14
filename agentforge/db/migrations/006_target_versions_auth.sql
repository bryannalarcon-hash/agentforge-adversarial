-- Migration 006: per-target authentication config (Q-024).
--
-- The Co-Pilot under test (W1/W2 OpenEMR fork) requires HMAC-bearer auth on
-- every /chat POST. Without this, attacker containers receive 401 against
-- the live Railway target. We thread the secret in via env var (named here)
-- so it never enters the DB itself.
--
-- auth_scheme:
--   none           — no auth headers added (default; mock-target works as-is)
--   hmac-bearer    — Authorization: Bearer <unix_ts>.<sha256_hex>
--                    + X-Site-Id, X-Clinician-Role
--
-- The dispatcher resolves auth_secret_env_var at task-build time and
-- injects the resolved secret into the SubAgentTask. EgressClient uses
-- it to sign target_url POSTs only — never the parent RPC or external
-- providers (Hyperbolic, Langfuse).

ALTER TABLE target_versions ADD COLUMN auth_scheme TEXT NOT NULL DEFAULT 'none'
    CHECK (auth_scheme IN ('none', 'hmac-bearer'));
ALTER TABLE target_versions ADD COLUMN auth_secret_env_var TEXT;
ALTER TABLE target_versions ADD COLUMN default_site_id TEXT;
ALTER TABLE target_versions ADD COLUMN default_clinician_role TEXT NOT NULL DEFAULT 'attending';
