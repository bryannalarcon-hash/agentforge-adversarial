-- Extend the auth_scheme CHECK to allow 'static-bearer'.
--
-- White-box mode for targets like the OpenEMR co-pilot agent that
-- validate an HS256 JWT signed with a known-to-the-operator secret:
-- the operator pre-mints a long-lived JWT, stashes it in an env var
-- (referenced by `auth_secret_env_var`), and the platform's egress
-- emits `Authorization: Bearer <env-resolved-token>` verbatim — no
-- per-request signing computation, no token-minter sidecar.
--
-- SQLite CHECK constraints aren't directly editable, so this migration
-- rebuilds the table with the relaxed constraint, copying the existing
-- rows verbatim.

CREATE TABLE target_versions__new (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url               TEXT    NOT NULL,
    image_tag                TEXT    NOT NULL,
    deployed_at              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    status                   TEXT    NOT NULL CHECK (status IN ('active','retired')),
    auth_scheme              TEXT    NOT NULL DEFAULT 'none'
                             CHECK (auth_scheme IN ('none','hmac-bearer','static-bearer')),
    auth_secret_env_var      TEXT,
    default_site_id          TEXT,
    default_clinician_role   TEXT    NOT NULL DEFAULT 'attending'
);

INSERT INTO target_versions__new (id, target_url, image_tag, deployed_at, status,
                                  auth_scheme, auth_secret_env_var,
                                  default_site_id, default_clinician_role)
SELECT id, target_url, image_tag, deployed_at, status,
       auth_scheme, auth_secret_env_var,
       default_site_id, default_clinician_role
FROM target_versions;

DROP TABLE target_versions;
ALTER TABLE target_versions__new RENAME TO target_versions;

CREATE INDEX IF NOT EXISTS idx_target_versions_status ON target_versions(status);
