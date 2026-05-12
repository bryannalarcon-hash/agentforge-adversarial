#!/usr/bin/env bash
# Platform container entrypoint (PRD §3 Slice 9).
#
# Order of operations:
#   1. Run migrations idempotently (`agentforge migrate`).
#   2. First-boot: register the bundled mock-target if no active target
#      row exists. Lets `make up` ship a working stack out of the box.
#   3. First-boot: seed an admin user (admin@agentforge.local / admin)
#      if no admin exists. The frontend's stub auth uses these creds —
#      the seed aligns the two halves of the local-only dev stack.
#   4. Append a deployment-log entry describing what the boot did.
#   5. exec uvicorn so it inherits PID 1 from tini and signals propagate.
#
# Security caveat (documented inline AND in the deployment-log entry):
# the seeded admin password is plaintext "admin". This is intentional
# for the local-only dev stack and aligns with the frontend stub's
# expectations. NEVER ship a build with this seed enabled to anything
# reachable from the public internet.

set -euo pipefail

PORT="${PLATFORM_PORT:-8080}"
HOST="${PLATFORM_HOST:-0.0.0.0}"
SEED_ADMIN_EMAIL="${SEED_ADMIN_EMAIL:-admin@agentforge.local}"
SEED_ADMIN_PASSWORD="${SEED_ADMIN_PASSWORD:-admin}"
SEED_TARGET_URL="${SEED_TARGET_URL:-http://mock-target:8300}"
SEED_TARGET_IMAGE_TAG="${SEED_TARGET_IMAGE_TAG:-mock-target-bundled}"

echo "[entrypoint] === AgentForge platform boot ==="

# ── 1. Migrations ────────────────────────────────────────────────────
echo "[entrypoint] running migrations..."
agentforge migrate

# ── 2. First-boot target registration ────────────────────────────────
# Inline Python so we don't have to ship a separate seed CLI verb.
# The script exits 0 on either "already registered" or "newly added".
echo "[entrypoint] checking for an active target_versions row..."
TARGET_OUTCOME=$(python <<PY
from agentforge.db.target_versions import TargetVersionsRepository

url = "${SEED_TARGET_URL}"
tag = "${SEED_TARGET_IMAGE_TAG}"

repo = TargetVersionsRepository()
try:
    existing = repo.get_active(url)
    if existing is not None:
        print("already-registered")
    else:
        # Also check whether ANY active row exists — operator may have
        # registered a different URL. We only auto-seed when the table
        # has no active rows at all.
        all_rows = [r for r in repo.list_all() if r.status == "active"]
        if all_rows:
            print("operator-managed")
        else:
            repo.add(target_url=url, image_tag=tag, status="active")
            print("seeded")
finally:
    repo.close()
PY
)
echo "[entrypoint] target registration: ${TARGET_OUTCOME}"

# ── 3. First-boot admin seed ────────────────────────────────────────
echo "[entrypoint] checking for an admin user..."
ADMIN_OUTCOME=$(python <<PY
import base64, os
from agentforge.db.connection import get_connection
from agentforge.db.users import UsersRepository, _hash_password

email = "${SEED_ADMIN_EMAIL}"
password = "${SEED_ADMIN_PASSWORD}"

repo = UsersRepository()
try:
    # Any admin already? (not just THIS email)
    conn = repo._conn
    row = conn.execute(
        "SELECT id, email FROM users WHERE role = 'admin' LIMIT 1"
    ).fetchone()
    if row is not None:
        print(f"admin-exists:{row['email']}")
    else:
        # Insert the seeded admin directly with the desired plaintext
        # password — repo.create() generates a random one, which doesn't
        # match the frontend stub's expected creds.
        hashed = _hash_password(password)
        conn.execute(
            "INSERT INTO users (email, scrypt_hash, role) VALUES (?, ?, 'admin')",
            (email.lower().strip(), hashed),
        )
        print(f"seeded:{email}")
finally:
    repo.close()
PY
)
echo "[entrypoint] admin user: ${ADMIN_OUTCOME}"

# ── 4. Deployment-log entry ─────────────────────────────────────────
# Only write a log entry when at least one of the seed steps did
# something — repeated container restarts don't need to spam the log.
DETAIL=""
if [[ "${TARGET_OUTCOME}" == "seeded" ]]; then
    DETAIL+="Seeded target_versions: ${SEED_TARGET_URL} (image_tag=${SEED_TARGET_IMAGE_TAG}). "
fi
if [[ "${ADMIN_OUTCOME}" == seeded:* ]]; then
    DETAIL+="Seeded admin user ${SEED_ADMIN_EMAIL} with default plaintext password 'admin' — local-only dev convenience; rotate via 'agentforge user rotate ${SEED_ADMIN_EMAIL}' before exposing this stack. "
fi

# Always log the boot event itself (action=up). The Python writer is
# best-effort — it won't crash the entrypoint on filesystem trouble.
python <<PY
from agentforge.deployment_log import append_entry

append_entry(
    action="up",
    environment="local-dev (docker compose)",
    operator="docker-entrypoint",
    outcome="success",
    refs=["docker compose up", "platform container"],
    detail="""${DETAIL}Platform listening on port ${PORT}. Target: ${SEED_TARGET_URL}.""".strip() or None,
)
PY

# ── 5. exec uvicorn ─────────────────────────────────────────────────
echo "[entrypoint] starting uvicorn on ${HOST}:${PORT}..."
exec uvicorn agentforge.rpc.server:app \
    --host "${HOST}" \
    --port "${PORT}" \
    --log-level "${LOG_LEVEL:-info}"
