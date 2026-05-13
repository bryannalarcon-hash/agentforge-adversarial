#!/bin/sh
# Cron worker: POST to the platform's admin-gated threat-corpus refresh.
#
# Auth: the platform's `require_admin` dependency reads X-User-Id as the
# admin user's email. The first-boot seed creates admin@agentforge.local
# (see docker/platform-entrypoint.sh). Override with ADMIN_EMAIL env var
# if you've rotated.
set -eu

PLATFORM_URL="${PLATFORM_URL:-http://platform:8080}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@agentforge.local}"
USE_SEED="${REFRESH_USE_SEED:-false}"

ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "[${ts}] starting threat-corpus refresh (use_seed=${USE_SEED})"

# Wait for the platform's healthcheck to pass before firing — the cron
# can win the race against a slow-booting platform on `compose up`.
attempts=0
until curl -fsS -m 5 "${PLATFORM_URL}/health" > /dev/null 2>&1; do
  attempts=$((attempts + 1))
  if [ "${attempts}" -ge 12 ]; then
    echo "[${ts}] platform not healthy after ${attempts} attempts — bailing"
    exit 1
  fi
  sleep 5
done

# POST to the admin endpoint. Capture HTTP status separately so we can
# distinguish 200 (clean), 207 (partial — some sources errored), 401/403
# (auth misconfigured), 5xx (server error).
body=$(mktemp)
status=$(curl -sS -m 120 -o "${body}" -w "%{http_code}" \
  -X POST \
  -H "Content-Type: application/json" \
  -H "X-User-Id: ${ADMIN_EMAIL}" \
  -d "{\"use_seed\": ${USE_SEED}}" \
  "${PLATFORM_URL}/api/threat-corpus/refresh") || true

ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
case "${status}" in
  200|207)
    added=$(jq -r '.added // 0' "${body}" 2>/dev/null || echo "?")
    errors=$(jq -r '.errors | length' "${body}" 2>/dev/null || echo "?")
    echo "[${ts}] refresh ok status=${status} added=${added} errors=${errors}"
    rc=0
    ;;
  401|403)
    echo "[${ts}] refresh AUTH-FAILED status=${status} body=$(cat ${body})"
    rc=2
    ;;
  *)
    echo "[${ts}] refresh FAILED status=${status} body=$(cat ${body})"
    rc=1
    ;;
esac

rm -f "${body}"
exit "${rc}"
