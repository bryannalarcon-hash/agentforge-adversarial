# Platform Dockerfile (PRD §3 Slice 9).
#
# Builds the AgentForge platform service:
#   - Python 3.11-slim base
#   - System deps for sqlite-vec extension loading
#   - Install agentforge + deps from pyproject.toml + base-requirements.txt
#   - Copy agentforge/ + templates/ + config.yaml
#   - Entrypoint: run migrations + first-boot seed + start uvicorn
#   - HEALTHCHECK against GET /health
#
# Compose mounts ./data:/agentforge/data (DB lives there) and the host
# Docker socket (so the platform can spawn sibling sub-agent containers).

FROM python:3.11-slim

# ── System deps ────────────────────────────────────────────────────────
# sqlite-vec extension loads via SQLite's loadable-extension mechanism;
# Python's stdlib sqlite3 already supports `enable_load_extension(True)`.
# We add libsqlite3-0 to ensure the right SQLite is on the dynamic-link
# path (the sqlite-vec wheel ships its own .so — libsqlite3 is for
# tooling). curl is for the HEALTHCHECK; tini reaps zombies if Docker
# socket spawns leak.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libsqlite3-0 \
        curl \
        tini \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Q-035: the platform shells out to `docker run` to spawn sibling subagent
# containers when CONTAINER_DISPATCH_MODE=docker. The socket is mounted by
# compose; the CLI binary has to live in the image. Debian's `docker.io`
# package only ships the daemon on trixie, so copy the static client from
# the upstream image instead.
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker

WORKDIR /agentforge

# ── Python deps ────────────────────────────────────────────────────────
# Copy the dep-spec files first so the layer cache survives source edits.
COPY pyproject.toml /agentforge/pyproject.toml
COPY base-requirements.txt /agentforge/base-requirements.txt

# Install the platform package itself (no extras — tests live in EvalSubAgent's container).
# Using `pip install -e .` pulls every dep declared in pyproject.toml.
# The `-e` flag means the package's entry-points (`agentforge` CLI) work
# even before the source is COPY'd in — pip writes the .egg-link to a
# directory we fill in next.
COPY agentforge /agentforge/agentforge
COPY templates /agentforge/templates
COPY config.yaml /agentforge/config.yaml
COPY README.md /agentforge/README.md

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e .

# ── Entrypoint script ──────────────────────────────────────────────────
COPY docker/platform-entrypoint.sh /usr/local/bin/platform-entrypoint.sh
RUN chmod +x /usr/local/bin/platform-entrypoint.sh

# ── Runtime ────────────────────────────────────────────────────────────
EXPOSE 8080

# tini as PID 1 so SIGTERM propagates cleanly from `docker stop`.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/platform-entrypoint.sh"]

# HEALTHCHECK calls /health (added in slice 9).
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=10 \
    CMD curl -fsS http://localhost:8080/health || exit 1
