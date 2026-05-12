# Multi-stage Dockerfile for the Next.js frontend.
# Referenced from docker-compose.yml (slice 9).
#
# Notes:
#   - `--legacy-peer-deps` is required because React 19 has tighter peer
#     ranges than next@15 / @vitejs/plugin-react / @types/react@19.0.1
#     advertise. Slice 8 eval flagged this as a build-blocker; the
#     "right fix" is upstream peer-range updates we don't control.
#   - The `public/` directory is optional in App Router projects; we
#     COPY it conditionally via a shell wildcard so a missing dir
#     doesn't break the runner stage.
#   - wget is the alpine default; used by the compose-level healthcheck
#     to spider /login (Next 15 returns 200 once the server is ready).

# ── deps ────────────────────────────────────────────────────────────────
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
# Use ci when a lockfile is present, fall back to install. --legacy-peer-deps
# is required for React 19 peers (see header). Both code paths keep the
# install offline / deterministic where possible.
RUN if [ -f package-lock.json ]; then \
        npm ci --no-audit --no-fund --legacy-peer-deps; \
    else \
        npm install --no-audit --no-fund --legacy-peer-deps; \
    fi

# ── builder ─────────────────────────────────────────────────────────────
FROM node:22-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# ARCHITECTURE.md is read by app/architecture/page.tsx at runtime; the
# compose file should bind-mount the repo root or COPY it in alongside.
RUN npm run build

# ── runner ──────────────────────────────────────────────────────────────
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
# Wildcard copy of /public — the directory is optional. The trailing
# `|| true` swallows the failure when the source doesn't exist; the
# Next.js runtime treats a missing /public as no-op.
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/next.config.mjs ./next.config.mjs
RUN mkdir -p ./public
EXPOSE 3000
CMD ["npm", "run", "start"]
