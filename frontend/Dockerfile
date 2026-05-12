# Multi-stage Dockerfile for the Next.js frontend.
# Slice 9 will reference this from docker-compose.yml.

# ── deps ────────────────────────────────────────────────────────────────
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json ./
# We don't have a lockfile committed in slice 8; install deterministically
# from package.json. Slice 9 should commit a package-lock.json and switch
# to `npm ci`.
RUN npm install --no-audit --no-fund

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
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/next.config.mjs ./next.config.mjs
EXPOSE 3000
CMD ["npm", "run", "start"]
