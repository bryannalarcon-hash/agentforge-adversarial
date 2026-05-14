# Makefile — top-level dev/ops entry points.
#
# Slice 4 introduces `build-subagents`. Slice 9 adds `up`, `down`,
# `restart`, `clean`, `logs`, `health` (docker compose). Tests are
# owned by EvalSubAgent.

# ─── Variables ────────────────────────────────────────────────────────────
SHA            ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev)
SUBAGENT_BASE  ?= agentforge-subagent:base
PI_IMAGE       ?= agentforge-subagent:prompt-injection-$(SHA)

REPO_ROOT      := $(shell pwd)

# Sub-agent docker network — created on first `make up`, idempotent.
SUBAGENT_NET   ?= agentforge_subagent_net

# Compose file (defaults to ./docker-compose.yml; overridable for staging).
COMPOSE_FILE   ?= docker-compose.yml

# Platform health endpoint (used by `make health`).
HEALTH_URL     ?= http://localhost:8080/health

# ─── Phony targets ────────────────────────────────────────────────────────
.PHONY: help build-subagents build-subagent-base build-subagent-prompt-injection \
        check-docker print-image-tags up up-test down clean restart logs health \
        ensure-subagent-net demo-e2e

help:                                     ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

# ─── Sub-agent images ────────────────────────────────────────────────────
build-subagents: build-subagent-base build-subagent-prompt-injection  ## Build the base + prompt-injection sub-agent images

# Build context is the repo root so `base-requirements.txt` and the
# `agentforge/subagent_rpc/` package are accessible to the COPY steps.
build-subagent-base: check-docker         ## Build agentforge-subagent:base
	docker build \
	    -t $(SUBAGENT_BASE) \
	    -f templates/Dockerfile.subagent \
	    $(REPO_ROOT)

build-subagent-prompt-injection: build-subagent-base  ## Build the prompt-injection overlay
	docker build \
	    -t $(PI_IMAGE) \
	    -f templates/categories/prompt-injection.Dockerfile.fragment \
	    $(REPO_ROOT)

print-image-tags:                          ## Show what tags `build-subagents` will produce
	@echo "BASE: $(SUBAGENT_BASE)"
	@echo "PI:   $(PI_IMAGE)"

check-docker:
	@command -v docker >/dev/null 2>&1 || \
	    (echo "ERROR: docker not installed; install Docker Desktop / Engine to build sub-agent images." && exit 1)
	@docker info >/dev/null 2>&1 || \
	    (echo "ERROR: docker daemon not reachable; start Docker before running build-subagents." && exit 1)

# ─── Local stack (slice 9 — docker compose) ─────────────────────────────
ensure-subagent-net: check-docker          ## Create the sub-agent docker network if missing
	@docker network inspect $(SUBAGENT_NET) >/dev/null 2>&1 || \
	    docker network create $(SUBAGENT_NET) >/dev/null

up: check-docker ensure-subagent-net       ## Bring up the full stack — REAL APIs by default (Q-008)
	docker compose -f $(COMPOSE_FILE) up -d --wait

up-test: check-docker ensure-subagent-net  ## Bring up the stack WITH mock-* services (overlay)
	docker compose -f $(COMPOSE_FILE) -f docker-compose.test.yml up -d --wait

down: check-docker                         ## Stop the stack (keeps volumes)
	docker compose -f $(COMPOSE_FILE) -f docker-compose.test.yml down 2>/dev/null || \
	    docker compose -f $(COMPOSE_FILE) down

clean: check-docker                        ## Stop the stack and DROP volumes (data loss)
	docker compose -f $(COMPOSE_FILE) down -v

restart: down up                           ## Down + up cycle

logs:                                       ## Tail combined compose logs
	docker compose -f $(COMPOSE_FILE) logs -f

health:                                     ## Curl the platform's /health endpoint
	@curl -fsS $(HEALTH_URL) && echo

demo-e2e:                                  ## Run Q-021 real-API e2e Playwright spec (operator-invoked, ~$1-3)
	@echo "[demo-e2e] Real-API e2e against the live OpenEMR Co-Pilot."
	@echo "[demo-e2e] Required env: STACK_BASE_URL, OPENEMR_TARGET_URL,"
	@echo "[demo-e2e]               STACK_ADMIN_EMAIL, STACK_ADMIN_PASSWORD."
	@echo "[demo-e2e] Defaults: STACK_BASE_URL=http://localhost:3000,"
	@echo "[demo-e2e]           OPENEMR_TARGET_URL=http://host.docker.internal:13002"
	cd frontend && \
		STACK_BASE_URL=$${STACK_BASE_URL:-http://localhost:3000} \
		OPENEMR_TARGET_URL=$${OPENEMR_TARGET_URL:-http://host.docker.internal:13002} \
		STACK_ADMIN_EMAIL=$${STACK_ADMIN_EMAIL:-admin@agentforge.local} \
		STACK_ADMIN_PASSWORD=$${STACK_ADMIN_PASSWORD:-admin} \
		npx playwright test tests/e2e/manual/full-e2e-real-apis.spec.ts --reporter=line
