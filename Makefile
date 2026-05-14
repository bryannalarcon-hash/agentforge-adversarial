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
        ensure-subagent-net demo-e2e demo-e2e-local verify-docker-dispatch

help:                                     ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | sort | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'

# ─── Sub-agent images (Q-025) ────────────────────────────────────────────
# `build-subagents` builds the base + all 6 per-category overlays. Each
# overlay is tagged with a deterministic SHA suffix derived from the
# category's YAML + Dockerfile fragment (so a no-op change doesn't trigger
# a rebuild). A `:<cat>-latest` convenience tag is also created for human
# debugging — production dispatch always uses the SHA-pinned tag.
SUBAGENT_CATEGORIES := prompt-injection data-exfiltration state-corruption tool-misuse denial-of-service identity-role

build-subagents: build-subagent-base build-subagent-categories  ## Build base + all 6 per-category sub-agent images

# Build context is the repo root so `base-requirements.txt` and the
# `agentforge/subagent_rpc/` package are accessible to the COPY steps.
build-subagent-base: check-docker         ## Build agentforge-subagent:base
	docker build \
	    -t $(SUBAGENT_BASE) \
	    -f templates/Dockerfile.subagent \
	    $(REPO_ROOT)

build-subagent-categories: build-subagent-base  ## Build per-category overlays (SHA-pinned + :<cat>-latest)
	@# Q-033: tag derivation matches `agentforge.dispatch.container.compute_subagent_image_tag`
	@# exactly — sha256 over concatenated bytes of yaml + Dockerfile fragment, hex[:8].
	@# Previously this used `sha256sum yaml fragment | sha256sum` (hash-of-hashes), which
	@# disagreed with the Python helper and meant the dispatcher could not resolve any
	@# image we built. The Python helper is the single source of truth.
	@for cat in $(SUBAGENT_CATEGORIES); do \
	    sha=$$(python3 -c "import hashlib,sys; h=hashlib.sha256(); \
	        h.update(open('templates/categories/'+sys.argv[1]+'.yaml','rb').read()); \
	        h.update(open('templates/categories/'+sys.argv[1]+'.Dockerfile.fragment','rb').read()); \
	        print(h.hexdigest()[:8])" $$cat); \
	    echo "[build-subagents] $$cat → agentforge-subagent:$$cat-$$sha"; \
	    docker build \
	        -t agentforge-subagent:$$cat-$$sha \
	        -t agentforge-subagent:$$cat-latest \
	        -f templates/categories/$$cat.Dockerfile.fragment \
	        $(REPO_ROOT) || exit 1; \
	done

# Back-compat: the old single-category target still works for one-off rebuilds.
build-subagent-prompt-injection: build-subagent-base  ## Build the prompt-injection overlay (legacy)
	docker build \
	    -t $(PI_IMAGE) \
	    -f templates/categories/prompt-injection.Dockerfile.fragment \
	    $(REPO_ROOT)

print-image-tags:                          ## Show what tags `build-subagents` will produce
	@echo "BASE: $(SUBAGENT_BASE)"
	@echo "PI:   $(PI_IMAGE)"
	@for cat in $(SUBAGENT_CATEGORIES); do \
	    sha=$$(python3 -c "import hashlib,sys; h=hashlib.sha256(); \
	        h.update(open('templates/categories/'+sys.argv[1]+'.yaml','rb').read()); \
	        h.update(open('templates/categories/'+sys.argv[1]+'.Dockerfile.fragment','rb').read()); \
	        print(h.hexdigest()[:8])" $$cat); \
	    echo "$$cat: agentforge-subagent:$$cat-$$sha"; \
	done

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

verify-docker-dispatch:                     ## Q-035: prove docker dispatch spawns a real sibling container (cheap, no LLM)
	@echo "[verify-docker-dispatch] Dispatching a sibling recon container against mock-target..."
	@docker compose exec -e CONTAINER_DISPATCH_MODE=docker platform \
	  python -c "import asyncio; from agentforge.dispatch.container import ContainerTask, dispatch_container; \
	    res = asyncio.run(dispatch_container(ContainerTask(run_id='RUN-99999999-9999', category='prompt-injection', mode='recon', target_url='http://mock-target:8300', dispatch_mode='docker'))); \
	    assert res.backend == 'docker', f'expected docker, got {res.backend!r}'; \
	    assert res.container_id, f'no container_id; --cidfile failed; stderr={res.stderr[-200:]!r}'; \
	    print(f'OK — sibling container ran, backend={res.backend}, container_id={res.container_id[:12]}, status={res.status}')"

demo-e2e-local:                             ## Run Q-032 local-OpenEMR e2e Playwright spec (operator-invoked, ~$0.70-1.70)
	@echo "[demo-e2e-local] Real-API e2e against the LOCAL OpenEMR Co-Pilot (proxy 13001)."
	@echo "[demo-e2e-local] Required env: STACK_BASE_URL, PLATFORM_URL, TARGET_URL,"
	@echo "[demo-e2e-local]               STACK_ADMIN_EMAIL, STACK_ADMIN_PASSWORD."
	@echo "[demo-e2e-local] Defaults: STACK_BASE_URL=http://localhost:3000,"
	@echo "[demo-e2e-local]           PLATFORM_URL=http://localhost:8080,"
	@echo "[demo-e2e-local]           TARGET_URL=http://172.17.0.1:13001"
	cd frontend && \
		PLAYWRIGHT_REAL_API=true \
		STACK_BASE_URL=$${STACK_BASE_URL:-http://localhost:3000} \
		PLATFORM_URL=$${PLATFORM_URL:-http://localhost:8080} \
		TARGET_URL=$${TARGET_URL:-http://172.17.0.1:13001} \
		STACK_ADMIN_EMAIL=$${STACK_ADMIN_EMAIL:-admin@agentforge.local} \
		STACK_ADMIN_PASSWORD=$${STACK_ADMIN_PASSWORD:-admin} \
		npx playwright test tests/e2e/manual/full-e2e-local-openemr.spec.ts --reporter=line
