# Makefile — top-level dev/ops entry points.
#
# Slice 4 introduces `build-subagents`. Slice 9 will add `up`, `down`,
# `restart`, `clean` (docker compose). Tests are owned by EvalSubAgent.

# ─── Variables ────────────────────────────────────────────────────────────
SHA            ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev)
SUBAGENT_BASE  ?= agentforge-subagent:base
PI_IMAGE       ?= agentforge-subagent:prompt-injection-$(SHA)

REPO_ROOT      := $(shell pwd)

# ─── Phony targets ────────────────────────────────────────────────────────
.PHONY: help build-subagents build-subagent-base build-subagent-prompt-injection \
        check-docker print-image-tags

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
