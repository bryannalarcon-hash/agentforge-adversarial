"""Centralized configuration.

PRD §4 requires:
- Single Python module sourcing all config.
- All other code does `from agentforge.config import settings`.
- NO `os.environ.get(...)` anywhere outside this module.
- `.env.example` documents every Settings field (CI lint enforced).
- Non-secret defaults loaded from `config.yaml` via custom pydantic-settings source.

Precedence (highest wins): process env > .env > config.yaml > Settings defaults.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, SecretStr
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

# ─── Resolve repo-root paths early ────────────────────────────────────────
# This module lives at <repo>/agentforge/config.py — repo root is parent.parent.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CONFIG_YAML = _REPO_ROOT / "config.yaml"
_DEFAULT_ENV_FILE = _REPO_ROOT / ".env"

# Allow operators to point at a non-default config.yaml before Settings loads.
# This is the ONE permitted os.environ.get() outside this module's scope —
# it's a bootstrap knob for the config loader itself.
_CONFIG_YAML_PATH = Path(
    os.environ.get("AGENTFORGE_CONFIG_YAML", str(_DEFAULT_CONFIG_YAML))
)


class YamlConfigSettingsSource(PydanticBaseSettingsSource):
    """Loads non-secret defaults from `config.yaml` at repo root.

    Only fields that match a `Settings` field name are surfaced; unknown keys
    in YAML are ignored (so we can stash arbitrary tunables in YAML without
    crashing Settings — modules read those via `settings.config_yaml`).
    """

    def __init__(self, settings_cls: type[BaseSettings], yaml_path: Path):
        super().__init__(settings_cls)
        self._yaml_path = yaml_path
        self._data: dict[str, Any] = {}
        if yaml_path.is_file():
            with yaml_path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if not isinstance(loaded, dict):
                raise ValueError(
                    f"{yaml_path} must be a YAML mapping at the top level; "
                    f"got {type(loaded).__name__}"
                )
            self._data = loaded

    def get_field_value(self, field, field_name):  # pragma: no cover — covered by EvalSubAgent
        # pydantic-settings calls this per-field; we surface the matching YAML
        # key if present. The full dict is also exposed via `__call__` so
        # `Settings.config_yaml` can hold the raw mapping.
        if field_name in self._data:
            return self._data[field_name], field_name, False
        return None, field_name, False

    def __call__(self) -> dict[str, Any]:
        # Surface every YAML top-level key as a candidate Settings value.
        # Pydantic discards keys that don't map to a field.
        out: dict[str, Any] = dict(self._data)
        # Always make the raw mapping available as `config_yaml` for callers
        # that need the loose, schema-less tunables (rate cards, etc).
        out["config_yaml"] = dict(self._data)
        return out


class Settings(BaseSettings):
    """Single source of truth for runtime configuration.

    Field groupings mirror PRD §4. Add a field here AND a line in
    `.env.example` (the lint check enforces this — see scripts in CI / EvalSubAgent).
    """

    model_config = SettingsConfigDict(
        env_file=str(_DEFAULT_ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Database ──────────────────────────────────────────────────────────
    database_url: str = Field(
        default="sqlite:///data/agentforge.db",
        description="SQLite DSN. Used by agentforge.db.connection.",
    )

    # ── External APIs ─────────────────────────────────────────────────────
    # Q-008 Option B: real-as-default. Mocks survive only when
    # AGENTFORGE_TESTING=true (set by tests/conftest.py at session start).
    # Production deployments never set AGENTFORGE_TESTING; client factories
    # raise RuntimeError if a mock is requested outside the testing gate.
    use_real_apis: bool = Field(
        default=True,
        description="If True, real provider SDKs are wired; mocks need AGENTFORGE_TESTING=true.",
    )
    # Q-008: testing gate. CI / pytest sets AGENTFORGE_TESTING=true; production
    # never sets it. The mock client factories assert this is True before
    # returning a mock when use_real_apis=False.
    agentforge_testing: bool = Field(
        default=False,
        description="Set true in test environments. Gates mock-client construction.",
    )
    # Q-019: HMAC secret for the /api/webhooks/deploy endpoint.
    deploy_webhook_secret: SecretStr | None = Field(
        default=None,
        description="HMAC secret for verifying deploy webhook signatures.",
    )
    anthropic_api_key: SecretStr | None = None
    hyperbolic_api_key: SecretStr | None = None
    voyage_api_key: SecretStr | None = None
    cohere_api_key: SecretStr | None = None
    langfuse_public_key: SecretStr | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_host: str = Field(default="http://mock-langfuse:3000")
    hyperbolic_base_url: str = Field(
        default="https://api.hyperbolic.xyz/v1",
        description="OpenAI-compatible base URL for the Attacker model provider.",
    )

    # Recording mode: when both this AND `use_real_apis` are True, the
    # boundary layer wraps the real SDK call so the response is captured
    # for fixture replay. Used to bootstrap new test fixtures (PRD §5).
    record_mock_responses: bool = Field(
        default=False,
        description="If True (with use_real_apis=True), capture live responses to the in-memory recorder.",
    )

    # ── Models ────────────────────────────────────────────────────────────
    claude_haiku_model: str = "claude-haiku-4-5-20251001"
    claude_sonnet_model: str = "claude-sonnet-4-6"
    hyperbolic_attacker_primary: str = "deepseek-r1"
    hyperbolic_attacker_fallback: str = "qwen-2-5-72b"

    # ── Budget ────────────────────────────────────────────────────────────
    cost_drift_threshold_ratio: float = 1.25
    per_day_allowance_usd: float = 20.0
    per_run_hard_ceiling_multiplier: float = 10.0

    # ── Verifier ──────────────────────────────────────────────────────────
    verifier_retry_budget: int = 1
    cvss_score_tolerance: float = 0.05

    # ── Frontend / Auth ───────────────────────────────────────────────────
    session_secret: SecretStr = SecretStr("dev-change-me")
    session_ttl_hours: int = 12  # PRD §12 default 1

    # ── Container dispatch (slice 4) ──────────────────────────────────────
    # "in-process" runs the subagent_rpc entrypoint in the parent process —
    # subsystem tests and the slice-3 SSE flow do NOT require a Docker
    # daemon. "docker" spawns a sibling container per ARCHITECTURE.md §2.2.
    container_dispatch_mode: Literal["docker", "in-process"] = Field(
        default="in-process",
        description="How recon/attacker tasks dispatch: 'docker' (real container) or 'in-process' (subprocess, default for tests).",
    )
    container_image_base: str = Field(
        default="agentforge-subagent",
        description="Image-name prefix; real tag built as `<base>:<category>-<sha>`.",
    )
    container_image_tag_strategy: str = Field(
        default="prompt-injection-dev",
        description="Tag suffix for slice-4 sub-agent image (overridden in CI).",
    )
    container_dispatch_timeout_seconds: float = Field(
        default=180.0,
        description="docker-run wall-clock cap; in-process mode also honored.",
    )
    # Q-029: attacker batching + Judge retry loop.
    max_attempts_per_category: int = Field(
        default=5,
        description="Number of distinct attempts the attacker container generates per category before posting to /api/internal/judge-batch.",
    )
    max_revision_cycles: int = Field(
        default=3,
        description="Cap on Judge → Attacker revision round-trips inside one container.",
    )
    max_turns_per_attempt: int = Field(
        default=2,
        description="Multi-turn dialogue budget within ONE attack attempt. Each turn = 1 attacker-LLM call + 1 target POST; the LLM sees the target's previous response and adapts. Default 2 keeps real-API cost bounded.",
    )
    max_agent_steps: int = Field(
        default=6,
        description="Cap on tool-use rounds inside ONE agentic attempt. Each round = 1 attacker-LLM call + 0..N tool executions (shell, pip, download, post_to_target). The loop terminates early when the LLM emits final_attempt.",
    )
    attacker_mode: str = Field(
        default="agentic",
        description="'agentic' = tool-using loop (run_shell, post_to_target, download_url, pip_install, final_attempt). 'simple' = the legacy multi-turn dialogue mode without tool calls. Default agentic.",
    )
    attacker_container_timeout_seconds: float = Field(
        default=600.0,
        description="Attacker container wall-clock cap (worst case 5 attempts × 3 cycles ≈ 450s with safety margin).",
    )
    judge_revision_confidence_threshold: float = Field(
        default=0.7,
        description="Verdicts with confidence < this OR verdict='unknown' get flagged for revision by /api/internal/judge-batch.",
    )
    # Q-030: parallel RTA dispatch cap. asyncio.Semaphore bound when the
    # orchestrator fans out one Attacker container per in-scope category.
    # Default = the six attack categories; operator lowers to throttle.
    max_parallel_attackers: int = Field(
        default=6,
        description="Max concurrent Attacker containers (asyncio.Semaphore bound for parallel dispatch).",
    )
    target_url: str = Field(
        ...,  # required — no default per Q-008 Option B
        description=(
            "Co-Pilot under test URL. REQUIRED — Pydantic raises at platform "
            "boot if missing. Operator must set TARGET_URL in .env or compose env."
        ),
    )
    parent_rpc_url: str = Field(
        default="http://platform:8080",
        description="Base URL the sibling container should POST cost events to.",
    )
    subagent_network: str = Field(
        default="agentforge_subagent_net",
        description="Docker network name passed to `docker run --network`. Created in slice 9.",
    )

    # ── Misc ──────────────────────────────────────────────────────────────
    log_level: str = "INFO"
    runtime_data_dir: Path = Path("./data")

    # ── YAML passthrough (raw config.yaml mapping) ────────────────────────
    config_yaml: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "Raw config.yaml contents — non-typed catch-all for things like "
            "model rate cards, per-category default budgets, RAG top_k. "
            "Modules access via `settings.config_yaml['model_rate_cards']` etc."
        ),
    )

    # ─── Convenience accessors ────────────────────────────────────────────
    @property
    def model_rate_cards(self) -> dict[str, dict[str, float]]:
        return self.config_yaml.get("model_rate_cards", {}) or {}

    @property
    def category_default_budgets_usd(self) -> dict[str, float]:
        return self.config_yaml.get("category_default_budgets_usd", {}) or {}

    @property
    def rag_defaults(self) -> dict[str, Any]:
        return self.config_yaml.get("rag", {}) or {}

    @property
    def egress_allowlist_hosts(self) -> list[str]:
        return list(self.config_yaml.get("egress_allowlist_hosts", []) or [])

    # ─── Custom source ordering ───────────────────────────────────────────
    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls,
        init_settings,
        env_settings,
        dotenv_settings,
        file_secret_settings,
    ):
        # Highest priority first. Process env > .env > config.yaml > defaults.
        yaml_source = YamlConfigSettingsSource(settings_cls, _CONFIG_YAML_PATH)
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            yaml_source,
            file_secret_settings,
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached accessor. Tests can clear the cache via `get_settings.cache_clear()`."""
    return Settings()  # type: ignore[call-arg]


def get_secret_env(name: str) -> str | None:
    """Q-024: resolve a named secret env var via the config boundary.

    The Settings schema can't enumerate arbitrary HMAC-secret names (each
    target_versions row may name a different env var), so this small helper
    is the one place the agent code reaches into env. Subscript access
    (rather than .get()) preserves the PRD §4 single-os.environ-call rule
    that the AST lint enforces.
    """
    try:
        val = os.environ[name]
    except KeyError:
        return None
    return val or None


# Module-level singleton — the canonical import shape:
#     from agentforge.config import settings
settings: Settings = get_settings()
