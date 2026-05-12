"""AgentForge — multi-agent adversarial AI security platform.

Top-level package. Sub-modules:
    config        — centralized pydantic-settings Settings; ALL other
                    modules import `from agentforge.config import settings`.
                    No `os.environ.get(...)` lives outside this module.
    db            — SQLite repository layer (one module per write-authority
                    table per ARCHITECTURE.md §2.5/§2.6).
    mocks         — In-process mock SDKs for the five external providers
                    (Anthropic, Hyperbolic, Voyage, Cohere, Langfuse).
                    NEVER imported directly outside `agentforge.clients`.
    clients       — Boundary layer: `get_anthropic_client()` etc. return
                    a mock or the real SDK based on `settings.use_real_apis`.
                    The ONLY place real provider SDKs are instantiated.
    verifier      — V1–V15 deterministic checks (stub in slice 1; real in 6).
    cli           — Typer-based CLI: `agentforge migrate`, `agentforge user add`,
                    etc.

Slice 1 = foundation (config, schema, repos).
Slice 2 = mock layer + boundary clients (this slice).
Subsequent slices (3..10) layer agents, verifier, frontend on top.
"""

__version__ = "0.1.0"
