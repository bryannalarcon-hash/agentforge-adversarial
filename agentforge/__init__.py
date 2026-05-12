"""AgentForge — multi-agent adversarial AI security platform.

Top-level package. Sub-modules:
    config        — centralized pydantic-settings Settings; ALL other
                    modules import `from agentforge.config import settings`.
                    No `os.environ.get(...)` lives outside this module.
    db            — SQLite repository layer (one module per write-authority
                    table per ARCHITECTURE.md §2.5/§2.6).
    cli           — Typer-based CLI: `agentforge migrate`, `agentforge user add`,
                    etc.

This slice (1) is the foundation — config, schema, repos. Subsequent slices
(2..10) layer mocks, agents, verifier, frontend, etc. on top.
"""

__version__ = "0.1.0"
