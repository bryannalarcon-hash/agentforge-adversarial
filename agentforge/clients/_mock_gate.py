"""Q-008 Option B mock-as-opt-in gate.

When `settings.use_real_apis=False` AND `AGENTFORGE_TESTING` is unset in
the environment, requesting any mock client is an error: production
deployments must never silently degrade to fixtures. CI / pytest sets
`AGENTFORGE_TESTING=true` (see `tests/conftest.py`) so every existing
test that relies on `MockAnthropic`, `MockHyperbolic`, etc. keeps working
without code change.
"""

from __future__ import annotations


def assert_mock_allowed(client_name: str) -> None:
    """Raise RuntimeError if a mock client is requested outside the testing gate.

    Call from each `build_*_client()` factory after checking
    `settings.use_real_apis is False` and before constructing the mock.

    Reads `settings.agentforge_testing` lazily (re-imported on each call) so
    tests that swap `agentforge.config.settings` at runtime via monkeypatch
    see the latest value. The conftest.py session bootstrap sets the env
    var to True; production deploys leave it default-False.
    """
    from agentforge.config import settings  # lazy: pick up monkeypatched module

    if getattr(settings, "agentforge_testing", False):
        return
    raise RuntimeError(
        f"mock {client_name} client requested outside AGENTFORGE_TESTING — "
        f"set USE_REAL_APIS=true (production) or AGENTFORGE_TESTING=true (tests). "
        f"See Q-008 in q.md."
    )


__all__ = ["assert_mock_allowed"]
