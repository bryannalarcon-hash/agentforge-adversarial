"""Boundary for Hyperbolic (OpenAI-compatible API).

The ONLY module that may `import openai` for the Attacker's chat client.
(If a future caller wants OpenAI's *own* models, that's a separate
client module — this one is wired to `settings.hyperbolic_base_url`.)
"""

from __future__ import annotations

from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_hyperbolic_client


def build_hyperbolic_client() -> Any:
    """Return a real `openai.OpenAI` (pointed at Hyperbolic) or the mock.

    Q-008 gate: mock requested without AGENTFORGE_TESTING=true → RuntimeError.
    """
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Hyperbolic")
        return get_mock_hyperbolic_client()

    import openai  # noqa: PLC0415

    api_key = (
        settings.hyperbolic_api_key.get_secret_value()
        if settings.hyperbolic_api_key is not None
        else None
    )
    real = openai.OpenAI(api_key=api_key, base_url=settings.hyperbolic_base_url)

    if settings.record_mock_responses:
        from agentforge.clients._recorder import RecordingOpenAI  # noqa: PLC0415
        real = RecordingOpenAI(real)

    # Wrap in ledger recorder — see anthropic_client.py for rationale.
    from agentforge.clients._ledger_wrapper import LedgerRecordingHyperbolic  # noqa: PLC0415
    return LedgerRecordingHyperbolic(real)
