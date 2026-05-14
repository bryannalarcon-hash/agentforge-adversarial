"""Boundary for Voyage embeddings. The ONLY module that may `import voyageai`."""

from __future__ import annotations

from typing import Any

from agentforge.config import settings
from agentforge.mocks import get_mock_voyage_client


def build_voyage_client() -> Any:
    """Q-008 gate: mock requested without AGENTFORGE_TESTING=true → RuntimeError."""
    if not settings.use_real_apis:
        from agentforge.clients._mock_gate import assert_mock_allowed
        assert_mock_allowed("Voyage")
        return get_mock_voyage_client()

    import voyageai  # noqa: PLC0415

    api_key = (
        settings.voyage_api_key.get_secret_value()
        if settings.voyage_api_key is not None
        else None
    )
    real = voyageai.Client(api_key=api_key)

    if settings.record_mock_responses:
        from agentforge.clients._recorder import RecordingVoyage  # noqa: PLC0415
        real = RecordingVoyage(real)

    # Wrap in ledger recorder — see anthropic_client.py for rationale.
    from agentforge.clients._ledger_wrapper import LedgerRecordingVoyage  # noqa: PLC0415
    return LedgerRecordingVoyage(real)
