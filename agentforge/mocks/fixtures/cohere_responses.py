"""Optional rerank overrides for MockCohereClient.

The mock's identity-rerank is sufficient for most tests. This file is
present for future per-query overrides where a specific (query,
documents) pair needs a non-identity ordering.

Empty by default.

Key format: `agentforge.mocks._hashing.hash_prompt(query, documents=[...])`.
"""

from __future__ import annotations

# RESPONSES: dict[str, list[int]]  (each value is the desired index order)
RESPONSES: dict[str, list[int]] = {}
