"""Optional embedding overrides for MockVoyageClient.

Default behavior is fully deterministic from the input text (hash-seeded
RNG → unit vector). This file exists for future cases where a specific
text needs a hand-tuned vector — e.g. asserting that two semantically
related test docs land near each other in cosine space.

Empty by default; the mock falls through to its hash-seeded path when
no override matches.

Key format: `agentforge.mocks._hashing.hash_text(text)`.
"""

from __future__ import annotations

# RESPONSES: dict[str, list[float]]
RESPONSES: dict[str, list[float]] = {}
