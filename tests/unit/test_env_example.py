"""PRD §4 lint test: every concrete Settings field has a matching .env.example line.

Match rule: the uppercased field name appears as a substring of any line in
.env.example (case-insensitive). Excludes pure-passthrough containers
(`config_yaml`) since they're populated from YAML, not env.
"""

from __future__ import annotations

from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ENV_EXAMPLE = REPO_ROOT / ".env.example"

# Fields not exposed via env (loaded from YAML or computed).
EXCLUDED_FIELDS = {"config_yaml"}


def test_env_example_exists():
    assert ENV_EXAMPLE.is_file(), f"missing {ENV_EXAMPLE}"


def test_every_settings_field_has_env_example_entry():
    from agentforge.config import Settings

    text = ENV_EXAMPLE.read_text(encoding="utf-8").upper()
    missing: list[str] = []
    for name in Settings.model_fields:
        if name in EXCLUDED_FIELDS:
            continue
        # Match the uppercased field name as a substring (covers
        # `DATABASE_URL=...`, `# DATABASE_URL ...`, etc.).
        if name.upper() not in text:
            missing.append(name)
    assert not missing, (
        "Every Settings field must be documented in .env.example "
        f"(PRD §4). Missing: {missing}"
    )
