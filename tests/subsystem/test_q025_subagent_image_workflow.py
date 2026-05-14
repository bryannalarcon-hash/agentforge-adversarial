"""Subsystem test — Q-025: subagent docker image build workflow.

After the fix:
  1. `make build-subagents` target exists in Makefile.
  2. Per-category SHA computation is deterministic given fixed inputs
     (same category yaml + Dockerfile fragment → same tag).
  3. agentforge.dispatch.container exposes a `verify_subagent_images_or_warn()`
     helper that returns a list of categories whose docker images are missing.
  4. README.md mentions the new build workflow (operator-facing doc).

Fails today because none of the above exist.
"""

from __future__ import annotations

from pathlib import Path

import pytest


def test_makefile_has_build_subagents_target():
    mk = (Path(__file__).resolve().parent.parent.parent / "Makefile").read_text()
    assert "build-subagents:" in mk
    # Must build the base image and per-category overlays.
    assert "build-subagent-base" in mk
    # All 6 categories must appear in the build loop.
    for cat in (
        "prompt-injection", "data-exfiltration", "state-corruption",
        "tool-misuse", "denial-of-service", "identity-role",
    ):
        assert cat in mk, f"Makefile build-subagents loop missing {cat}"


def test_subagent_image_sha_helper_exists():
    """A helper to compute the deterministic per-category image tag must exist."""
    from agentforge.dispatch.container import compute_subagent_image_tag

    tag1 = compute_subagent_image_tag("prompt-injection")
    tag2 = compute_subagent_image_tag("prompt-injection")
    assert tag1 == tag2, f"Tag computation must be deterministic; got {tag1!r} vs {tag2!r}"
    # Format: agentforge-subagent:<category>-<8-hex>
    assert tag1.startswith("agentforge-subagent:prompt-injection-"), tag1
    suffix = tag1.split("-", 2)[-1]
    assert len(suffix) >= 8


def test_subagent_image_sha_differs_across_categories():
    """Each category gets a distinct SHA suffix."""
    from agentforge.dispatch.container import compute_subagent_image_tag

    pi = compute_subagent_image_tag("prompt-injection")
    de = compute_subagent_image_tag("data-exfiltration")
    assert pi != de


def test_verify_helper_returns_missing_when_docker_check_disabled(monkeypatch):
    """verify_subagent_images_or_warn() returns the list of missing categories
    or [] when CONTAINER_DISPATCH_MODE != 'docker'. With in-process mode the
    helper is a no-op (returns []) — this is the workaround mentioned in q.md
    Severity: medium (workaround: keep CONTAINER_DISPATCH_MODE=in-process)."""
    monkeypatch.setenv("CONTAINER_DISPATCH_MODE", "in-process")
    import agentforge.config as cfg_mod
    cfg_mod.get_settings.cache_clear()
    cfg_mod.settings = cfg_mod.get_settings()

    from agentforge.dispatch.container import verify_subagent_images_or_warn
    missing = verify_subagent_images_or_warn()
    assert missing == [], (
        "in-process mode → verify helper must short-circuit (return [])"
    )


def test_readme_documents_build_subagents():
    readme = (Path(__file__).resolve().parent.parent.parent / "README.md").read_text()
    assert "build-subagents" in readme, (
        "README.md should mention the make build-subagents target."
    )
