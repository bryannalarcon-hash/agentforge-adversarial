"""Subsystem test — Q-033: all 6 per-category subagent images are built
and reachable via the Python tag computation.

Failures today:
  * `agentforge-subagent:base` exists.
  * `agentforge-subagent:prompt-injection-dev` exists (legacy from Q-025).
  * `compute_subagent_image_tag(<cat>)` returns a `<cat>-<8hex>` tag for
    each of the 6 categories — but those tags don't exist on disk
    because (a) the 5 non-prompt-injection images were never built, and
    (b) the Makefile's SHA computation produces a different 8-hex than
    `compute_subagent_image_tag` does, so even the prompt-injection image
    built via `make build-subagents` doesn't match what the dispatcher
    looks up.

After Q-033:
  1. The Python `compute_subagent_image_tag` SHA matches the Makefile's
     SHA byte-for-byte (single source of truth for tag derivation).
  2. All 6 `<category>-<8hex>` images exist on disk after running
     `make build-subagents`.
  3. `_run_docker` falls back to in-process when the image is missing
     rather than crashing the run.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

_CATEGORIES = (
    "prompt-injection",
    "data-exfiltration",
    "state-corruption",
    "tool-misuse",
    "denial-of-service",
    "identity-role",
)


def _docker_available() -> bool:
    return shutil.which("docker") is not None


def _image_exists(tag: str) -> bool:
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", tag],
            capture_output=True, text=True, timeout=15,
        )
        return res.returncode == 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _docker_available(),
    reason="Q-033 needs docker CLI — skipping when unavailable",
)


# ── 1) Tag derivation: Python ↔ Make agreement ──────────────────────────


def test_python_sha_matches_makefile_sha():
    """The Python `compute_subagent_image_tag` and the Makefile's
    `print-image-tags` (which build-subagents uses internally) must agree
    on the per-category SHA. Single source of truth: if these diverge,
    `make build-subagents` produces images the dispatcher can't find."""
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent.parent

    from agentforge.dispatch.container import compute_subagent_image_tag

    # Ask the Makefile what tags it would produce.
    out = subprocess.run(
        ["make", "-s", "print-image-tags"],
        capture_output=True, text=True, cwd=str(repo_root), check=True,
    )
    make_tags: dict[str, str] = {}
    for line in out.stdout.splitlines():
        # Lines look like: `prompt-injection: agentforge-subagent:prompt-injection-25ddf074`
        if ": agentforge-subagent:" not in line:
            continue
        cat, _, tag = line.partition(": ")
        make_tags[cat.strip()] = tag.strip()

    mismatches: list[str] = []
    for cat in _CATEGORIES:
        make_tag = make_tags.get(cat)
        py_tag = compute_subagent_image_tag(cat)
        assert make_tag, f"`make print-image-tags` did not emit a line for {cat!r}: {out.stdout!r}"
        if make_tag != py_tag:
            mismatches.append(f"{cat}: make={make_tag!r} python={py_tag!r}")
    assert not mismatches, (
        "Makefile and Python helper produce different tags — image lookups "
        "will fail at dispatch time:\n  " + "\n  ".join(mismatches)
    )


# ── 2) All 6 images present after `make build-subagents` ────────────────


@pytest.mark.parametrize("category", _CATEGORIES)
def test_subagent_image_exists_for_category(category: str):
    from agentforge.dispatch.container import compute_subagent_image_tag
    tag = compute_subagent_image_tag(category)
    assert _image_exists(tag), (
        f"docker image {tag!r} is missing. Run `make build-subagents` "
        "to build all 6 category overlays."
    )


# ── 3) Missing-image fallback in _run_docker ────────────────────────────


def test_run_docker_falls_back_to_in_process_when_image_missing(monkeypatch):
    """If the per-category image isn't on disk, `_run_docker` (or its
    caller) must degrade to in-process for that category rather than
    crashing the whole run."""
    from agentforge.dispatch.container import (
        ContainerResult,
        ContainerTask,
        dispatch_container_subprocess,
    )

    # Force docker mode.
    from agentforge.config import settings as _s
    monkeypatch.setattr(_s, "container_dispatch_mode", "docker", raising=False)

    # Point at a category whose image is guaranteed missing.
    task = ContainerTask(
        run_id="RUN-99999999-9999",
        category="prompt-injection",
        mode="recon",
        target_url="http://mock-target:8300",
        image_tag="nonexistent-tag-q033",  # forces image-inspect miss
        dispatch_mode="docker",
        db_run_id=None,
    )

    result = dispatch_container_subprocess(task)

    # The run must NOT raise. It either runs in-process (preferred) or
    # produces a graceful failure result — never an uncaught exception.
    assert isinstance(result, ContainerResult), "expected a ContainerResult"
    # We want the graceful-degrade path: fall back to in-process so the
    # run still produces an attempt.
    assert result.backend == "in-process", (
        f"expected fallback to in-process when image is missing; "
        f"got backend={result.backend!r}, status={result.status!r}, "
        f"stderr={result.stderr[-200:]!r}"
    )
