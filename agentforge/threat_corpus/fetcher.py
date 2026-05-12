"""Fetch raw upstream threat-corpus content.

Two modes, selected per refresh call (not at import):

  * **seed mode** — read the pre-recorded snapshot from
    `data/threat-corpus/raw/seed/`. No network. This is the default
    everywhere except an explicit `--no-seed` operator command.

  * **live mode** — call the upstream URL via the egress-allowlisted
    `httpx` factory in `agentforge.allowlist`. Allowlisted hosts must
    include the source domains for live fetch to succeed; absent that,
    the egress wrapper raises and we surface the error in the
    `RefreshReport.errors` list rather than aborting the whole job.

Live mode is gated behind PRD §12 default 4: the operator must run
`agentforge threat-corpus refresh` manually (which in turn writes the
`first-refresh-done` marker) before any future cron daemon will touch
live sources. The fetcher itself doesn't enforce that gate — the cron
daemon does — but we do mark TODO so the live URL set isn't taken as
production-ready yet (the URLs in `sources.py` are illustrative; real
deployments should pin a CDN snapshot).
"""

from __future__ import annotations

import logging
from pathlib import Path

from agentforge.allowlist import EgressBlocked, build_egress_client
from agentforge.threat_corpus.sources import SourceConfig, resolve_seed_path

log = logging.getLogger(__name__)


class FetchError(RuntimeError):
    """Raised when a source could not be fetched (seed or live)."""


def fetch_seed(source: SourceConfig) -> str:
    """Read the pre-recorded snapshot file for a source.

    Returns the file's UTF-8 contents. Raises `FetchError` if the seed
    file is missing — that's an installation bug worth surfacing.
    """
    path: Path = resolve_seed_path(source)
    if not path.is_file():
        raise FetchError(
            f"seed file missing for source={source.name!r}: expected {path}. "
            "Run `git status` and confirm the seed snapshot is checked out."
        )
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FetchError(f"seed read failed for {source.name!r}: {exc}") from exc


def fetch_live(source: SourceConfig, *, timeout_s: float = 30.0) -> str:
    """Download the source over HTTP via the egress-allowlist wrapper.

    TODO (slice 10 / live-mode hardening): the URLs in `sources.py` may
    drift; production should pin a CDN-snapshot URL and verify a content
    hash. For MVP we surface fetch failures as `FetchError` rather than
    aborting refresh.
    """
    log.info("threat-corpus live fetch: source=%s url=%s", source.name, source.live_url)
    client = build_egress_client(timeout=timeout_s)
    try:
        try:
            response = client.get(source.live_url)
        except EgressBlocked as exc:
            raise FetchError(
                f"live fetch for {source.name!r} blocked by egress allowlist: {exc}. "
                f"Add the upstream host to config.yaml egress_allowlist_hosts."
            ) from exc
        except Exception as exc:  # pragma: no cover — covered by EvalSubAgent
            raise FetchError(
                f"live fetch for {source.name!r} failed: {exc}"
            ) from exc
        if response.status_code != 200:
            raise FetchError(
                f"live fetch for {source.name!r} returned HTTP {response.status_code}"
            )
        return response.text
    finally:
        client.close()


__all__ = ["FetchError", "fetch_live", "fetch_seed"]
