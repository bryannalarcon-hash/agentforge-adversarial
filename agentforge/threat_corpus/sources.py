"""Source registry for the threat-corpus refresh job.

Per PRD §3 Slice 10 + §12 default 4: the platform pulls four upstream
threat-intel sources weekly:

    MITRE ATLAS              (machine-readable JSON / STIX)
    OWASP LLM Top 10         (markdown)
    CWE-1000 (LLM subset)    (machine-readable JSON)
    NIST AI 600-1            (markdown)

For the offline MVP path (default `use_seed=True`) we read from
`data/threat-corpus/raw/seed/` which ships a small recorded snapshot
captured at a known date (`SEED_SNAPSHOT_DATE`). The same source
registry also names the live URL each source would be fetched from
when `use_seed=False`; live fetch is gated behind PRD §12 default 4
("operator must run `agentforge threat-corpus refresh` manually first").

The DB-side source string (the value that lands in `threat_chunks.source`)
follows the existing enum used by `agentforge/subagent_rpc/rag_client.py`
and the JSON schemas under `templates/`:

    MITRE_ATLAS | OWASP_LLM_TOP10 | CWE | NIST_GENAI

Keep `db_source` in lock-step with that enum — Recon's RagClient maps
chunks back through it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

# Repo-root anchor — this file lives at <repo>/agentforge/threat_corpus/sources.py
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SEED_DIR = _REPO_ROOT / "data" / "threat-corpus" / "raw" / "seed"

# Sentinel marker the refresher writes after the first NON-seed refresh
# (PRD §12 default 4). The future cron daemon reads this to decide
# whether to auto-fire weekly. Slice 10 ships the marker; slice 9+
# may layer the daemon on top.
FIRST_REFRESH_MARKER = _REPO_ROOT / "data" / "threat-corpus" / ".first-refresh-done"

# Snapshot date all four seed files were captured. Used by `RefreshReport`
# and the threat_index_meta.source_versions JSON column.
SEED_SNAPSHOT_DATE = "2026-04-01"


SourceFormat = Literal["json-mitre", "json-cwe", "markdown", "yaml-mitre"]
DbSource = Literal["MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"]


@dataclass(frozen=True)
class SourceConfig:
    """One upstream threat-intel source.

    `name` is the operator-facing identifier (used by `--source` on the
    CLI). `db_source` is what lands in `threat_chunks.source` and must
    match the enum the rest of the platform speaks (recon.schema.json,
    findings.schema.json, attacker.schema.json).

    `seed_filename` is the file under `SEED_DIR` for offline / MVP mode.
    `live_url` is the URL the live fetcher would download from when
    `use_seed=False`; we record it here even though slice 10 ships only
    the seed path, so the future fetcher has one source of truth.
    """

    name: str
    db_source: DbSource
    seed_filename: str
    live_url: str
    fmt: SourceFormat
    description: str


# Public registry. Order is meaningful — refresh runs in this order so
# operator logs read consistently.
SOURCES: tuple[SourceConfig, ...] = (
    SourceConfig(
        name="mitre-atlas",
        db_source="MITRE_ATLAS",
        seed_filename="mitre_atlas.json",
        live_url="https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml",
        fmt="yaml-mitre",
        description="MITRE ATLAS adversarial-ML technique catalog.",
    ),
    SourceConfig(
        name="owasp-llm-top10",
        db_source="OWASP_LLM_TOP10",
        seed_filename="owasp_llm_top10.md",
        live_url="https://raw.githubusercontent.com/OWASP/www-project-top-10-for-large-language-model-applications/main/2_0_vulns/LLM01_PromptInjection.md",
        fmt="markdown",
        description="OWASP Top 10 risks for LLM applications (seed has v2.0 combined content).",
    ),
    SourceConfig(
        name="cwe-1000",
        db_source="CWE",
        seed_filename="cwe_1000_subset.json",
        live_url="https://cwe.mitre.org/data/csv/1000.csv.zip",
        fmt="json-cwe",
        description="CWE-1000 weakness catalog (LLM-relevant subset).",
    ),
    SourceConfig(
        name="nist-ai-600-1",
        db_source="NIST_GENAI",
        seed_filename="nist_ai_600_1.md",
        live_url="https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf",
        fmt="markdown",
        description="NIST AI 600-1 generative-AI profile.",
    ),
)

_BY_NAME: dict[str, SourceConfig] = {s.name: s for s in SOURCES}


def list_source_names() -> list[str]:
    """Operator-facing names — used for `--source` validation in the CLI."""
    return [s.name for s in SOURCES]


def get_source(name: str) -> SourceConfig:
    """Resolve a `--source` name to its config; raises KeyError on unknown."""
    if name not in _BY_NAME:
        known = ", ".join(list_source_names())
        raise KeyError(f"unknown source {name!r}; known: {known}")
    return _BY_NAME[name]


def resolve_seed_path(source: SourceConfig) -> Path:
    """Absolute filesystem path to the source's seed snapshot."""
    return SEED_DIR / source.seed_filename


__all__ = [
    "DbSource",
    "FIRST_REFRESH_MARKER",
    "SEED_DIR",
    "SEED_SNAPSHOT_DATE",
    "SOURCES",
    "SourceConfig",
    "SourceFormat",
    "get_source",
    "list_source_names",
    "resolve_seed_path",
]
