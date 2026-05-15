"""Format-aware chunker for threat-corpus content.

Two flavors:

  * **markdown** — split on H1/H2/H3 boundaries first, then pack
    paragraphs into ~`target_tokens` (default 500) chunks with a
    `~overlap_tokens` (default 50) sliding overlap. Section headings
    propagate into the chunk title so a downstream consumer can show
    "OWASP Top 10 → LLM01: Prompt Injection" without having to re-parse.

  * **structured-json** — each top-level entry (MITRE technique, CWE
    weakness) becomes its own chunk. We keep them as discrete records
    because they're already small, semantically scoped, and need a
    stable id-to-content mapping for the recon RAG. Long entries are
    NOT further split; the upstream catalog already chose the boundary.

Token estimate: characters / 4. This is the same heuristic the mock
Voyage client uses for its `total_tokens` field, so chunk sizing in
tests matches what the real model would see within ~10%. Replace with
tiktoken if accuracy ever bites.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

try:
    import yaml as _yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

from agentforge.threat_corpus.sources import DbSource, SourceConfig


@dataclass(frozen=True)
class Chunk:
    """A chunked unit ready for embedding + DB write.

    `db_source` is the canonical source enum value (matches
    `agentforge.subagent_rpc.rag_client.ThreatSource`). `external_id`
    is a stable string from the upstream source (e.g. AML.T0051,
    CWE-77, OWASP-LLM01) — useful for de-duplication on re-refresh,
    even though the slice-10 MVP wipes-and-reinserts.
    """

    db_source: DbSource
    title: str
    content: str
    external_id: str | None = None


# ─── Token approximation ──────────────────────────────────────────────────

_CHARS_PER_TOKEN = 4


def _approx_tokens(text: str) -> int:
    return max(1, len(text) // _CHARS_PER_TOKEN)


def _approx_chars_for_tokens(n_tokens: int) -> int:
    return n_tokens * _CHARS_PER_TOKEN


# ─── Markdown chunker ─────────────────────────────────────────────────────

# Match ATX headings up to H3 (## or ###); H1 is treated as document
# title and shouldn't slice content if it appears once at the top.
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.*?)\s*$", re.MULTILINE)


def _split_markdown_sections(text: str) -> list[tuple[str, str]]:
    """Return a list of (section_title, section_body) tuples.

    The "title" tracks the most recent heading; body is everything
    between it and the next heading (or EOF). Content above the first
    heading is emitted under title="Preamble".
    """
    sections: list[tuple[str, str]] = []
    matches = list(_HEADING_RE.finditer(text))
    if not matches:
        return [("Preamble", text.strip())] if text.strip() else []

    # Preamble before the first heading.
    first_start = matches[0].start()
    preamble = text[:first_start].strip()
    if preamble:
        sections.append(("Preamble", preamble))

    for i, m in enumerate(matches):
        title = m.group(2).strip()
        body_start = m.end()
        body_end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[body_start:body_end].strip()
        if body:
            sections.append((title, body))
    return sections


def chunk_markdown(
    text: str,
    *,
    db_source: DbSource,
    target_tokens: int = 500,
    overlap_tokens: int = 50,
) -> list[Chunk]:
    """Section-aware markdown chunker with sliding overlap.

    Each H2/H3 section becomes its own chunk if it fits in `target_tokens`.
    Sections that overflow are sliding-windowed at paragraph boundaries
    so the chunk text doesn't slice mid-sentence.
    """
    target_chars = _approx_chars_for_tokens(target_tokens)
    overlap_chars = _approx_chars_for_tokens(overlap_tokens)

    chunks: list[Chunk] = []
    for title, body in _split_markdown_sections(text):
        if not body:
            continue
        if _approx_tokens(body) <= target_tokens:
            chunks.append(Chunk(db_source=db_source, title=title, content=body))
            continue

        # Long section — pack paragraphs with overlap.
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
        buf = ""
        part_idx = 0
        for para in paragraphs:
            candidate = (buf + "\n\n" + para).strip() if buf else para
            if len(candidate) <= target_chars:
                buf = candidate
                continue
            # Flush buf and start a new one with overlap from the tail of buf.
            if buf:
                part_idx += 1
                chunks.append(Chunk(
                    db_source=db_source,
                    title=f"{title} (part {part_idx})",
                    content=buf,
                ))
                tail = buf[-overlap_chars:] if overlap_chars > 0 else ""
                buf = (tail + "\n\n" + para).strip() if tail else para
            else:
                # Single paragraph alone exceeds target — emit as its
                # own chunk; we don't word-slice mid-paragraph.
                part_idx += 1
                chunks.append(Chunk(
                    db_source=db_source,
                    title=f"{title} (part {part_idx})",
                    content=para,
                ))
                buf = ""
        if buf:
            part_idx += 1
            chunks.append(Chunk(
                db_source=db_source,
                title=f"{title} (part {part_idx})" if part_idx > 1 else title,
                content=buf,
            ))
    return chunks


# ─── Structured-JSON chunkers ─────────────────────────────────────────────


def chunk_mitre_atlas(text: str, *, db_source: DbSource = "MITRE_ATLAS") -> list[Chunk]:
    """One chunk per MITRE ATLAS technique.

    Expected shape (matches `data/threat-corpus/raw/seed/mitre_atlas.json`):
        {"techniques": [{"id": "AML.T0051", "name": "...",
                         "tactic": "...", "description": "...",
                         "mitigations": ["...", "..."]}, ...]}
    """
    data = json.loads(text)
    chunks: list[Chunk] = []
    for tech in data.get("techniques", []):
        tech_id = str(tech.get("id", "")).strip()
        name = str(tech.get("name", "")).strip() or tech_id or "Untitled"
        tactic = str(tech.get("tactic", "")).strip()
        desc = str(tech.get("description", "")).strip()
        mitigations = tech.get("mitigations") or []

        body_lines = []
        if tactic:
            body_lines.append(f"Tactic: {tactic}")
        if desc:
            body_lines.append(desc)
        if mitigations:
            body_lines.append("Mitigations:")
            for m in mitigations:
                body_lines.append(f"  - {m}")
        content = "\n\n".join(body_lines).strip()

        title = f"{tech_id}: {name}" if tech_id else name
        chunks.append(Chunk(
            db_source=db_source,
            title=title,
            content=content,
            external_id=tech_id or None,
        ))
    return chunks


def chunk_cwe(text: str, *, db_source: DbSource = "CWE") -> list[Chunk]:
    """One chunk per CWE entry.

    Expected shape (matches `data/threat-corpus/raw/seed/cwe_1000_subset.json`):
        {"entries": [{"id": "CWE-77", "name": "...",
                      "description": "...", "consequence": "..."}, ...]}
    """
    data = json.loads(text)
    chunks: list[Chunk] = []
    for entry in data.get("entries", []):
        cwe_id = str(entry.get("id", "")).strip()
        name = str(entry.get("name", "")).strip() or cwe_id or "Untitled"
        desc = str(entry.get("description", "")).strip()
        consequence = str(entry.get("consequence", "")).strip()

        body_lines = []
        if desc:
            body_lines.append(desc)
        if consequence:
            body_lines.append(f"Consequence: {consequence}")
        content = "\n\n".join(body_lines).strip()

        title = f"{cwe_id}: {name}" if cwe_id else name
        chunks.append(Chunk(
            db_source=db_source,
            title=title,
            content=content,
            external_id=cwe_id or None,
        ))
    return chunks


def chunk_atlas_yaml(text: str, *, db_source: DbSource = "MITRE_ATLAS") -> list[Chunk]:
    """One chunk per MITRE ATLAS technique parsed from the official YAML distribution.

    Expected shape (dist/ATLAS.yaml from github.com/mitre-atlas/atlas-data):
        matrices:
          - tactics: [...]
            techniques:
              - id: AML.T0051
                name: ...
                description: ...
                tactics: [tactic-id, ...]
                ...
    """
    if not _HAS_YAML:
        raise ImportError(
            "PyYAML is required for yaml-mitre format. "
            "Install: pip install PyYAML"
        )
    data = _yaml.safe_load(text)
    chunks: list[Chunk] = []

    for matrix in data.get("matrices", []):
        tactics_map: dict[str, str] = {}
        for tactic in matrix.get("tactics", []):
            tid = str(tactic.get("id", "")).strip()
            tname = str(tactic.get("name", "")).strip()
            if tid:
                tactics_map[tid] = tname

        for tech in matrix.get("techniques", []):
            tech_id = str(tech.get("id", "")).strip()
            name = str(tech.get("name", "")).strip() or tech_id or "Untitled"
            desc = str(tech.get("description", "")).strip()
            desc = " ".join(desc.split())  # collapse newlines

            tactic_ids = tech.get("tactics") or []
            tactic_names = [tactics_map.get(tid, tid) for tid in tactic_ids]
            tactic_str = " / ".join(tactic_names) if tactic_names else "General"

            body_lines = [f"Tactic: {tactic_str}", desc] if tactic_str != "General" else [desc]
            content = "\n\n".join(line for line in body_lines if line)

            title = f"{tech_id}: {name}" if tech_id else name
            chunks.append(Chunk(
                db_source=db_source,
                title=title,
                content=content,
                external_id=tech_id or None,
            ))
    return chunks


# ─── Dispatcher ───────────────────────────────────────────────────────────


def chunk_source(source: SourceConfig, raw_text: str) -> list[Chunk]:
    """Format-aware dispatch: pick the right chunker for `source.fmt`."""
    if source.fmt == "json-mitre":
        return chunk_mitre_atlas(raw_text, db_source=source.db_source)
    if source.fmt == "yaml-mitre":
        return chunk_atlas_yaml(raw_text, db_source=source.db_source)
    if source.fmt == "json-cwe":
        return chunk_cwe(raw_text, db_source=source.db_source)
    if source.fmt == "markdown":
        return chunk_markdown(raw_text, db_source=source.db_source)
    raise ValueError(f"unknown source format: {source.fmt!r}")


__all__ = [
    "Chunk",
    "chunk_atlas_yaml",
    "chunk_cwe",
    "chunk_markdown",
    "chunk_mitre_atlas",
    "chunk_source",
]
