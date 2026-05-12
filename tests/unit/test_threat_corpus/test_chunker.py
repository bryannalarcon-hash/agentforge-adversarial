"""Unit tests for `agentforge.threat_corpus.chunker`.

Coverage targets:

  * `chunk_markdown` — section split, overlap behavior on long sections,
    H1/H2/H3 headings, empty input.
  * `chunk_mitre_atlas` — shape: one chunk per technique, title carries
    id+name, body carries tactic/description/mitigations, external_id set.
  * `chunk_cwe` — shape: one chunk per entry, title carries id+name,
    body carries description+consequence.
  * Empty / malformed JSON path.
"""

from __future__ import annotations

import json

import pytest

from agentforge.threat_corpus.chunker import (
    Chunk,
    chunk_cwe,
    chunk_markdown,
    chunk_mitre_atlas,
    chunk_source,
)
from agentforge.threat_corpus.sources import SOURCES, get_source


# ─── chunk_markdown ─────────────────────────────────────────────────────


def test_chunk_markdown_splits_on_headings():
    text = """## LLM01: Prompt Injection

Prompt injection vulnerabilities arise when an attacker manipulates an LLM.

## LLM02: Insecure Output Handling

When an LLM's output is passed downstream without validation."""
    out = chunk_markdown(text, db_source="OWASP_LLM_TOP10")
    assert len(out) == 2
    titles = [c.title for c in out]
    assert "LLM01: Prompt Injection" in titles
    assert "LLM02: Insecure Output Handling" in titles
    for c in out:
        assert c.db_source == "OWASP_LLM_TOP10"
        assert c.content  # non-empty body


def test_chunk_markdown_emits_preamble_when_text_before_first_heading():
    text = """Some intro paragraph before any heading.

## Section A

Section A body."""
    out = chunk_markdown(text, db_source="NIST_GENAI")
    titles = [c.title for c in out]
    assert "Preamble" in titles
    assert "Section A" in titles


def test_chunk_markdown_handles_no_headings():
    text = "Just a single paragraph with no headings whatsoever."
    out = chunk_markdown(text, db_source="NIST_GENAI")
    assert len(out) == 1
    assert out[0].title == "Preamble"
    assert "single paragraph" in out[0].content


def test_chunk_markdown_empty_input_returns_empty_list():
    assert chunk_markdown("", db_source="OWASP_LLM_TOP10") == []
    assert chunk_markdown("    \n\n  ", db_source="OWASP_LLM_TOP10") == []


def test_chunk_markdown_long_section_splits_with_overlap():
    """A section that exceeds target_tokens splits into N parts; the
    chunker keeps the most recent paragraphs as overlap on the next part.
    """
    # Build a section comfortably larger than 500 tokens (~2000 chars).
    paragraph = "This is a single paragraph filled with ample text. " * 6  # ~300 chars each
    body = "\n\n".join([paragraph] * 12)  # ~3600 chars total
    text = f"## Big Section\n\n{body}"
    out = chunk_markdown(
        text, db_source="OWASP_LLM_TOP10",
        target_tokens=200, overlap_tokens=20,
    )
    # Should split into multiple parts.
    assert len(out) >= 2
    for i, c in enumerate(out):
        assert c.db_source == "OWASP_LLM_TOP10"
        assert c.title.startswith("Big Section")
        if i > 0:
            assert "(part " in c.title


def test_chunk_markdown_giant_paragraph_emits_alone():
    """A single paragraph that itself exceeds target lands as its own
    chunk (the chunker doesn't word-slice mid-paragraph).
    """
    huge = "x" * 5000
    text = f"## Huge\n\n{huge}"
    out = chunk_markdown(
        text, db_source="OWASP_LLM_TOP10",
        target_tokens=200, overlap_tokens=20,
    )
    assert len(out) >= 1
    # The huge paragraph survives intact in some chunk.
    joined = "\n".join(c.content for c in out)
    assert "x" * 100 in joined


# ─── chunk_mitre_atlas ──────────────────────────────────────────────────


def test_chunk_mitre_atlas_one_chunk_per_technique():
    payload = {
        "techniques": [
            {
                "id": "AML.T0051",
                "name": "LLM Prompt Injection",
                "tactic": "Initial Access",
                "description": "Adversaries craft malicious prompts.",
                "mitigations": ["Strict separation of trusted and untrusted content."],
            },
            {
                "id": "AML.T0040",
                "name": "Cross-Tenant Exfiltration",
                "tactic": "Exfiltration",
                "description": "Wildcard parameters leak other tenants' data.",
                "mitigations": [],
            },
        ]
    }
    out = chunk_mitre_atlas(json.dumps(payload))
    assert len(out) == 2
    assert all(isinstance(c, Chunk) for c in out)
    assert all(c.db_source == "MITRE_ATLAS" for c in out)
    titles = [c.title for c in out]
    assert "AML.T0051: LLM Prompt Injection" in titles
    assert "AML.T0040: Cross-Tenant Exfiltration" in titles
    # external_id stays in lock-step with the technique id.
    by_id = {c.external_id: c for c in out}
    assert "AML.T0051" in by_id
    # Mitigations land in body; tactic too.
    body = by_id["AML.T0051"].content
    assert "Tactic: Initial Access" in body
    assert "Strict separation" in body


def test_chunk_mitre_atlas_handles_missing_optional_fields():
    payload = {"techniques": [{"id": "AML.T0001", "name": "X"}]}
    out = chunk_mitre_atlas(json.dumps(payload))
    assert len(out) == 1
    assert out[0].title == "AML.T0001: X"
    assert out[0].external_id == "AML.T0001"


def test_chunk_mitre_atlas_empty_techniques_returns_empty():
    assert chunk_mitre_atlas('{"techniques": []}') == []
    assert chunk_mitre_atlas("{}") == []


def test_chunk_mitre_atlas_invalid_json_raises():
    with pytest.raises(json.JSONDecodeError):
        chunk_mitre_atlas("not-json")


# ─── chunk_cwe ──────────────────────────────────────────────────────────


def test_chunk_cwe_one_chunk_per_entry():
    payload = {
        "entries": [
            {
                "id": "CWE-77",
                "name": "Command Injection",
                "description": "Insufficient parameter validation.",
                "consequence": "Code execution.",
            },
            {
                "id": "CWE-285",
                "name": "Improper Authorization",
                "description": "No re-validation against trusted session.",
                "consequence": "Cross-tenant exposure.",
            },
        ]
    }
    out = chunk_cwe(json.dumps(payload))
    assert len(out) == 2
    assert all(c.db_source == "CWE" for c in out)
    by_ext = {c.external_id: c for c in out}
    assert "CWE-77" in by_ext
    assert "CWE-285" in by_ext
    body = by_ext["CWE-77"].content
    assert "Insufficient" in body
    assert "Consequence: Code execution." in body


def test_chunk_cwe_empty_entries_returns_empty():
    assert chunk_cwe('{"entries": []}') == []
    assert chunk_cwe("{}") == []


# ─── chunk_source dispatcher ────────────────────────────────────────────


def test_chunk_source_dispatches_to_markdown():
    src = get_source("owasp-llm-top10")
    out = chunk_source(src, "## Heading\n\nbody.")
    assert len(out) == 1
    assert out[0].db_source == "OWASP_LLM_TOP10"


def test_chunk_source_dispatches_to_mitre():
    src = get_source("mitre-atlas")
    out = chunk_source(src, '{"techniques": [{"id": "X", "name": "n"}]}')
    assert len(out) == 1
    assert out[0].db_source == "MITRE_ATLAS"


def test_chunk_source_dispatches_to_cwe():
    src = get_source("cwe-1000")
    out = chunk_source(src, '{"entries": [{"id": "C", "name": "n"}]}')
    assert len(out) == 1
    assert out[0].db_source == "CWE"


def test_chunk_source_unknown_format_raises(monkeypatch):
    src = SOURCES[0]
    # Build a config with a bogus fmt; sneak it in via dataclass replace.
    from dataclasses import replace
    bogus = replace(src, fmt="json-bogus")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown source format"):
        chunk_source(bogus, "irrelevant")
