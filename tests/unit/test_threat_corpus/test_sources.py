"""Unit tests for `agentforge.threat_corpus.sources`.

Coverage targets:
  * SOURCES registry contains the four PRD §12 default-4 sources.
  * Each source has a valid db_source enum value matching the rest of
    the platform's source enum (recon.schema.json, rag_client.py).
  * Seed paths point under data/threat-corpus/raw/seed/.
  * `get_source(name)` round-trips; unknown name raises KeyError.
  * `list_source_names()` matches operator-facing names.
"""

from __future__ import annotations

import pytest

from agentforge.threat_corpus import sources as src_mod
from agentforge.threat_corpus.sources import (
    FIRST_REFRESH_MARKER,
    SEED_DIR,
    SEED_SNAPSHOT_DATE,
    SOURCES,
    SourceConfig,
    get_source,
    list_source_names,
    resolve_seed_path,
)

_VALID_DB_SOURCES = {"MITRE_ATLAS", "OWASP_LLM_TOP10", "CWE", "NIST_GENAI"}
_VALID_FORMATS = {"json-mitre", "json-cwe", "markdown"}


def test_sources_count_matches_prd_default_4():
    assert len(SOURCES) == 4


def test_each_source_has_unique_name():
    names = [s.name for s in SOURCES]
    assert len(names) == len(set(names))


def test_each_source_has_unique_db_source():
    db_sources = [s.db_source for s in SOURCES]
    assert len(db_sources) == len(set(db_sources))


def test_each_source_db_source_in_enum():
    for s in SOURCES:
        assert s.db_source in _VALID_DB_SOURCES, (
            f"source {s.name!r} has db_source {s.db_source!r} "
            f"outside valid enum {_VALID_DB_SOURCES}"
        )


def test_each_source_fmt_is_valid():
    for s in SOURCES:
        assert s.fmt in _VALID_FORMATS


def test_all_four_db_sources_present():
    assert {s.db_source for s in SOURCES} == _VALID_DB_SOURCES


def test_each_source_seed_filename_set():
    for s in SOURCES:
        assert s.seed_filename
        assert s.seed_filename.endswith((".json", ".md"))


def test_each_source_live_url_https():
    for s in SOURCES:
        assert s.live_url.startswith("https://"), (
            f"{s.name} live_url should be HTTPS"
        )


def test_seed_dir_under_data_threat_corpus():
    assert SEED_DIR.name == "seed"
    assert SEED_DIR.parent.name == "raw"
    assert SEED_DIR.parent.parent.name == "threat-corpus"


def test_first_refresh_marker_under_data_threat_corpus():
    assert FIRST_REFRESH_MARKER.name == ".first-refresh-done"
    assert FIRST_REFRESH_MARKER.parent.name == "threat-corpus"


def test_seed_snapshot_date_iso_like():
    # YYYY-MM-DD format expected by the threat_index_meta version map.
    assert len(SEED_SNAPSHOT_DATE) == 10
    assert SEED_SNAPSHOT_DATE.count("-") == 2


def test_list_source_names_returns_all_four():
    names = list_source_names()
    assert len(names) == 4
    assert "mitre-atlas" in names
    assert "owasp-llm-top10" in names
    assert "cwe-1000" in names
    assert "nist-ai-600-1" in names


def test_get_source_round_trips():
    for s in SOURCES:
        assert get_source(s.name) is s


def test_get_source_unknown_raises_keyerror():
    with pytest.raises(KeyError, match="unknown source"):
        get_source("does-not-exist")


def test_get_source_error_message_lists_known():
    try:
        get_source("nope")
    except KeyError as e:
        msg = str(e)
        assert "mitre-atlas" in msg
    else:
        pytest.fail("expected KeyError")


def test_resolve_seed_path_uses_seed_filename():
    s = get_source("mitre-atlas")
    p = resolve_seed_path(s)
    assert p.name == "mitre_atlas.json"
    assert p.parent == SEED_DIR


def test_seed_files_exist_on_disk():
    """The four seed snapshot files ship under data/threat-corpus/raw/seed/."""
    for s in SOURCES:
        p = resolve_seed_path(s)
        assert p.is_file(), f"missing seed file for {s.name!r}: {p}"


def test_source_config_is_frozen():
    """Dataclass is frozen — operator can't mutate the registry at runtime."""
    s = SOURCES[0]
    with pytest.raises(Exception):
        s.name = "mutated"  # type: ignore[misc]


def test_module_exports_all():
    for sym in (
        "DbSource", "FIRST_REFRESH_MARKER", "SEED_DIR", "SEED_SNAPSHOT_DATE",
        "SOURCES", "SourceConfig", "SourceFormat",
        "get_source", "list_source_names", "resolve_seed_path",
    ):
        assert sym in src_mod.__all__, f"{sym!r} missing from __all__"
