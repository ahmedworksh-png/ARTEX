from __future__ import annotations

from artex.knowledge import (
    Entry,
    Pack,
    SourceInfo,
    canonical_cwe,
    cwe_source_info,
    default,
    known_cwe_count,
    load,
)
from artex.knowledge.pack import _Source


def test_load_sources_and_preserve_source_attribution():
    pack = load()
    assert pack.source_names() == ("attack", "cwe", "wstg")
    expected_minimums = {"attack": 600, "wstg": 100, "cwe": 900}
    for name, minimum in expected_minimums.items():
        info = pack.source_info(name)
        assert info is not None
        assert info.entries >= minimum
        assert info.license and info.source_url and info.retrieved_at


def test_canonical_cwe_requires_known_exact_id():
    assert canonical_cwe("CWE-79") == "CWE-79"
    assert canonical_cwe(" cwe-79 ") == "CWE-79"
    assert canonical_cwe("CWE-99999") == ""
    assert canonical_cwe("79") == ""
    assert canonical_cwe("SQLi") == ""
    assert canonical_cwe("CWE-079") == ""


def test_cwe_source_metadata_and_count():
    info = cwe_source_info()
    assert info.source == "cwe"
    assert info.title == "MITRE Common Weakness Enumeration"
    assert "MITRE" in info.license
    assert info.license_url == "https://cwe.mitre.org/about/termsofuse.html"
    assert info.source_url == "https://cwe.mitre.org/data/csv/1000.csv"
    assert info.retrieved_at == "2026-11-24"
    assert info.entries == known_cwe_count()
    assert info.entries == 956


def test_exact_id_search_and_source_entries():
    pack = default()
    cases = (
        ("attack", "T1190", "Exploit Public-Facing Application"),
        ("wstg", "WSTG-ATHN-01", "Default Credentials"),
        ("cwe", "CWE-79", "Improper Neutralization of Input During Web Page Generation"),
    )
    for source, identifier, expected_name in cases:
        hits, total = pack.search(source, identifier, 1)
        assert total == 1 and len(hits) == 1
        assert hits[0].name == expected_name
        assert hits[0].url


def test_search_keyword_limit_and_casefolded_exact_id():
    pack = default()
    hits, total = pack.search("wstg", "default credentials", 5)
    assert total > 0 and hits
    assert hits[0].id == "WSTG-ATHN-01"
    exact, exact_total = pack.search("cwe", "cwe-79", 5)
    assert exact_total == 1 and exact[0].id == "CWE-79"
    limited, total = pack.search("cwe", "data", 2)
    assert len(limited) == 2 and total > 2
    capped, _ = pack.search("cwe", "data", 100)
    assert len(capped) <= 20
    defaulted, _ = pack.search("cwe", "data", 0)
    assert len(defaulted) <= 5


def test_search_rejects_unknown_source_and_empty_query():
    pack = default()
    try:
        pack.search("nope", "x", 5)
    except ValueError as exc:
        assert "unknown knowledge source" in str(exc)
    else:
        raise AssertionError("unknown source was accepted")
    try:
        pack.search("attack", "  ", 5)
    except ValueError as exc:
        assert "query is required" in str(exc)
    else:
        raise AssertionError("empty search query was accepted")


def test_every_taxonomy_entry_has_id_name_and_url():
    pack = default()
    for source_name in pack.source_names():
        source = pack._sources[source_name]
        for entry in source.entries:
            assert entry.id.strip() and entry.name.strip() and entry.url.strip()


def test_search_ranks_id_prefix_above_description_only_match():
    info = SourceInfo("attack", "test", "test", "https://example.test", "https://example.test", "2026-01-01", 2)
    entries = (
        Entry("A000", "Unrelated Alpha", description="mentions t105 in text"),
        Entry("T1059", "Command and Scripting Interpreter", description="shell execution"),
    )
    source = _Source(info, entries, {"A000": 0, "T1059": 1})
    pack = Pack({"attack": source})
    hits, total = pack.search("attack", "T105", 5)
    assert total == 2 and len(hits) == 2
    assert hits[0].id == "T1059"
