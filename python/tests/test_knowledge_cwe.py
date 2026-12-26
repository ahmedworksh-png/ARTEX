from artex.knowledge import canonical_cwe, cwe_source_info, known_cwe_count


def test_canonical_cwe_requires_known_canonical_identifier():
    assert canonical_cwe("CWE-79") == "CWE-79"
    assert canonical_cwe(" cwe-79 ") == "CWE-79"
    assert canonical_cwe("CWE-99999") == ""
    assert canonical_cwe("CWE-079") == ""
    assert canonical_cwe("79") == ""
    assert canonical_cwe("SQLi") == ""


def test_embedded_cwe_pack_has_provenance_and_full_inventory():
    info = cwe_source_info()
    assert info.source == "cwe"
    assert info.title == "MITRE Common Weakness Enumeration"
    assert "MITRE" in info.license
    assert info.license_url == "https://cwe.mitre.org/about/termsofuse.html"
    assert info.source_url == "https://cwe.mitre.org/data/csv/1000.csv"
    assert info.retrieved_at == "2026-11-24"
    assert info.entries == known_cwe_count()
    assert info.entries >= 900
