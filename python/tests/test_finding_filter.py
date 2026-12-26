from artex.persistence.findings import FindingFilter, _finding_where, _finding_order


def test_finding_filter_sql_is_parameterized_and_uses_stable_placeholders():
    query = "100%_owned" + chr(92) + "path"
    where, args = _finding_where(FindingFilter(
        severity=" Moderate ",
        status="confirmed",
        report_state="submitted",
        verification_status="verified",
        vulnclass="IDOR",
        task_id="42",
        query=query,
    ))
    assert "f.status = $2" in where
    assert "f.report_state = $3" in where
    assert "f.verification_status = $4" in where
    assert "f.vulnclass = $5" in where
    assert "f.task_id = $6" in where
    assert "ILIKE $7 ESCAPE" in where
    expected_query = "%100\\%\\_owned" + chr(92) * 2 + "path%"
    assert args == ("medium", "confirmed", "submitted", "verified", "IDOR", 42, expected_query)


def test_whitespace_only_severity_is_a_match_none_filter():
    where, args = _finding_where(FindingFilter(severity="   "))
    assert where == " WHERE FALSE"
    assert args == ()


def test_unassigned_task_sentinel_and_invalid_task_ids():
    where, args = _finding_where(FindingFilter(task_id="__unassigned__"))
    assert where == " WHERE (f.task_id IS NULL OR t.id IS NULL)"
    assert args == ()
    assert _finding_where(FindingFilter(task_id="not-a-number")) == ("", ())
    assert _finding_where(FindingFilter(task_id=" 42")) == ("", ())
    assert _finding_where(FindingFilter(task_id=True)) == ("", ())


def test_finding_order_is_allowlisted_and_defaults_to_newest():
    assert "CASE lower(regexp_replace(f.severity" in _finding_order("severity")
    assert _finding_order("severity").endswith("f.created_at DESC, f.id DESC")
    assert _finding_order("created_by_user") == "f.created_at DESC, f.id DESC"


def test_wildcard_characters_are_escaped_as_literal_search_text():
    where, args = _finding_where(FindingFilter(query="100%_owned"))
    assert "ILIKE $1 ESCAPE" in where
    assert args == (r"%100\%\_owned%",)
