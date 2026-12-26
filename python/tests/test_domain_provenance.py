from __future__ import annotations

import pytest

from artex.domain.provenance import (
    FACT_EVIDENCE_MAX_LINES,
    FACT_EVIDENCE_MIN_RUNES,
    evidence_lines_in,
    fact_evidence_lines,
    fact_quoted_lines,
    normalize_operator_match_text,
)


def test_fact_evidence_lines_keeps_distinct_substantive_lines_only():
    evidence = (
        "short\n"
        "  observed account_id: 123  \n"
        "observed account_id: 123\n"
        "response owner_id: 456\n"
        "\n"
        "uid=0(root)"
    )
    assert fact_evidence_lines(evidence) == (
        "observed account_id: 123",
        "response owner_id: 456",
    )


def test_fact_quoted_lines_keeps_all_nonblank_distinct_lines_and_caps():
    evidence = "alpha\n alpha \n\nbeta\n"
    assert fact_quoted_lines(evidence) == (("alpha", "beta"), True)

    too_many = "\n".join(f"line {i}" for i in range(FACT_EVIDENCE_MAX_LINES + 1))
    lines, fits = fact_quoted_lines(too_many)
    assert len(lines) == FACT_EVIDENCE_MAX_LINES + 1
    assert not fits


@pytest.mark.parametrize(
    "output,quoted,expected",
    (
        ("account_id: 123 was returned", ("account_id: 123",), True),
        ("uid=33(www-data)\nHTTP/1.1 200 OK", ("HTTP/1.1 200 OK",), True),
        ("alpha beta", ("alpha",), False),
        ("alpha\n beta ", ("alpha", "beta"), True),
        ("account_id: 123", ("account_id: 123", "missing value"), False),
        ("anything", ("", "  "), True),
        ("", ("short",), False),
    ),
)
def test_evidence_lines_in_requires_every_long_quote_and_whole_short_lines(
    output,
    quoted,
    expected,
):
    assert evidence_lines_in(output, quoted) is expected


def test_evidence_lines_in_uses_unicode_codepoint_length_for_threshold():
    long_quote = "界" * FACT_EVIDENCE_MIN_RUNES
    short_quote = "界" * (FACT_EVIDENCE_MIN_RUNES - 1)

    assert evidence_lines_in(f"prefix {long_quote} suffix", (long_quote,))
    assert not evidence_lines_in(f"prefix {short_quote} suffix", (short_quote,))
    assert evidence_lines_in(f"prefix\n{short_quote}\nsuffix", (short_quote,))


def test_operator_text_normalization_collapses_whitespace_and_case():
    assert normalize_operator_match_text("  Admin\tAccess\nGRANTED ") == "admin access granted"
