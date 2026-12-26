from __future__ import annotations

import pytest

from artex.domain.cors import (
    CORSProofError,
    is_cors_finding,
    parse_stored_headers,
    validate_browser_origin,
    validate_cors_proof,
    validate_cors_proof_heads,
)


@pytest.mark.parametrize(
    "origin",
    (
        "https://evil.com",
        "http://attacker.example:8443",
        "chrome-extension://abcdefghijklmnop",
        "https://[2001:db8::1]",
        "null",
        "https://127.0.0.1",
        "https://0.0.0.0",
        "http://192.0.2.10:8080",
    ),
)
def test_validate_browser_origin_accepts_fetch_serializations(origin):
    assert validate_browser_origin(origin) is None


@pytest.mark.parametrize(
    "origin",
    (
        "https://1.2.3.4.5",
        "https://0x7f.1",
        "https://999.1.1.1",
        "https://2130706433",
        "https://1.2.3.04",
        "https://evil.123",
        "evil.com",
        "https://evil.com/",
        "https://evil.com#",
        "https://evil.com/path",
        "https://evil.com?x=1",
        "https://evil.com#frag",
        "https://user:pass@evil.com",
        "https://target.com\\tevil.com",
        "HTTPS://evil.com",
        "https://EVIL.com",
        "https://evil.com:443",
        "https://evil.com:0443",
        "https://evil.com:",
        "https://[2001:0DB8::1]",
        "https://evil_site.com",
        "https://例え.テスト",
        "javascript:alert(1)",
        "",
    ),
)
def test_validate_browser_origin_rejects_noncanonical_origins(origin):
    with pytest.raises(CORSProofError):
        validate_browser_origin(origin)


@pytest.mark.parametrize(
    "origin,acao,acac,valid",
    (
        ("https://evil.com", "*", "", True),
        ("https://evil.com", "*", "TrUe", False),
        ("https://evil.com", "https://other.example", "", False),
        ("https://evil.com", "https://evil.com", "true", True),
        ("null", "null", "", True),
    ),
)
def test_validate_cors_proof_checks_origin_reflection_and_credentials(origin, acao, acac, valid):
    request = {"origin": [origin]}
    response = {}
    if acao:
        response["access-control-allow-origin"] = [acao]
    if acac:
        response["access-control-allow-credentials"] = [acac]
    if valid:
        assert validate_cors_proof(request, response) is None
    else:
        with pytest.raises(CORSProofError):
            validate_cors_proof(request, response)


def test_validate_cors_proof_requires_single_origin_and_single_acao():
    with pytest.raises(CORSProofError, match="Origin header is missing"):
        validate_cors_proof({}, {"Access-Control-Allow-Origin": ["*"]})
    with pytest.raises(CORSProofError, match="Origin header has multiple values"):
        validate_cors_proof(
            {"Origin": ["https://a.example", "https://b.example"]},
            {"Access-Control-Allow-Origin": ["*"]},
        )
    with pytest.raises(CORSProofError, match="Access-Control-Allow-Origin header is missing"):
        validate_cors_proof({"Origin": ["https://a.example"]}, {})
    with pytest.raises(CORSProofError, match="Access-Control-Allow-Origin header has multiple values"):
        validate_cors_proof(
            {"Origin": ["https://a.example"]},
            {"Access-Control-Allow-Origin": ["*", "https://a.example"]},
        )
    with pytest.raises(CORSProofError, match="Access-Control-Allow-Credentials header has multiple values"):
        validate_cors_proof(
            {"Origin": ["https://a.example"]},
            {
                "Access-Control-Allow-Origin": ["https://a.example"],
                "Access-Control-Allow-Credentials": ["true", "false"],
            },
        )


def test_parse_stored_headers_is_case_insensitive_and_combines_folded_lines():
    headers = parse_stored_headers(
        "GET / HTTP/1.1\r\n"
        "Origin: https://evil.example\r\n"
        "X-Trace: first\r\n"
        "\tcontinued\r\n"
        "X-Trace: second\r\n"
        "\r\n"
    )
    assert headers["origin"] == ["https://evil.example"]
    assert headers["x-trace"] == ["first continued", "second"]


@pytest.mark.parametrize(
    "raw",
    (
        "GET / HTTP/1.1",
        "GET / HTTP/1.1\n malformed",
        "GET / HTTP/1.1\nBad Header: value\n",
        "GET / HTTP/1.1\nNoColon\n",
    ),
)
def test_parse_stored_headers_rejects_malformed_raw_headers(raw):
    with pytest.raises(CORSProofError):
        parse_stored_headers(raw)


def test_validate_cors_proof_heads_checks_stored_request_response_blocks():
    validate_cors_proof_heads(
        "GET / HTTP/1.1\nOrigin: https://evil.com\n",
        "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.com\nAccess-Control-Allow-Credentials: true\n",
    )
    with pytest.raises(CORSProofError, match="does not match"):
        validate_cors_proof_heads(
            "GET / HTTP/1.1\nOrigin: https://evil.com\n",
            "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://other.example\n",
        )


@pytest.mark.parametrize(
    "value,expected",
    (
        ("CORS", True),
        ("cors misconfiguration", True),
        ("cors_misconfiguration", True),
        ("cross-origin resource sharing", False),
        ("course injection", False),
        ("XSS", False),
    ),
)
def test_is_cors_finding_uses_exact_tokens(value, expected):
    assert is_cors_finding(value) is expected
