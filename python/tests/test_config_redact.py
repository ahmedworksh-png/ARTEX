from __future__ import annotations

from artex.config import redact, redact_params


def test_redact_masks_userinfo_keyword_and_query_secrets() -> None:
    assert redact("postgres://user:secret@db.local:5432/artex") == "postgres://user:%2A%2A%2A%2A@db.local:5432/artex"
    assert redact("postgres://user@db.local/artex") == "postgres://%2A%2A%2A%2A@db.local/artex"
    assert redact("host=db password=secret sslpassword='key pass' dbname=artex") == (
        "host=db password=**** sslpassword=**** dbname=artex"
    )
    assert redact("https://db.local/x?api_key=secret&safe=ok&token=one") == (
        "https://db.local/x?api_key=%2A%2A%2A%2A&safe=ok&token=%2A%2A%2A%2A"
    )


def test_redact_fails_closed_for_malformed_postgres_urls_and_split_passwords() -> None:
    assert redact("postgres://user:pa%zz@db.local/artex") == "postgres://[redacted]"
    assert redact("postgres://user:pa#ss@db.local/artex") == "postgres://[redacted]"
    assert redact("postgres://db.local/artex?password=abc#tailSECRET") == (
        "postgres://db.local/artex?password=%2A%2A%2A%2A#****"
    )


def test_redact_keyword_scanner_covers_case_variants_and_escaped_values() -> None:
    assert redact("host=db PASSWORD = secret sslpassword='a\\'b c' auth=token") == (
        "host=db password=**** sslpassword=**** auth=****"
    )
    assert redact("host=db pgpassword=secret passwd=other") == (
        "host=db pgpassword=**** passwd=****"
    )


def test_redact_params_preserves_delimiters_and_masks_bad_keys() -> None:
    assert redact_params("safe=ok;api_key=secret&token=abc") == (
        "safe=ok;api_key=****&token=****"
    )
    assert redact_params("%zz=value&safe=ok") == "%zz=****&safe=ok"


def test_redact_prevents_password_tails_and_split_userinfo_at_signs_from_leaking() -> None:
    cases = {
        "postgres://u:abc#secret@db.example/artex": "postgres://[redacted]",
        "postgres://u@db.example/artex?password=abc#tailSECRET": (
            "postgres://%2A%2A%2A%2A@db.example/artex?password=%2A%2A%2A%2A#****"
        ),
        "postgres://u:p%40ss@db.example/artex": "postgres://u:%2A%2A%2A%2A@db.example/artex",
        "host=db SSLPASSWORD=keypass pgpassword=other": (
            "host=db sslpassword=**** pgpassword=****"
        ),
    }
    for raw, expected in cases.items():
        masked = redact(raw)
        assert masked == expected
        assert "secret" not in masked.lower()
        assert "tailsecret" not in masked.lower()
        assert redact(masked) == masked


def test_redact_preserves_benign_raw_query_and_fragment() -> None:
    raw = "https://app.example/path?application_name=team%40ops&x=a%20b#section-2"
    assert redact(raw) == raw


def test_redact_sorts_and_encodes_query_only_when_secrets_are_present() -> None:
    assert redact("https://app.example/x?z=last&token=secret&a=first") == (
        "https://app.example/x?a=first&token=%2A%2A%2A%2A&z=last"
    )


def test_redact_masks_unicode_casefolded_secret_parameter() -> None:
    # U+212A KELVIN SIGN case-folds to k; Go's unicode-aware comparison does too.
    assert redact("https://app.example/x?toKen=SECRET") == (
        "https://app.example/x?to%E2%84%AAen=%2A%2A%2A%2A"
    )
