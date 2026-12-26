from __future__ import annotations

import pytest

from artex.config import (
    AssessmentConfigError,
    AssessmentIdentity,
    TaskUserAgents,
    assessment_origin_key,
    same_assessment_origin,
)


def test_assessment_identity_builds_user_agent_and_matches_exact_origins() -> None:
    identity = AssessmentIdentity.from_dict({
        "reference": "FS-17",
        "origins": ["https://SHOP.example.test:443/", "http://[2001:db8::1]:8080"],
    })
    assert identity.user_agent == "ARTEX-Assessment/1.0 (engagement=FS-17)"
    assert identity.allows_origin("https://shop.example.test/order?status=ok")
    assert identity.allows_origin("http://[2001:0db8::1]:8080/order")
    assert not identity.allows_origin("http://shop.example.test/order")
    assert not identity.allows_origin("https://shop.example.test:8443/order")
    assert not identity.allows_origin("https://shop.example.test.evil.test/order")
    assert not identity.allows_origin("https://SHOP.example.test./order")


def test_task_user_agents_requires_canonical_positive_int64_ids() -> None:
    valid = TaskUserAgents.from_dict({"42": {"origins": ["https://test.example"]}})
    assert valid.get("42").user_agent == "ARTEX-Assessment/1.0"
    for key in ("", "042", "0", "-1", "+1", "*", str(1 << 63)):
        with pytest.raises(AssessmentConfigError, match="task IDs"):
            TaskUserAgents.from_dict({key: {"origins": ["https://test.example"]}})


def test_assessment_identity_rejects_bad_references_and_origins() -> None:
    bad_entries = [
        {"reference": None, "origins": ["https://test.example"]},
        {"reference": "FS-(17)", "origins": ["https://test.example"]},
        {"reference": "équipe", "origins": ["https://test.example"]},
        {"reference": "A" * 65, "origins": ["https://test.example"]},
        {"reference": "FS-17"},
        {"origins": []},
        {"origins": [None]},
        {"origins": ["https://user:pass@test.example"]},
        {"origins": ["https://test.example/path"]},
        {"origins": ["https://test.example?"]},
        {"origins": ["https://test.example#part"]},
        {"origins": ["https://K.example.test"]},
        {"origins": ["https://test.example:0443"]},
        {"origins": ["ftp://test.example"]},
    ]
    for entry in bad_entries:
        with pytest.raises(AssessmentConfigError):
            AssessmentIdentity.from_dict(entry)


def test_assessment_origin_key_canonicalizes_ip_and_default_port() -> None:
    assert assessment_origin_key("https://example.test") == "https://example.test:443"
    assert assessment_origin_key("http://192.0.2.10") == "http://192.0.2.10:80"
    assert assessment_origin_key("http://[2001:0db8::1]:8080") == "http://[2001:db8::1]:8080"
    assert not assessment_origin_key("https://example.test:0443")
    assert same_assessment_origin("https://EXAMPLE.test/path", "https://example.test:443/other")


def test_null_task_user_agent_map_is_the_disabled_zero_value() -> None:
    assert TaskUserAgents.from_dict(None).get("42").user_agent == ""
