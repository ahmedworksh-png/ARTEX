from __future__ import annotations

import pytest

from artex.domain.traffic import (
    TRAFFIC_ROLES,
    TrafficRef,
    TrafficReferenceError,
    callback_path,
    callback_receipt,
    explicit_proof_traffic_role,
    format_bigint_array,
    normalize_traffic_refs,
    proof_bearing_traffic_role,
    proof_selection_tier,
    response_status,
    sorted_unique_int64,
    valid_traffic_role,
)


def test_normalize_traffic_refs_trims_ids_defaults_roles_and_keeps_first():
    refs = normalize_traffic_refs((
        TrafficRef("  exchange-1  ", "", "first note"),
        TrafficRef("exchange-2", "proof", "proof"),
        TrafficRef("exchange-1", "baseline", "later duplicate"),
        TrafficRef("exchange-3", "supporting"),
    ))
    assert refs == (
        TrafficRef("exchange-1", "supporting", "first note"),
        TrafficRef("exchange-2", "proof", "proof"),
        TrafficRef("exchange-3", "supporting", ""),
    )


@pytest.mark.parametrize("traffic_id", ("", " ", "\\t", "\\n"))
def test_normalize_traffic_refs_rejects_empty_ids(traffic_id):
    with pytest.raises(TrafficReferenceError, match="traffic_id must not be empty"):
        normalize_traffic_refs((TrafficRef(traffic_id),))


@pytest.mark.parametrize("role", ("Proof", "PROOF", " proof", "proof ", "control", ""))
def test_normalize_traffic_refs_rejects_noncanonical_explicit_roles(role):
    if role == "":
        # The empty role is the one defaulting exception.
        assert normalize_traffic_refs((TrafficRef("id", role),))[0].role == "supporting"
    else:
        with pytest.raises(TrafficReferenceError, match="invalid traffic role"):
            normalize_traffic_refs((TrafficRef("id", role),))


def test_valid_roles_and_proof_selection_tiers_are_distinct():
    assert TRAFFIC_ROLES == {"baseline", "proof", "verification", "supporting"}
    assert all(valid_traffic_role(role) for role in TRAFFIC_ROLES)
    assert not valid_traffic_role("Proof")
    assert not valid_traffic_role(" proof ")
    assert proof_selection_tier("proof") == 2
    assert proof_selection_tier("VERIFICATION") == 2
    assert proof_selection_tier(" supporting ") == 1
    assert proof_selection_tier("baseline") == 0
    assert proof_selection_tier("unknown") == 0
    assert explicit_proof_traffic_role(" PROOF ")
    assert explicit_proof_traffic_role("verification")
    assert not explicit_proof_traffic_role("supporting")
    assert not proof_bearing_traffic_role("baseline")
    assert not proof_bearing_traffic_role("unknown")
    assert proof_bearing_traffic_role("supporting")
    assert proof_bearing_traffic_role("proof")


def test_response_status_prefers_column_then_parses_first_header_line():
    assert response_status(204, "HTTP/1.1 200 OK\n") == 204
    assert response_status(0, "HTTP/1.1 202 Accepted\nContent-Type: text/plain\n") == 202
    assert response_status(0, "HTTP/2 103 Early Hints\n") == 103
    assert response_status(0, "HTTP/1.1 nope\n") == 0
    assert response_status(0, "") == 0
    assert response_status(0, "Not a status line") == 0
    assert response_status(0, "HTTP/1.1\n") == 0


@pytest.mark.parametrize(
    "url",
    (
        "https://target.example/callback",
        "https://target.example/callback/receive",
        "https://target.example/api/CALLBACKS/receive",
        "https://target.example/beacon",
        "https://target.example/v2/telemetry/pixel",
        "/callbacks/receipt",
    ),
)
def test_callback_path_matches_exact_path_segments(url):
    assert callback_path(url)


@pytest.mark.parametrize(
    "url",
    (
        "https://target.example/user",
        "https://target.example/callbacks-old",
        "https://target.example/notcallback",
        "https://callback.target.example/user",
        "https://target.example/?next=/callback",
        "https://target.example/#/beacon",
        "not a URL with spaces",
        "http://[invalid",
    ),
)
def test_callback_path_does_not_match_substrings_hosts_query_or_fragment(url):
    assert not callback_path(url)


@pytest.mark.parametrize("status", (201, 202, 204))
def test_callback_receipt_is_only_ack_status_on_callback_path(status):
    assert callback_receipt("https://target.example/callback", status)
    assert callback_receipt("https://target.example/api/beacon/receipt", status)
    assert not callback_receipt("https://target.example/users", status)


@pytest.mark.parametrize("status", (0, 200, 301, 302, 400, 500))
def test_callback_receipt_rejects_nonreceipt_status(status):
    assert not callback_receipt("https://target.example/callback", status)


def test_sorted_unique_int64_and_array_literal():
    assert sorted_unique_int64((9, -1, 9, 0, -1)) == (-1, 0, 9)
    assert format_bigint_array((9, -1, 9, 0)) == "{-1,0,9}"
    assert format_bigint_array(()) == "{}"
    with pytest.raises(ValueError, match="outside int64"):
        sorted_unique_int64((1 << 63,))
    with pytest.raises(TypeError, match="integers"):
        sorted_unique_int64((True,))


def test_traffic_reference_requires_model_values():
    with pytest.raises(TypeError, match="TrafficRef"):
        normalize_traffic_refs(({"traffic_id": "id"},))
