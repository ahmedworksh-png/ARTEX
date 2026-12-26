"""Typed ARTEX domain records and authorization primitives."""

from artex.domain.cors import (
    CORSProofError,
    is_cors_finding,
    parse_stored_headers,
    validate_browser_origin,
    validate_cors_proof,
    validate_cors_proof_heads,
)
from artex.domain.goal_gate import (
    capability_goal_refusal,
    flatten_goal,
    is_capability_goal,
    is_negative_statement,
    is_negative_statement_for,
    is_root_privilege_goal,
)
from artex.domain.findings import (
    FINDING_STATUSES, REPORT_STATES, SEVERITIES, VERIFICATION_STATUSES,
    FindingQuality, normalize_severity, resolve_finding_name, severity_rank,
    valid_finding_status, valid_report_state, valid_severity, valid_verification_status,
)
from artex.domain.models import (
    Asset, ConstraintEffect, Finding, FindingSeverity, Intent, IntentStatus,
    Observation, OperationConstraint, ScopeEntry, ScopeKind, Task, TaskStatus,
)
from artex.domain.provenance import (
    FACT_EVIDENCE_MAX_LINES,
    FACT_EVIDENCE_MIN_RUNES,
    evidence_lines_in,
    fact_evidence_lines,
    fact_quoted_lines,
    normalize_operator_match_text,
)
from artex.domain.scope import ScopeDecision, ScopePolicy, normalize_target_host
from artex.domain.traffic import (
    DEFAULT_TRAFFIC_ROLE, TRAFFIC_ROLES, TrafficRef, TrafficReferenceError,
    callback_path, callback_receipt, explicit_proof_traffic_role,
    format_bigint_array, normalize_traffic_refs, proof_bearing_traffic_role,
    proof_selection_tier, response_status, sorted_unique_int64, valid_traffic_role,
)

__all__ = [
    "capability_goal_refusal", "flatten_goal", "is_capability_goal",
    "is_negative_statement", "is_negative_statement_for", "is_root_privilege_goal",
    "FACT_EVIDENCE_MAX_LINES", "FACT_EVIDENCE_MIN_RUNES",
    "evidence_lines_in", "fact_evidence_lines", "fact_quoted_lines",
    "normalize_operator_match_text",
    "Asset", "ConstraintEffect", "Finding", "FindingQuality", "FindingSeverity",
    "Intent", "IntentStatus", "Observation", "OperationConstraint", "ScopeDecision",
    "ScopeEntry", "ScopeKind", "ScopePolicy", "Task", "TaskStatus",
    "FINDING_STATUSES", "REPORT_STATES", "SEVERITIES", "VERIFICATION_STATUSES",
    "normalize_severity", "resolve_finding_name", "severity_rank",
    "valid_finding_status", "valid_report_state", "valid_severity",
    "valid_verification_status", "normalize_target_host",
    "CORSProofError", "is_cors_finding", "parse_stored_headers",
    "validate_browser_origin", "validate_cors_proof", "validate_cors_proof_heads",
    "DEFAULT_TRAFFIC_ROLE", "TRAFFIC_ROLES", "TrafficRef", "TrafficReferenceError",
    "callback_path", "callback_receipt", "explicit_proof_traffic_role",
    "format_bigint_array", "normalize_traffic_refs", "proof_bearing_traffic_role",
    "proof_selection_tier", "response_status", "sorted_unique_int64", "valid_traffic_role",
]
