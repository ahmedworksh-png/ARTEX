"""Typed ARTEX domain records and authorization primitives."""

from artex.domain.findings import (
    FINDING_STATUSES, REPORT_STATES, SEVERITIES, VERIFICATION_STATUSES,
    FindingQuality, normalize_severity, resolve_finding_name, severity_rank,
    valid_finding_status, valid_report_state, valid_severity, valid_verification_status,
)
from artex.domain.models import (
    Asset, ConstraintEffect, Finding, FindingSeverity, Intent, IntentStatus,
    Observation, OperationConstraint, ScopeEntry, ScopeKind, Task, TaskStatus,
)
from artex.domain.scope import ScopeDecision, ScopePolicy, normalize_target_host

__all__ = [
    "Asset", "ConstraintEffect", "Finding", "FindingQuality", "FindingSeverity",
    "Intent", "IntentStatus", "Observation", "OperationConstraint", "ScopeDecision",
    "ScopeEntry", "ScopeKind", "ScopePolicy", "Task", "TaskStatus",
    "FINDING_STATUSES", "REPORT_STATES", "SEVERITIES", "VERIFICATION_STATUSES",
    "normalize_severity", "resolve_finding_name", "severity_rank",
    "valid_finding_status", "valid_report_state", "valid_severity",
    "valid_verification_status", "normalize_target_host",
]
