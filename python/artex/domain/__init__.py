"""Typed ARTEX domain records and authorization primitives."""

from artex.domain.models import (
    Asset, ConstraintEffect, Finding, FindingSeverity, Intent, IntentStatus,
    Observation, OperationConstraint, ScopeEntry, ScopeKind, Task, TaskStatus,
)
from artex.domain.scope import ScopeDecision, ScopePolicy, normalize_target_host

__all__ = [
    "Asset", "ConstraintEffect", "Finding", "FindingSeverity", "Intent",
    "IntentStatus", "Observation", "OperationConstraint", "ScopeDecision",
    "ScopeEntry", "ScopeKind", "ScopePolicy", "Task", "TaskStatus",
    "normalize_target_host",
]
