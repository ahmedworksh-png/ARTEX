"""Core immutable records shared by the Python migration layers.

These records are a deliberately small, typed foundation. They do not claim to
encode every field in ARTEX's existing PostgreSQL schema; schema parity is tracked
separately before persistence adapters are migrated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import TypeAlias

JsonScalar: TypeAlias = str | int | float | bool | None


def utc_now() -> datetime:
    """Return an aware UTC timestamp."""
    return datetime.now(timezone.utc)


class ScopeKind(StrEnum):
    ROOT_DOMAIN = "root_domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CIDR = "cidr"


class ConstraintEffect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class TaskStatus(StrEnum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class IntentStatus(StrEnum):
    READY = "ready"
    CLAIMED = "claimed"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class FindingSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class ScopeEntry:
    """One explicitly declared target-scope entry."""
    kind: ScopeKind
    value: str
    source: str = "operator"
    entry_id: str = ""


@dataclass(frozen=True, slots=True)
class OperationConstraint:
    """An operator-declared operation constraint.

    A missing target applies to all targets; a concrete target is an exact host/IP.
    """
    effect: ConstraintEffect
    operation: str
    target: str | None = None
    reason: str = ""
    constraint_id: str = ""


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: str
    asset_type: str
    value: str
    attributes: tuple[tuple[str, JsonScalar], ...] = ()
    observed_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True, slots=True)
class Task:
    task_id: str
    description: str
    status: TaskStatus = TaskStatus.CREATED
    created_at: datetime = field(default_factory=utc_now)
    scope: tuple[ScopeEntry, ...] = ()
    constraints: tuple[OperationConstraint, ...] = ()


@dataclass(frozen=True, slots=True)
class Intent:
    intent_id: str
    task_id: str
    description: str
    status: IntentStatus = IntentStatus.READY
    created_at: datetime = field(default_factory=utc_now)
    parent_intent_id: str | None = None
    asset_refs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Observation:
    observation_id: str
    task_id: str
    intent_id: str
    kind: str
    content: str
    evidence_refs: tuple[str, ...] = ()
    observed_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    task_id: str
    title: str
    severity: FindingSeverity
    confidence: float
    description: str
    asset_refs: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    created_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
