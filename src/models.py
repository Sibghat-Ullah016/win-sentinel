from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

SCHEMA_VERSION: int = 1
VALID_CONFIDENCE_LEVELS: frozenset[str] = frozenset({"high", "medium", "low"})


class MetricStatus(StrEnum):
    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    PERMISSION_DENIED = "permission_denied"
    ERROR = "error"


class ModuleStatus(StrEnum):
    OK = "ok"
    PARTIAL = "partial"
    SKIPPED_ADMIN = "skipped_admin"
    ERROR = "error"


class AlertCategory(StrEnum):
    HEALTH = "health"
    STABILITY = "stability"
    CONFIG = "config"


class AlertSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class BlastRadius(StrEnum):
    SAFE = "safe"
    NEEDS_ADMIN = "needs_admin"
    BACKUP_FIRST = "backup_first"
    MANUAL_REVIEW = "manual_review"


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with a trailing Z."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class Metric:
    name: str
    value: float | int | str | bool | None
    unit: str
    status: MetricStatus
    source: str
    reason: str = ""

    def __post_init__(self) -> None:
        self.status = MetricStatus(self.status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "unit": self.unit,
            "status": self.status.value,
            "source": self.source,
            "reason": self.reason,
        }


@dataclass
class Alert:
    alert_id: str
    category: AlertCategory
    severity: AlertSeverity
    summary: str
    evidence: str
    confidence: str
    fix_hint: str
    blast_radius: BlastRadius
    dedup_key: str

    def __post_init__(self) -> None:
        self.category = AlertCategory(self.category)
        self.severity = AlertSeverity(self.severity)
        self.blast_radius = BlastRadius(self.blast_radius)
        if self.confidence not in VALID_CONFIDENCE_LEVELS:
            raise ValueError(
                f"Invalid confidence {self.confidence!r}; expected one of {sorted(VALID_CONFIDENCE_LEVELS)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "summary": self.summary,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "fix_hint": self.fix_hint,
            "blast_radius": self.blast_radius.value,
            "dedup_key": self.dedup_key,
        }


@dataclass
class CheckResult:
    module: str
    status: ModuleStatus
    collected_at: str = field(default_factory=utc_now_iso)
    duration_ms: int = 0
    requires_admin: bool = False
    schema_version: int = SCHEMA_VERSION
    metrics: list[Metric] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.status = ModuleStatus(self.status)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "status": self.status.value,
            "collected_at": self.collected_at,
            "duration_ms": self.duration_ms,
            "requires_admin": self.requires_admin,
            "schema_version": self.schema_version,
            "metrics": [metric.to_dict() for metric in self.metrics],
            "alerts": [alert.to_dict() for alert in self.alerts],
            "errors": list(self.errors),
        }
