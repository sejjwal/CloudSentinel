"""Shared types for detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from app.models.telemetry import CloudEvent, GuardDutyFinding

if TYPE_CHECKING:
    from app.core.config import Settings


@dataclass
class DetectionContext:
    """Inputs available to every rule.

    Rules only read persisted telemetry for the current operating mode
    (demo or live). Thresholds are configurable through settings.
    """

    db: Session
    is_demo: bool = True
    auth_failure_threshold: int = 5
    auth_failure_window_minutes: int = 10
    unusual_min_principal_events: int = 3
    unusual_max_ip_occurrences: int = 1
    new_user_grant_window_minutes: int = 15

    @classmethod
    def from_settings(cls, db: Session, settings: "Settings") -> "DetectionContext":
        return cls(
            db=db,
            is_demo=settings.mode == "demo",
            auth_failure_threshold=settings.detection_auth_failure_threshold,
            auth_failure_window_minutes=settings.detection_auth_failure_window_minutes,
            unusual_min_principal_events=settings.detection_unusual_min_principal_events,
            unusual_max_ip_occurrences=settings.detection_unusual_max_ip_occurrences,
            new_user_grant_window_minutes=settings.detection_new_user_grant_window_minutes,
        )

    def events(self) -> list[CloudEvent]:
        return (
            self.db.query(CloudEvent)
            .filter(CloudEvent.is_demo == self.is_demo)
            .order_by(CloudEvent.event_time.asc(), CloudEvent.id.asc())
            .all()
        )

    def findings(self) -> list[GuardDutyFinding]:
        return (
            self.db.query(GuardDutyFinding)
            .filter(GuardDutyFinding.is_demo == self.is_demo)
            .order_by(GuardDutyFinding.id.asc())
            .all()
        )


@dataclass
class RuleMatch:
    """A rule hit before risk scoring and persistence."""

    rule_id: str
    event: CloudEvent | None
    finding: GuardDutyFinding | None
    severity: str
    title: str
    description: str
    detection_reason: str
    affected_resource: str | None
    investigation_steps: list[str] = field(default_factory=list)
    confidence: float = 0.7
    sensitivity: str = "medium"
    exposure: str = "authenticated"
    frequency: int = 1


class BaseRule(ABC):
    rule_id: str
    name: str
    description: str
    category: str
    default_severity: str

    @abstractmethod
    def evaluate(self, ctx: DetectionContext) -> list[RuleMatch]:
        """Return all matches for the current telemetry in ctx."""
