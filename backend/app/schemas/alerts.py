from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import AlertStatus


class AlertStatusHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    from_status: str | None
    to_status: str
    changed_by: int | None
    note: str | None
    changed_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    title: str
    description: str
    severity: str
    risk_score: float
    confidence: float
    scoring_factors: dict[str, Any] | None
    status: str
    affected_resource: str | None
    detection_reason: str
    investigation_steps: list[str] | None
    cloud_event_id: int | None
    guardduty_finding_id: int | None
    assigned_to: int | None
    is_demo: bool
    resolution: str | None
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AlertDetailOut(AlertOut):
    status_history: list[AlertStatusHistoryOut] = Field(default_factory=list)


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    note: str | None = Field(
        default=None,
        max_length=1000,
        description="Analyst note. Required when the new status is Resolved or False Positive.",
    )

    @model_validator(mode="after")
    def validate_note(self) -> "AlertStatusUpdate":
        if self.note is not None:
            self.note = self.note.strip() or None
        if (
            self.status in {AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE}
            and not self.note
        ):
            raise ValueError(
                "A note is required when status is 'Resolved' or 'False Positive'."
            )
        return self
