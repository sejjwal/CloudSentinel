from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import IncidentStatus, Severity


class IncidentAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    title: str
    severity: str
    risk_score: float
    status: str
    affected_resource: str | None
    is_demo: bool
    created_at: datetime


class IncidentTimelineOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    description: str
    actor_id: int | None
    created_at: datetime


class IncidentNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None
    author_id: int | None
    content: str
    created_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    reference: str
    title: str
    description: str
    severity: str
    status: str
    owner_id: int | None
    resolution_details: str | None
    is_demo: bool
    alert_ids: list[int]
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentOut):
    alerts: list[IncidentAlertOut] = Field(default_factory=list)
    timeline: list[IncidentTimelineOut] = Field(default_factory=list)
    notes: list[IncidentNoteOut] = Field(default_factory=list)


def _clean_alert_ids(value: list[int]) -> list[int]:
    if any(alert_id <= 0 for alert_id in value):
        raise ValueError("alert_ids must contain positive integers.")
    cleaned = list(dict.fromkeys(value))
    if not cleaned:
        raise ValueError("At least one alert ID is required.")
    return cleaned


class IncidentCreate(BaseModel):
    alert_ids: list[int] = Field(min_length=1, max_length=50)
    title: str | None = Field(default=None, max_length=250)
    description: str | None = Field(default=None, max_length=4000)
    severity: Severity | None = None

    @field_validator("alert_ids")
    @classmethod
    def validate_alert_ids(cls, value: list[int]) -> list[int]:
        return _clean_alert_ids(value)

    @field_validator("title", "description")
    @classmethod
    def strip_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip() or None


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    note: str | None = Field(
        default=None,
        max_length=4000,
        description=(
            "Analyst note. Required when the new status is 'Containment Recommendation' "
            "or 'Resolution'."
        ),
    )

    @model_validator(mode="after")
    def validate_note(self) -> "IncidentStatusUpdate":
        if self.note is not None:
            self.note = self.note.strip() or None
        if (
            self.status
            in {IncidentStatus.CONTAINMENT_RECOMMENDATION, IncidentStatus.RESOLUTION}
            and not self.note
        ):
            raise ValueError(
                "A note is required when status is 'Containment Recommendation' or 'Resolution'."
            )
        return self


class IncidentNoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Note content must not be blank.")
        return cleaned


class IncidentAlertsLink(BaseModel):
    alert_ids: list[int] = Field(min_length=1, max_length=50)

    @field_validator("alert_ids")
    @classmethod
    def validate_alert_ids(cls, value: list[int]) -> list[int]:
        return _clean_alert_ids(value)
