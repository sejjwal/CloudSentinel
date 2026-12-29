from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    name: str
    description: str
    category: str
    default_severity: str
    enabled: bool


class DetectionOut(BaseModel):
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
    created_at: datetime
    updated_at: datetime


class DetectionRunSummaryOut(BaseModel):
    mode: str
    is_demo: bool
    rules_evaluated: int
    matches_total: int
    alerts_created: int
    duplicates: int
    per_rule: dict[str, int]
