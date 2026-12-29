from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AwsAccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: str
    alias: str | None
    region: str
    mode: str
    is_active: bool
    is_demo: bool
    last_cloudtrail_sync_at: datetime | None
    last_guardduty_sync_at: datetime | None
    created_at: datetime


class CloudEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    event_id: str
    event_time: datetime
    event_name: str
    event_source: str
    aws_service: str
    event_type: str | None
    principal_type: str | None
    principal_arn: str | None
    principal_name: str | None
    principal_account_id: str | None
    source_ip: str | None
    user_agent: str | None
    aws_region: str | None
    request_parameters: Any | None
    response_elements: Any | None
    error_code: str | None
    error_message: str | None
    success: bool
    is_demo: bool
    ingested_at: datetime


class GuardDutyFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    finding_id: str
    detector_id: str | None
    region: str | None
    finding_type: str
    title: str
    description: str
    severity: float
    severity_label: str
    status: str
    resource_type: str | None
    resource_id: str | None
    affected_resources: list[dict[str, Any]] | None
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    aws_created_at: datetime | None
    aws_updated_at: datetime | None
    is_demo: bool
    ingested_at: datetime


class IngestRequest(BaseModel):
    days: int | None = Field(
        default=None,
        ge=1,
        le=90,
        description="CloudTrail lookback window in days (live mode only).",
    )


class IngestOutcomeOut(BaseModel):
    total: int
    ingested: int
    updated: int
    duplicates: int
    skipped: int
    errors: list[str]
    data_source: Literal["demo", "live"]


class AwsStatusOut(BaseModel):
    mode: Literal["demo", "live"]
    aws_region: str
    aws_configured: bool
    aws_account_id: str | None
    demo_data_available: bool
    counts: dict[str, int]
    last_cloudtrail_sync_at: datetime | None
    last_guardduty_sync_at: datetime | None
