from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
PostureCategory = Literal["iam", "s3", "cloudtrail"]


class PostureFindingOut(BaseModel):
    check_id: str
    category: PostureCategory
    title: str
    resource: str
    resource_type: str
    severity: Severity
    description: str
    evidence: dict[str, Any]
    remediation: str


class PostureSummaryOut(BaseModel):
    checks_evaluated: int
    checks_passed: int
    checks_failed: int
    by_severity: dict[str, int]


class PostureReportOut(BaseModel):
    category: PostureCategory
    mode: Literal["demo", "live"]
    is_demo: bool
    account_id: str | None
    region: str | None
    generated_at: datetime
    summary: PostureSummaryOut
    findings: list[PostureFindingOut]
