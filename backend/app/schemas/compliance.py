from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

FrameworkKey = Literal["CIS", "NIST", "SOC2"]
ComplianceScope = Literal["full", "posture", "operations"]
ComplianceSource = Literal["posture", "operations"]


class ComplianceAssessmentCreate(BaseModel):
    scope: ComplianceScope = "full"
    frameworks: list[FrameworkKey] | None = Field(
        default=None,
        min_length=1,
        description="Optional subset of framework keys. Defaults to all frameworks.",
    )

    @field_validator("frameworks")
    @classmethod
    def dedupe_frameworks(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return list(dict.fromkeys(value))


class ComplianceControlMappingOut(BaseModel):
    control_id: str
    description: str
    check_keys: list[str]
    risk_level: str
    remediation: str
    source: ComplianceSource
    automated: bool


class ComplianceFrameworkOut(BaseModel):
    key: str
    name: str
    description: str
    controls: list[ComplianceControlMappingOut]


class ComplianceCatalogOut(BaseModel):
    disclaimer: str
    frameworks: list[ComplianceFrameworkOut]


class ComplianceFrameworkRollupOut(BaseModel):
    key: str
    name: str
    total: int
    passed: int
    failed: int
    manual: int
    pass_rate: float


class ComplianceSummaryOut(BaseModel):
    frameworks: list[str]
    total: int
    passed: int
    failed: int
    manual: int
    pass_rate: float
    by_framework: list[ComplianceFrameworkRollupOut]
    failed_by_risk_level: dict[str, int]


class ComplianceCheckOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    framework: str
    control_id: str
    control_description: str
    check_key: str
    automated: bool
    result: str
    risk_level: str
    evidence: dict[str, Any] | None
    remediation: str | None
    evaluated_at: datetime


class ComplianceAssessmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    mode: str
    scope: str
    status: str
    summary: ComplianceSummaryOut
    checks_total: int
    checks_passed: int
    checks_failed: int
    checks_manual: int
    created_by: int | None
    created_at: datetime


class ComplianceAssessmentDetailOut(ComplianceAssessmentOut):
    checks: list[ComplianceCheckOut] = Field(default_factory=list)
