"""Parse raw GuardDuty findings into the internal normalised format."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

from app.aws.cloudtrail_parser import parse_timestamp, sanitize


class FindingParseError(ValueError):
    """Raised when a GuardDuty finding cannot be normalised."""


def severity_label(score: float) -> str:
    """Map the GuardDuty 0-10 severity score to a label.

    GuardDuty guidance: Low 1.0-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.
    """
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 1.0:
        return "Low"
    return "Informational"


def _optional_timestamp(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    try:
        return parse_timestamp(value)
    except Exception:
        return None


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _resource_id(resource: dict[str, Any]) -> str | None:
    for key in (
        "instanceId",
        "bucketName",
        "resourceArn",
        "functionArn",
        "roleName",
        "userName",
        "clusterName",
        "domainName",
    ):
        value = _optional_str(resource.get(key))
        if value:
            return value

    access_key = resource.get("AccessKeyDetails")
    if isinstance(access_key, dict):
        for key in ("AccessKeyId", "UserName", "PrincipalId", "accessKeyId", "userName"):
            value = _optional_str(access_key.get(key))
            if value:
                return value

    instance = resource.get("InstanceDetails")
    if isinstance(instance, dict):
        value = _optional_str(instance.get("InstanceId") or instance.get("instanceId"))
        if value:
            return value

    for key in ("S3BucketDetails", "EksClusterDetails", "EcsClusterDetails"):
        items = resource.get(key)
        if isinstance(items, list) and items and isinstance(items[0], dict):
            first = items[0]
            value = _optional_str(first.get("Name") or first.get("Arn") or first.get("name") or first.get("arn"))
            if value:
                return value

    return None


class NormalizedGuardDutyFinding(BaseModel):
    finding_id: str
    detector_id: str | None = None
    aws_account_id: str | None = None
    region: str | None = None
    finding_type: str
    title: str
    description: str = ""
    severity: float
    severity_label: str
    status: str = "ACTIVE"
    resource_type: str | None = None
    resource_id: str | None = None
    affected_resources: list[dict[str, Any]] | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    aws_created_at: datetime | None = None
    aws_updated_at: datetime | None = None
    raw_finding: dict[str, Any] | None = None


def parse_guardduty_finding(raw: dict[str, Any]) -> NormalizedGuardDutyFinding:
    """Normalise one GuardDuty finding. Raises FindingParseError when unusable."""
    if not isinstance(raw, dict):
        raise FindingParseError("finding must be a JSON object")

    finding_id = _optional_str(raw.get("Id"))
    if not finding_id:
        raise FindingParseError("finding Id is missing")

    finding_type = _optional_str(raw.get("Type"))
    if not finding_type:
        raise FindingParseError("finding Type is missing")

    raw_severity = raw.get("Severity", 0.0)
    try:
        severity = float(raw_severity)
    except (TypeError, ValueError) as exc:
        raise FindingParseError("finding Severity is not a number") from exc

    service = raw.get("Service") if isinstance(raw.get("Service"), dict) else {}
    resource = raw.get("Resource") if isinstance(raw.get("Resource"), dict) else {}

    resource_type = _optional_str(resource.get("ResourceType"))
    resource_id = _resource_id(resource)
    region = _optional_str(raw.get("Region"))
    affected: list[dict[str, Any]] = []
    if resource_type or resource_id:
        affected.append(
            {
                "type": resource_type or "Unknown",
                "id": resource_id,
                "region": _optional_str(resource.get("Region")) or region,
                "arn": _optional_str(resource.get("ResourceArn")),
            }
        )

    title = _optional_str(raw.get("Title")) or finding_type
    description = _optional_str(raw.get("Description")) or ""
    status = (_optional_str(raw.get("Status")) or "ACTIVE").upper()
    account_id = _optional_str(raw.get("AccountId"))

    return NormalizedGuardDutyFinding(
        finding_id=finding_id,
        detector_id=_optional_str(raw.get("DetectorId") or service.get("DetectorId")),
        aws_account_id=account_id if account_id and account_id.isdigit() else None,
        region=region,
        finding_type=finding_type,
        title=title[:512],
        description=description,
        severity=severity,
        severity_label=severity_label(severity),
        status=status[:16],
        resource_type=resource_type,
        resource_id=resource_id[:512] if resource_id else None,
        affected_resources=affected or None,
        first_seen_at=_optional_timestamp(service.get("EventFirstSeen")),
        last_seen_at=_optional_timestamp(service.get("EventLastSeen")),
        aws_created_at=_optional_timestamp(raw.get("CreatedAt")),
        aws_updated_at=_optional_timestamp(raw.get("UpdatedAt")),
        raw_finding=sanitize(raw),
    )


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
