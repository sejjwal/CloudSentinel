"""Compliance assessment service.

Collects evidence from read-only posture reports and from alerts and incidents
in the current operating mode. It stores one assessment with one row per mapped
control and writes an audit log entry.

This module never changes AWS resources. It also never changes alert or
incident records.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from sqlalchemy.orm import Session, selectinload

from app.compliance.catalog import (
    ALLOWED_SCOPES,
    CONTROL_MAPPINGS,
    DISCLAIMER,
    FRAMEWORKS,
    ControlMapping,
)
from app.compliance.evaluator import (
    OPERATIONAL_CHECK_TITLES,
    OperationalCheckResult,
    evaluate_controls,
    select_mappings,
    summarize_checks,
)
from app.models.audit import AuditLog
from app.models.compliance import ComplianceCheck, SecurityAssessment
from app.models.detection import Alert
from app.models.enums import AlertStatus, IncidentStatus
from app.models.incident import Incident
from app.services.errors import (
    ComplianceAssessmentNotFoundError,
    ComplianceValidationError,
)
from app.services.posture import (
    get_cloudtrail_configuration_report,
    get_iam_report,
    get_s3_report,
)

FRAMEWORK_KEYS = {framework.key for framework in FRAMEWORKS}

OPERATIONAL_SCOPE = ("full", "operations")
POSTURE_SCOPE = ("full", "posture")


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_frameworks(frameworks: list[str] | None) -> list[str] | None:
    if frameworks is None:
        return None
    normalized: list[str] = []
    for key in frameworks:
        if key not in FRAMEWORK_KEYS:
            raise ComplianceValidationError(f"Unknown compliance framework: {key!r}.")
        if key not in normalized:
            normalized.append(key)
    if not normalized:
        raise ComplianceValidationError("At least one framework is required.")
    return normalized


def catalog_payload() -> dict[str, Any]:
    """Return the framework catalog with control mappings for the API."""
    frameworks: list[dict[str, Any]] = []
    for framework in FRAMEWORKS:
        controls = [
            {
                "control_id": mapping.control_id,
                "description": mapping.description,
                "check_keys": list(mapping.check_keys),
                "risk_level": mapping.risk_level,
                "remediation": mapping.remediation,
                "source": mapping.source,
                "automated": mapping.automated,
            }
            for mapping in CONTROL_MAPPINGS
            if mapping.framework == framework.key
        ]
        frameworks.append(
            {
                "key": framework.key,
                "name": framework.name,
                "description": framework.description,
                "controls": controls,
            }
        )
    return {"disclaimer": DISCLAIMER, "frameworks": frameworks}


def _operational_checks(db: Session, *, is_demo: bool) -> dict[str, OperationalCheckResult]:
    alerts = (
        db.query(Alert).filter(Alert.is_demo == is_demo).order_by(Alert.id).all()
    )
    high_critical = [
        alert for alert in alerts if alert.severity in {"Critical", "High"}
    ]
    untriaged = [
        alert for alert in high_critical if alert.status == AlertStatus.NEW.value
    ]
    resolved = [
        alert
        for alert in alerts
        if alert.status
        in {AlertStatus.RESOLVED.value, AlertStatus.FALSE_POSITIVE.value}
    ]
    unresolved = [
        alert for alert in resolved if not (alert.resolution or "").strip()
    ]

    incidents = (
        db.query(Incident)
        .options(selectinload(Incident.notes))
        .filter(Incident.is_demo == is_demo)
        .order_by(Incident.id)
        .all()
    )
    open_incidents = [
        incident
        for incident in incidents
        if incident.status != IncidentStatus.CLOSURE.value
    ]
    open_without_note = [
        incident for incident in open_incidents if not incident.notes
    ]
    closed_incidents = [
        incident
        for incident in incidents
        if incident.status == IncidentStatus.CLOSURE.value
    ]
    closed_incomplete = [
        incident
        for incident in closed_incidents
        if incident.closed_at is None
        or not (incident.resolution_details or "").strip()
    ]

    return {
        "ALERT-001": OperationalCheckResult(
            title=OPERATIONAL_CHECK_TITLES["ALERT-001"],
            checked=len(high_critical),
            failures=tuple(
                {
                    "alert_id": alert.id,
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "severity": alert.severity,
                    "status": alert.status,
                }
                for alert in untriaged
            ),
        ),
        "ALERT-002": OperationalCheckResult(
            title=OPERATIONAL_CHECK_TITLES["ALERT-002"],
            checked=len(resolved),
            failures=tuple(
                {
                    "alert_id": alert.id,
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "status": alert.status,
                }
                for alert in unresolved
            ),
        ),
        "INCIDENT-001": OperationalCheckResult(
            title=OPERATIONAL_CHECK_TITLES["INCIDENT-001"],
            checked=len(open_incidents),
            failures=tuple(
                {
                    "incident_id": incident.id,
                    "reference": incident.reference,
                    "title": incident.title,
                    "status": incident.status,
                    "notes": len(incident.notes),
                }
                for incident in open_without_note
            ),
        ),
        "INCIDENT-002": OperationalCheckResult(
            title=OPERATIONAL_CHECK_TITLES["INCIDENT-002"],
            checked=len(closed_incidents),
            failures=tuple(
                {
                    "incident_id": incident.id,
                    "reference": incident.reference,
                    "title": incident.title,
                    "status": incident.status,
                    "has_resolution_details": bool(
                        (incident.resolution_details or "").strip()
                    ),
                    "has_closed_at": incident.closed_at is not None,
                }
                for incident in closed_incomplete
            ),
        ),
    }


def run_assessment(
    db: Session,
    *,
    mode: Literal["demo", "live"],
    scope: str = "full",
    frameworks: list[str] | None = None,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> SecurityAssessment:
    """Evaluate the selected controls, store the assessment and write an audit row."""
    if scope not in ALLOWED_SCOPES:
        raise ComplianceValidationError(f"Unknown compliance scope: {scope!r}.")
    normalized_frameworks = _normalize_frameworks(frameworks)
    mappings: list[ControlMapping] = select_mappings(
        scope=scope, frameworks=normalized_frameworks
    )
    if not mappings:
        raise ComplianceValidationError(
            "No compliance controls match the selected scope and frameworks."
        )

    now = datetime.now(timezone.utc)
    posture_reports = {}
    if scope in POSTURE_SCOPE:
        posture_reports = {
            "iam": get_iam_report(mode=mode),
            "s3": get_s3_report(mode=mode),
            "cloudtrail": get_cloudtrail_configuration_report(mode=mode),
        }
    operational = (
        _operational_checks(db, is_demo=mode == "demo")
        if scope in OPERATIONAL_SCOPE
        else {}
    )

    evaluated = evaluate_controls(
        mappings,
        posture_reports=posture_reports,
        operational_checks=operational,
        evaluated_at=now,
    )
    summary = summarize_checks(evaluated)

    assessment = SecurityAssessment(
        mode=mode,
        scope=scope,
        status="completed",
        summary=summary,
        checks_total=len(evaluated),
        checks_passed=summary["passed"],
        checks_failed=summary["failed"],
        checks_manual=summary["manual"],
        created_by=actor_id,
        created_at=now,
    )
    assessment.checks = [
        ComplianceCheck(
            framework=check.framework,
            control_id=check.control_id,
            control_description=check.control_description,
            check_key=check.check_key,
            automated=check.automated,
            result=check.result,
            risk_level=check.risk_level,
            evidence=check.evidence,
            remediation=check.remediation,
            evaluated_at=check.evaluated_at,
        )
        for check in evaluated
    ]
    db.add(assessment)
    db.flush()

    db.add(
        AuditLog(
            occurred_at=now,
            actor_id=actor_id,
            actor_username=actor_username,
            action="compliance.assessment_created",
            entity_type="compliance_assessment",
            entity_id=str(assessment.id),
            details={
                "assessment_id": assessment.id,
                "mode": mode,
                "scope": scope,
                "frameworks": summary["frameworks"],
                "checks_total": assessment.checks_total,
                "checks_passed": assessment.checks_passed,
                "checks_failed": assessment.checks_failed,
                "checks_manual": assessment.checks_manual,
            },
            source_ip=source_ip,
        )
    )
    db.commit()
    return get_assessment(db, assessment.id, mode=mode)


def get_assessment(db: Session, assessment_id: int, *, mode: str) -> SecurityAssessment:
    """Return one assessment for the current mode, or raise not-found."""
    assessment = (
        db.query(SecurityAssessment)
        .options(selectinload(SecurityAssessment.checks))
        .filter(SecurityAssessment.id == assessment_id, SecurityAssessment.mode == mode)
        .populate_existing()
        .one_or_none()
    )
    if assessment is None:
        raise ComplianceAssessmentNotFoundError("Compliance assessment not found.")
    return assessment


def list_assessments(
    db: Session, *, mode: str, limit: int = 50, offset: int = 0
) -> tuple[list[SecurityAssessment], int]:
    """Return assessments for the current mode, newest first."""
    query = db.query(SecurityAssessment).filter(SecurityAssessment.mode == mode)
    total = query.count()
    items = (
        query.order_by(SecurityAssessment.created_at.desc(), SecurityAssessment.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return items, total


__all__ = [
    "catalog_payload",
    "get_assessment",
    "list_assessments",
    "run_assessment",
]
