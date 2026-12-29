"""Security and compliance report export service.

Builds downloadable JSON and CSV files from records in the current operating
mode only: alerts, incidents, posture findings and compliance assessments.
Exports are read-only. They never include credentials or secrets, and each
export writes one audit log row.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session, selectinload

from app.compliance.catalog import DISCLAIMER
from app.models.audit import AuditLog
from app.models.compliance import SecurityAssessment
from app.models.detection import Alert
from app.models.incident import Incident
from app.services.compliance import get_assessment
from app.services.errors import (
    ComplianceAssessmentNotFoundError,
    ReportNotFoundError,
    ReportValidationError,
)
from app.services.posture import (
    get_cloudtrail_configuration_report,
    get_iam_report,
    get_s3_report,
)

REPORT_FORMATS = ("json", "csv")
JSON_MEDIA_TYPE = "application/json"
CSV_MEDIA_TYPE = "text/csv; charset=utf-8"

REPORT_CATALOG: tuple[dict[str, str], ...] = (
    {
        "key": "alerts",
        "name": "Alert register",
        "description": (
            "All alerts in the current mode with severity, status, risk score and resolution."
        ),
    },
    {
        "key": "incidents",
        "name": "Incident register",
        "description": (
            "All incidents in the current mode with linked alerts, timeline and notes."
        ),
    },
    {
        "key": "posture",
        "name": "Posture findings",
        "description": (
            "Failed IAM, S3 and CloudTrail configuration checks with evidence and remediation."
        ),
    },
    {
        "key": "assessments",
        "name": "Compliance assessment",
        "description": (
            "A stored compliance assessment with framework scores, failed controls and evidence."
        ),
    },
)

REPORT_TYPES = tuple(item["key"] for item in REPORT_CATALOG)

REPORT_NOTICE = (
    "Read-only export from CloudSentinel. Reports use the current operating mode only "
    "and never include credentials or secrets."
)

ALERT_FIELDS = (
    "id",
    "rule_id",
    "title",
    "severity",
    "risk_score",
    "confidence",
    "status",
    "affected_resource",
    "detection_reason",
    "resolution",
    "is_demo",
    "created_at",
    "updated_at",
    "acknowledged_at",
    "resolved_at",
)

INCIDENT_FIELDS = (
    "id",
    "reference",
    "title",
    "severity",
    "status",
    "alert_ids",
    "owner_id",
    "resolution_details",
    "is_demo",
    "timeline_events",
    "notes_count",
    "created_at",
    "updated_at",
    "closed_at",
)

POSTURE_FIELDS = (
    "category",
    "check_id",
    "title",
    "resource",
    "resource_type",
    "severity",
    "description",
    "evidence",
    "remediation",
)

ASSESSMENT_FIELDS = (
    "assessment_id",
    "mode",
    "scope",
    "framework",
    "control_id",
    "control_description",
    "check_key",
    "automated",
    "result",
    "risk_level",
    "evidence",
    "remediation",
    "evaluated_at",
)


def catalog_payload() -> dict[str, Any]:
    """Return the report types, available formats and export notice."""
    return {
        "reports": list(REPORT_CATALOG),
        "formats": list(REPORT_FORMATS),
        "notice": REPORT_NOTICE,
    }


@dataclass(frozen=True)
class ReportExport:
    filename: str
    media_type: str
    content: bytes


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _mode_notice(mode: str) -> str:
    if mode == "demo":
        return (
            "DEMO DATA — synthetic sample records for demonstration only. "
            "Not from a real AWS account."
        )
    return "Live data from the configured read-only AWS integration."


# Spreadsheet programs treat cells that start with these characters as formulas.
# A leading apostrophe forces the cell to open as text.
FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    text = str(value)
    if text.lstrip().startswith(FORMULA_PREFIXES) or text.startswith(("\t", "\r", "\n")):
        return f"'{text}"
    return text


def _to_csv(headers: list[str], rows: list[dict[str, Any]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        buffer,
        fieldnames=headers,
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow({header: _csv_value(row.get(header)) for header in headers})
    return buffer.getvalue().encode("utf-8")


def _to_json(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, default=str) + "\n").encode("utf-8")


def _alert_row(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "confidence": alert.confidence,
        "status": alert.status,
        "affected_resource": alert.affected_resource,
        "detection_reason": alert.detection_reason,
        "resolution": alert.resolution,
        "is_demo": alert.is_demo,
        "created_at": _iso(alert.created_at),
        "updated_at": _iso(alert.updated_at),
        "acknowledged_at": _iso(alert.acknowledged_at),
        "resolved_at": _iso(alert.resolved_at),
    }


def _build_alerts(
    db: Session, mode: str
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]], int]:
    alerts = (
        db.query(Alert)
        .filter(Alert.is_demo == (mode == "demo"))
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .all()
    )
    rows = [_alert_row(alert) for alert in alerts]
    payload = {
        "report_type": "alerts",
        "mode": mode,
        "demo_data": mode == "demo",
        "notice": _mode_notice(mode),
        "total": len(rows),
        "alerts": rows,
    }
    return payload, list(ALERT_FIELDS), rows, len(rows)


def _incident_detail(incident: Incident) -> dict[str, Any]:
    return {
        "id": incident.id,
        "reference": incident.reference,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "status": incident.status,
        "owner_id": incident.owner_id,
        "resolution_details": incident.resolution_details,
        "is_demo": incident.is_demo,
        "alert_ids": incident.alert_ids,
        "created_at": _iso(incident.created_at),
        "updated_at": _iso(incident.updated_at),
        "closed_at": _iso(incident.closed_at),
        "alerts": [
            {
                "id": alert.id,
                "rule_id": alert.rule_id,
                "title": alert.title,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "status": alert.status,
                "affected_resource": alert.affected_resource,
                "created_at": _iso(alert.created_at),
            }
            for alert in incident.alerts
        ],
        "timeline": [
            {
                "event_type": entry.event_type,
                "description": entry.description,
                "created_at": _iso(entry.created_at),
            }
            for entry in incident.timeline
        ],
        "notes": [
            {
                "content": note.content,
                "author_id": note.author_id,
                "created_at": _iso(note.created_at),
            }
            for note in incident.notes
        ],
    }


def _build_incidents(
    db: Session, mode: str
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]], int]:
    incidents = (
        db.query(Incident)
        .options(
            selectinload(Incident.alerts),
            selectinload(Incident.timeline),
            selectinload(Incident.notes),
        )
        .filter(Incident.is_demo == (mode == "demo"))
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .all()
    )
    details = [_incident_detail(incident) for incident in incidents]
    rows = [
        {
            "id": item["id"],
            "reference": item["reference"],
            "title": item["title"],
            "severity": item["severity"],
            "status": item["status"],
            "alert_ids": item["alert_ids"],
            "owner_id": item["owner_id"],
            "resolution_details": item["resolution_details"],
            "is_demo": item["is_demo"],
            "timeline_events": len(item["timeline"]),
            "notes_count": len(item["notes"]),
            "created_at": item["created_at"],
            "updated_at": item["updated_at"],
            "closed_at": item["closed_at"],
        }
        for item in details
    ]
    payload = {
        "report_type": "incidents",
        "mode": mode,
        "demo_data": mode == "demo",
        "notice": _mode_notice(mode),
        "total": len(details),
        "incidents": details,
    }
    return payload, list(INCIDENT_FIELDS), rows, len(details)


def _build_posture(
    mode: str,
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]], int]:
    reports = {
        "iam": get_iam_report(mode=mode),
        "s3": get_s3_report(mode=mode),
        "cloudtrail": get_cloudtrail_configuration_report(mode=mode),
    }
    rows: list[dict[str, Any]] = []
    for report in reports.values():
        for finding in report.findings:
            rows.append(
                {
                    "category": finding.category,
                    "check_id": finding.check_id,
                    "title": finding.title,
                    "resource": finding.resource,
                    "resource_type": finding.resource_type,
                    "severity": finding.severity,
                    "description": finding.description,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                }
            )
    payload = {
        "report_type": "posture",
        "mode": mode,
        "demo_data": mode == "demo",
        "notice": _mode_notice(mode),
        "summary": {
            "checks_evaluated": sum(
                report.summary.checks_evaluated for report in reports.values()
            ),
            "checks_passed": sum(
                report.summary.checks_passed for report in reports.values()
            ),
            "checks_failed": len(rows),
            "by_category": {
                key: report.summary.model_dump() for key, report in reports.items()
            },
        },
        "reports": {
            key: report.model_dump(mode="json") for key, report in reports.items()
        },
    }
    return payload, list(POSTURE_FIELDS), rows, len(rows)


def _build_assessments(
    db: Session, mode: str, assessment_id: int | None
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]], int, int]:
    if assessment_id is not None:
        assessment = get_assessment(db, assessment_id, mode=mode)
    else:
        assessment = (
            db.query(SecurityAssessment)
            .options(selectinload(SecurityAssessment.checks))
            .filter(SecurityAssessment.mode == mode)
            .order_by(
                SecurityAssessment.created_at.desc(), SecurityAssessment.id.desc()
            )
            .first()
        )
        if assessment is None:
            raise ComplianceAssessmentNotFoundError(
                "No compliance assessment found in the current mode. "
                "Run an assessment first."
            )

    rows = [
        {
            "assessment_id": assessment.id,
            "mode": assessment.mode,
            "scope": assessment.scope,
            "framework": check.framework,
            "control_id": check.control_id,
            "control_description": check.control_description,
            "check_key": check.check_key,
            "automated": check.automated,
            "result": check.result,
            "risk_level": check.risk_level,
            "evidence": check.evidence,
            "remediation": check.remediation,
            "evaluated_at": _iso(check.evaluated_at),
        }
        for check in assessment.checks
    ]
    payload = {
        "report_type": "assessments",
        "mode": mode,
        "demo_data": mode == "demo",
        "notice": _mode_notice(mode),
        "disclaimer": DISCLAIMER,
        "assessment": {
            "id": assessment.id,
            "mode": assessment.mode,
            "scope": assessment.scope,
            "status": assessment.status,
            "summary": assessment.summary,
            "checks_total": assessment.checks_total,
            "checks_passed": assessment.checks_passed,
            "checks_failed": assessment.checks_failed,
            "checks_manual": assessment.checks_manual,
            "created_at": _iso(assessment.created_at),
            "checks": [
                {
                    "id": check.id,
                    "framework": check.framework,
                    "control_id": check.control_id,
                    "control_description": check.control_description,
                    "check_key": check.check_key,
                    "automated": check.automated,
                    "result": check.result,
                    "risk_level": check.risk_level,
                    "evidence": check.evidence,
                    "remediation": check.remediation,
                    "evaluated_at": _iso(check.evaluated_at),
                }
                for check in assessment.checks
            ],
        },
    }
    return payload, list(ASSESSMENT_FIELDS), rows, len(rows), assessment.id


def export_report(
    db: Session,
    *,
    report_type: str,
    report_format: str,
    mode: str,
    assessment_id: int | None = None,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> ReportExport:
    """Build one report file and write an audit log row for the export."""
    if report_type not in REPORT_TYPES:
        raise ReportNotFoundError(f"Unknown report type: {report_type!r}.")
    if report_format not in REPORT_FORMATS:
        raise ReportValidationError(f"Unknown report format: {report_format!r}.")

    resolved_assessment_id: int | None = None
    if report_type == "alerts":
        payload, headers, rows, count = _build_alerts(db, mode)
    elif report_type == "incidents":
        payload, headers, rows, count = _build_incidents(db, mode)
    elif report_type == "posture":
        payload, headers, rows, count = _build_posture(mode)
    else:
        payload, headers, rows, count, resolved_assessment_id = _build_assessments(
            db, mode, assessment_id
        )

    now = datetime.now(timezone.utc)
    if report_format == "json":
        content = _to_json(payload)
        media_type = JSON_MEDIA_TYPE
    else:
        content = _to_csv(headers, rows)
        media_type = CSV_MEDIA_TYPE

    stamp = now.strftime("%Y%m%d-%H%M%S")
    filename = f"cloudsentinel-{report_type}-{mode}-{stamp}.{report_format}"

    details: dict[str, Any] = {
        "report_type": report_type,
        "format": report_format,
        "mode": mode,
        "record_count": count,
    }
    if resolved_assessment_id is not None:
        details["assessment_id"] = resolved_assessment_id

    db.add(
        AuditLog(
            occurred_at=now,
            actor_id=actor_id,
            actor_username=actor_username,
            action="report.exported",
            entity_type="report",
            entity_id=report_type,
            details=details,
            source_ip=source_ip,
        )
    )
    db.commit()

    return ReportExport(filename=filename, media_type=media_type, content=content)
