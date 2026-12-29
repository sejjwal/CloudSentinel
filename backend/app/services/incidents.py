"""Incident management from alerts: workflow, timeline, notes and audit trail.

Workflow stages: Detection -> Triage -> Investigation -> Containment Recommendation
-> Resolution -> Closure. Transitions are sequential. A closed incident can be
reopened to Investigation.

This module never changes AWS resources and never performs containment. A
"Containment Recommendation" status records what an analyst recommends. A human
must decide and carry out any containment outside CloudSentinel.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session, selectinload

from app.models.audit import AuditLog
from app.models.detection import Alert
from app.models.enums import INCIDENT_STATUS_VALUES, SEVERITY_VALUES, IncidentStatus
from app.models.incident import Incident, IncidentTimeline, InvestigationNote
from app.services.errors import (
    AlertNotFoundError,
    IncidentConflictError,
    IncidentNotFoundError,
    IncidentStatusTransitionError,
    IncidentValidationError,
)

INCIDENT_ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    IncidentStatus.DETECTION.value: {IncidentStatus.TRIAGE.value},
    IncidentStatus.TRIAGE.value: {IncidentStatus.INVESTIGATION.value},
    IncidentStatus.INVESTIGATION.value: {IncidentStatus.CONTAINMENT_RECOMMENDATION.value},
    IncidentStatus.CONTAINMENT_RECOMMENDATION.value: {IncidentStatus.RESOLUTION.value},
    IncidentStatus.RESOLUTION.value: {IncidentStatus.CLOSURE.value},
    IncidentStatus.CLOSURE.value: {IncidentStatus.INVESTIGATION.value},
}

NOTE_REQUIRED_STATUSES = {
    IncidentStatus.CONTAINMENT_RECOMMENDATION.value,
    IncidentStatus.RESOLUTION.value,
}

SEVERITY_RANK = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Informational": 4,
}


def get_incident(db: Session, incident_id: int, *, is_demo: bool) -> Incident:
    """Return one incident for the current operating mode, or raise IncidentNotFoundError."""
    incident = (
        db.query(Incident)
        .options(
            selectinload(Incident.alerts),
            selectinload(Incident.timeline),
            selectinload(Incident.notes),
        )
        .filter(Incident.id == incident_id, Incident.is_demo == is_demo)
        .populate_existing()
        .one_or_none()
    )
    if incident is None:
        raise IncidentNotFoundError("Incident not found.")
    return incident


def _load_alerts(db: Session, alert_ids: list[int], *, is_demo: bool) -> list[Alert]:
    unique_ids = list(dict.fromkeys(alert_ids))
    if not unique_ids:
        raise IncidentValidationError("At least one alert ID is required.")
    alerts = (
        db.query(Alert)
        .filter(Alert.id.in_(unique_ids), Alert.is_demo == is_demo)
        .all()
    )
    by_id = {alert.id: alert for alert in alerts}
    missing = [alert_id for alert_id in unique_ids if alert_id not in by_id]
    if missing:
        missing_text = ", ".join(f"#{alert_id}" for alert_id in missing)
        raise AlertNotFoundError(f"Alert not found: {missing_text}.")
    return [by_id[alert_id] for alert_id in unique_ids]


def _ensure_unlinked(
    db: Session, alerts: list[Alert], *, excluding_incident_id: int | None = None
) -> None:
    for alert in alerts:
        query = db.query(Incident).join(Incident.alerts).filter(Alert.id == alert.id)
        if excluding_incident_id is not None:
            query = query.filter(Incident.id != excluding_incident_id)
        existing = query.first()
        if existing is not None:
            raise IncidentConflictError(
                f"Alert #{alert.id} is already linked to incident {existing.reference}."
            )


def _write_audit(
    db: Session,
    *,
    action: str,
    incident: Incident,
    details: dict[str, Any],
    actor_id: int | None,
    actor_username: str | None,
    source_ip: str | None,
    now: datetime,
) -> None:
    db.add(
        AuditLog(
            occurred_at=now,
            actor_id=actor_id,
            actor_username=actor_username,
            action=action,
            entity_type="incident",
            entity_id=str(incident.id),
            details={
                "incident_id": incident.id,
                "reference": incident.reference,
                **details,
            },
            source_ip=source_ip,
        )
    )


def create_incident(
    db: Session,
    *,
    alert_ids: list[int],
    is_demo: bool,
    title: str | None = None,
    description: str | None = None,
    severity: str | None = None,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> Incident:
    """Create an incident in the Detection stage from one or more alerts."""
    if severity is not None and severity not in SEVERITY_VALUES:
        raise IncidentValidationError(f"Unknown severity: {severity!r}.")

    alerts = _load_alerts(db, alert_ids, is_demo=is_demo)
    _ensure_unlinked(db, alerts)

    clean_title = (title or "").strip() or None
    clean_description = (description or "").strip() or None
    if clean_title is None:
        if len(alerts) == 1:
            clean_title = alerts[0].title
        else:
            clean_title = f"{alerts[0].title} (+{len(alerts) - 1} more)"
    clean_title = clean_title[:250]

    if clean_description is None:
        if len(alerts) == 1:
            clean_description = (
                f"Opened from alert #{alerts[0].id}: {alerts[0].detection_reason}"
            )
        else:
            lines = [f"Opened from {len(alerts)} alerts:"]
            lines.extend(
                f"- Alert #{alert.id} ({alert.rule_id}, {alert.severity}): {alert.title}"
                for alert in alerts
            )
            clean_description = "\n".join(lines)

    chosen_severity = severity or min(
        (alert.severity for alert in alerts),
        key=lambda value: SEVERITY_RANK.get(value, 99),
    )

    now = datetime.now(timezone.utc)
    next_number = int(db.query(func.max(Incident.id)).scalar() or 0) + 1
    incident = Incident(
        reference=f"INC-{next_number:06d}",
        title=clean_title,
        description=clean_description,
        severity=chosen_severity,
        status=IncidentStatus.DETECTION.value,
        is_demo=is_demo,
        created_at=now,
        updated_at=now,
    )
    incident.alerts = alerts
    db.add(incident)
    db.flush()

    alert_list = ", ".join(f"#{alert.id}" for alert in alerts)
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            event_type="incident_created",
            description=f"Incident created from alert(s) {alert_list}.",
            actor_id=actor_id,
            created_at=now,
        )
    )
    _write_audit(
        db,
        action="incident.created",
        incident=incident,
        details={
            "alert_ids": [alert.id for alert in alerts],
            "severity": chosen_severity,
            "status": incident.status,
        },
        actor_id=actor_id,
        actor_username=actor_username,
        source_ip=source_ip,
        now=now,
    )
    db.commit()
    return get_incident(db, incident.id, is_demo=is_demo)


def change_incident_status(
    db: Session,
    incident_id: int,
    *,
    new_status: str,
    is_demo: bool,
    note: str | None = None,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> Incident:
    """Move an incident to the next workflow stage and record timeline and audit rows."""
    if new_status not in INCIDENT_STATUS_VALUES:
        raise IncidentValidationError(f"Unknown incident status: {new_status!r}.")

    incident = get_incident(db, incident_id, is_demo=is_demo)
    current = incident.status
    if new_status == current:
        raise IncidentStatusTransitionError(f"Incident is already in status '{current}'.")
    if new_status not in INCIDENT_ALLOWED_TRANSITIONS.get(current, set()):
        raise IncidentStatusTransitionError(
            f"Cannot change incident status from '{current}' to '{new_status}'."
        )

    clean_note = (note or "").strip() or None
    if new_status in NOTE_REQUIRED_STATUSES and not clean_note:
        raise IncidentValidationError(
            "A note is required when status is 'Containment Recommendation' or 'Resolution'."
        )

    now = datetime.now(timezone.utc)
    incident.status = new_status
    incident.updated_at = now
    if new_status == IncidentStatus.CLOSURE.value:
        incident.closed_at = now
    elif current == IncidentStatus.CLOSURE.value:
        incident.closed_at = None
    if new_status == IncidentStatus.RESOLUTION.value:
        incident.resolution_details = clean_note
    elif current == IncidentStatus.CLOSURE.value:
        incident.resolution_details = None

    description = f"Status changed from {current} to {new_status}."
    if clean_note:
        description = f"{description} Note: {clean_note}"
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            event_type="status_changed",
            description=description,
            actor_id=actor_id,
            created_at=now,
        )
    )
    _write_audit(
        db,
        action="incident.status_changed",
        incident=incident,
        details={
            "from_status": current,
            "to_status": new_status,
            "note": clean_note,
        },
        actor_id=actor_id,
        actor_username=actor_username,
        source_ip=source_ip,
        now=now,
    )
    db.commit()
    return get_incident(db, incident.id, is_demo=is_demo)


def add_incident_note(
    db: Session,
    incident_id: int,
    *,
    content: str,
    is_demo: bool,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> InvestigationNote:
    """Add an investigation note and a matching timeline entry to an incident."""
    incident = get_incident(db, incident_id, is_demo=is_demo)
    clean_content = (content or "").strip()
    if not clean_content:
        raise IncidentValidationError("Note content must not be blank.")

    now = datetime.now(timezone.utc)
    note = InvestigationNote(
        incident_id=incident.id,
        content=clean_content,
        author_id=actor_id,
        created_at=now,
    )
    db.add(note)
    db.flush()
    incident.updated_at = now
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            event_type="note_added",
            description=f"Note added: {clean_content}",
            actor_id=actor_id,
            created_at=now,
        )
    )
    _write_audit(
        db,
        action="incident.note_added",
        incident=incident,
        details={"note_id": note.id},
        actor_id=actor_id,
        actor_username=actor_username,
        source_ip=source_ip,
        now=now,
    )
    db.commit()
    return db.query(InvestigationNote).filter(InvestigationNote.id == note.id).one()


def link_incident_alerts(
    db: Session,
    incident_id: int,
    *,
    alert_ids: list[int],
    is_demo: bool,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> Incident:
    """Link additional alerts from the current mode to an existing incident."""
    incident = get_incident(db, incident_id, is_demo=is_demo)
    alerts = _load_alerts(db, alert_ids, is_demo=is_demo)
    existing_ids = {alert.id for alert in incident.alerts}
    for alert in alerts:
        if alert.id in existing_ids:
            raise IncidentConflictError(
                f"Alert #{alert.id} is already linked to this incident."
            )
    _ensure_unlinked(db, alerts, excluding_incident_id=incident.id)

    now = datetime.now(timezone.utc)
    incident.alerts.extend(alerts)
    incident.updated_at = now
    linked_list = ", ".join(f"#{alert.id}" for alert in alerts)
    db.add(
        IncidentTimeline(
            incident_id=incident.id,
            event_type="alerts_linked",
            description=f"Linked alert(s) {linked_list} to the incident.",
            actor_id=actor_id,
            created_at=now,
        )
    )
    _write_audit(
        db,
        action="incident.alerts_linked",
        incident=incident,
        details={"alert_ids": [alert.id for alert in alerts]},
        actor_id=actor_id,
        actor_username=actor_username,
        source_ip=source_ip,
        now=now,
    )
    db.commit()
    return get_incident(db, incident.id, is_demo=is_demo)
