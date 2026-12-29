"""Alert workflow: read alerts and change status with an audit trail.

Every status change inserts one AlertStatusHistory row and one AuditLog row in
the same database transaction. No AWS action is taken from this module.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session, selectinload

from app.models.audit import AuditLog
from app.models.detection import Alert, AlertStatusHistory
from app.models.enums import ALERT_STATUS_VALUES, AlertStatus
from app.services.errors import (
    AlertNotFoundError,
    AlertStatusTransitionError,
    AlertValidationError,
)

# Workflow: Detection (New) -> Triage (Acknowledged / Investigating) ->
# Resolution (Resolved / False Positive). Resolved and False Positive alerts
# can be reopened for investigation when new evidence appears.
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    AlertStatus.NEW.value: {
        AlertStatus.ACKNOWLEDGED.value,
        AlertStatus.INVESTIGATING.value,
        AlertStatus.FALSE_POSITIVE.value,
    },
    AlertStatus.ACKNOWLEDGED.value: {
        AlertStatus.INVESTIGATING.value,
        AlertStatus.RESOLVED.value,
        AlertStatus.FALSE_POSITIVE.value,
    },
    AlertStatus.INVESTIGATING.value: {
        AlertStatus.ACKNOWLEDGED.value,
        AlertStatus.RESOLVED.value,
        AlertStatus.FALSE_POSITIVE.value,
    },
    AlertStatus.RESOLVED.value: {AlertStatus.INVESTIGATING.value},
    AlertStatus.FALSE_POSITIVE.value: {AlertStatus.INVESTIGATING.value},
}

NOTE_REQUIRED_STATUSES = {
    AlertStatus.RESOLVED.value,
    AlertStatus.FALSE_POSITIVE.value,
}

ACKNOWLEDGED_STATUSES = {
    AlertStatus.ACKNOWLEDGED.value,
    AlertStatus.INVESTIGATING.value,
}


def get_alert(db: Session, alert_id: int, *, is_demo: bool) -> Alert:
    """Return one alert for the current operating mode, or raise AlertNotFoundError."""
    alert = (
        db.query(Alert)
        .options(selectinload(Alert.status_history))
        .filter(Alert.id == alert_id, Alert.is_demo == is_demo)
        .populate_existing()
        .one_or_none()
    )
    if alert is None:
        raise AlertNotFoundError("Alert not found.")
    return alert


def change_alert_status(
    db: Session,
    alert_id: int,
    *,
    new_status: str,
    note: str | None = None,
    is_demo: bool,
    actor_id: int | None = None,
    actor_username: str | None = None,
    source_ip: str | None = None,
) -> Alert:
    """Change an alert status, record its history and write an audit log entry.

    Raises AlertNotFoundError, AlertValidationError or AlertStatusTransitionError.
    The caller maps these to HTTP 404, 422 and 409.
    """
    if new_status not in ALERT_STATUS_VALUES:
        raise AlertValidationError(f"Unknown alert status: {new_status!r}.")

    alert = get_alert(db, alert_id, is_demo=is_demo)
    current = alert.status
    if new_status == current:
        raise AlertStatusTransitionError(f"Alert is already in status '{current}'.")
    if new_status not in ALLOWED_TRANSITIONS.get(current, set()):
        raise AlertStatusTransitionError(
            f"Cannot change alert status from '{current}' to '{new_status}'."
        )

    clean_note = (note or "").strip() or None
    if new_status in NOTE_REQUIRED_STATUSES and not clean_note:
        raise AlertValidationError(
            "A note is required when status is 'Resolved' or 'False Positive'."
        )

    now = datetime.now(timezone.utc)

    alert.status = new_status
    alert.updated_at = now
    if new_status in ACKNOWLEDGED_STATUSES and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    if new_status == AlertStatus.RESOLVED.value:
        alert.resolved_at = now
    elif current == AlertStatus.RESOLVED.value:
        alert.resolved_at = None

    if new_status in NOTE_REQUIRED_STATUSES:
        alert.resolution = clean_note
    elif current in NOTE_REQUIRED_STATUSES:
        alert.resolution = None

    db.add(
        AlertStatusHistory(
            alert_id=alert.id,
            from_status=current,
            to_status=new_status,
            changed_by=actor_id,
            note=clean_note,
            changed_at=now,
        )
    )
    db.add(
        AuditLog(
            occurred_at=now,
            actor_id=actor_id,
            actor_username=actor_username,
            action="alert.status_changed",
            entity_type="alert",
            entity_id=str(alert.id),
            details={
                "alert_id": alert.id,
                "rule_id": alert.rule_id,
                "dedup_key": alert.dedup_key,
                "from_status": current,
                "to_status": new_status,
                "note": clean_note,
            },
            source_ip=source_ip,
        )
    )
    db.commit()
    return get_alert(db, alert_id, is_demo=is_demo)
