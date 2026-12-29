from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, require_roles
from app.models.user import User
from app.models.detection import Alert
from app.schemas.alerts import AlertDetailOut, AlertOut, AlertStatusUpdate
from app.schemas.common import Page
from app.services.alerts import change_alert_status, get_alert
from app.services.errors import (
    AlertNotFoundError,
    AlertStatusTransitionError,
    AlertValidationError,
)

router = APIRouter(prefix="/alerts", tags=["alerts"], dependencies=[Depends(current_user)])


@router.get("", response_model=Page[AlertOut])
def list_alerts(
    db: Session = Depends(get_db),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    rule_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
) -> dict:
    settings = get_settings()
    query = db.query(Alert).filter(Alert.is_demo == (settings.mode == "demo"))
    if rule_id:
        query = query.filter(Alert.rule_id == rule_id)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if q:
        pattern = f"%{q}%"
        query = query.filter(
            Alert.title.ilike(pattern)
            | Alert.detection_reason.ilike(pattern)
            | Alert.affected_resource.ilike(pattern)
        )

    total = query.count()
    alerts = (
        query.order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {"items": alerts, "total": total, "limit": limit, "offset": offset}


@router.get("/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)) -> Alert:
    settings = get_settings()
    try:
        return get_alert(db, alert_id, is_demo=settings.mode == "demo")
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/{alert_id}/status", response_model=AlertDetailOut, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    request: Request = None,
) -> Alert:
    settings = get_settings()
    try:
        return change_alert_status(
            db,
            alert_id,
            new_status=payload.status.value,
            note=payload.note,
            is_demo=settings.mode == "demo",
            actor_id=actor.id,
            actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AlertValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AlertStatusTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
