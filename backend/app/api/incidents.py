from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, require_roles
from app.models.user import User
from app.models.detection import Alert
from app.models.incident import Incident
from app.schemas.common import Page
from app.schemas.incidents import (
    IncidentAlertsLink,
    IncidentCreate,
    IncidentDetailOut,
    IncidentNoteCreate,
    IncidentNoteOut,
    IncidentOut,
    IncidentStatusUpdate,
)
from app.services.errors import (
    AlertNotFoundError,
    IncidentConflictError,
    IncidentNotFoundError,
    IncidentStatusTransitionError,
    IncidentValidationError,
)
from app.services.incidents import (
    add_incident_note,
    change_incident_status,
    create_incident,
    get_incident,
    link_incident_alerts,
)

router = APIRouter(prefix="/incidents", tags=["incidents"], dependencies=[Depends(current_user)])


@router.get("", response_model=Page[IncidentOut])
def list_incidents(
    db: Session = Depends(get_db),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: str | None = None,
    severity: str | None = None,
    alert_id: int | None = None,
    q: str | None = None,
) -> dict:
    settings = get_settings()
    query = db.query(Incident).filter(Incident.is_demo == (settings.mode == "demo"))
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    if alert_id is not None:
        query = query.filter(Incident.alerts.any(Alert.id == alert_id))
    if q:
        pattern = f"%{q}%"
        query = query.filter(
            Incident.title.ilike(pattern)
            | Incident.description.ilike(pattern)
            | Incident.reference.ilike(pattern)
        )

    total = query.count()
    incidents = (
        query.order_by(Incident.created_at.desc(), Incident.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {"items": incidents, "total": total, "limit": limit, "offset": offset}


@router.post("", response_model=IncidentDetailOut, status_code=201, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def create_incident_endpoint(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    request: Request = None,
) -> Incident:
    settings = get_settings()
    try:
        return create_incident(
            db,
            alert_ids=payload.alert_ids,
            title=payload.title,
            description=payload.description,
            severity=payload.severity.value if payload.severity else None,
            is_demo=settings.mode == "demo",
            actor_id=actor.id, actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IncidentConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident_detail(incident_id: int, db: Session = Depends(get_db)) -> Incident:
    settings = get_settings()
    try:
        return get_incident(db, incident_id, is_demo=settings.mode == "demo")
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/{incident_id}/status", response_model=IncidentDetailOut, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    request: Request = None,
) -> Incident:
    settings = get_settings()
    try:
        return change_incident_status(
            db,
            incident_id,
            new_status=payload.status.value,
            note=payload.note,
            is_demo=settings.mode == "demo",
            actor_id=actor.id, actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IncidentStatusTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/{incident_id}/notes", response_model=IncidentNoteOut, status_code=201, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def add_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    request: Request = None,
) -> object:
    settings = get_settings()
    try:
        return add_incident_note(
            db,
            incident_id,
            content=payload.content,
            is_demo=settings.mode == "demo",
            actor_id=actor.id, actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/{incident_id}/alerts", response_model=IncidentDetailOut, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def link_alerts(
    incident_id: int,
    payload: IncidentAlertsLink,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    request: Request = None,
) -> Incident:
    settings = get_settings()
    try:
        return link_incident_alerts(
            db,
            incident_id,
            alert_ids=payload.alert_ids,
            is_demo=settings.mode == "demo",
            actor_id=actor.id, actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except (IncidentNotFoundError, AlertNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except IncidentConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
