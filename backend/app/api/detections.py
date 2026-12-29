from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.user import User
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, require_roles
from app.detections.engine import run_detections, seed_rules
from app.models.detection import Alert, DetectionRule
from app.schemas.common import Page
from app.schemas.detection import (
    DetectionOut,
    DetectionRunSummaryOut,
    RuleOut,
)

router = APIRouter(prefix="/detections", tags=["detections"], dependencies=[Depends(current_user)])


@router.get("/rules", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db)) -> list[DetectionRule]:
    seed_rules(db)
    return db.query(DetectionRule).order_by(DetectionRule.rule_id).all()


@router.get("", response_model=Page[DetectionOut])
def list_detections(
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


@router.post("/run", response_model=DetectionRunSummaryOut, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def run_detection_engine(actor: User = Depends(current_user), db: Session = Depends(get_db)) -> DetectionRunSummaryOut:
    summary = run_detections(db, commit=False)
    db.add(AuditLog(actor_id=actor.id, actor_username=actor.username, action="detections.run",
                    details={"mode": get_settings().mode}, outcome="success"))
    db.commit()
    return DetectionRunSummaryOut(
        mode=summary.mode,
        is_demo=summary.is_demo,
        rules_evaluated=summary.rules_evaluated,
        matches_total=summary.matches_total,
        alerts_created=summary.alerts_created,
        duplicates=summary.duplicates,
        per_rule=summary.per_rule,
    )
