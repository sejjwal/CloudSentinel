from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.aws.client import has_aws_configuration
from app.models.audit import AuditLog
from app.models.user import User
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, require_roles
from app.models.telemetry import AwsAccount, CloudEvent, GuardDutyFinding
from app.schemas.aws import (
    AwsAccountOut,
    AwsStatusOut,
    CloudEventOut,
    GuardDutyFindingOut,
    IngestOutcomeOut,
    IngestRequest,
)
from app.schemas.common import Page
from app.schemas.posture import PostureReportOut
from app.services.errors import AwsNotConfiguredError, AwsRequestError, ModeIsolationError
from app.services.ingestion import sync_cloudtrail, sync_guardduty
from app.services.posture import (
    get_cloudtrail_configuration_report,
    get_iam_report,
    get_s3_report,
)

router = APIRouter(prefix="/aws", tags=["aws"], dependencies=[Depends(current_user)])


def _as_page(items: list, total: int, limit: int, offset: int) -> dict:
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/status", response_model=AwsStatusOut)
def aws_status(db: Session = Depends(get_db)) -> AwsStatusOut:
    settings = get_settings()
    is_demo = settings.mode == "demo"
    accounts = (
        db.query(AwsAccount).filter(AwsAccount.mode == settings.mode).order_by(AwsAccount.id).all()
    )
    latest = accounts[-1] if accounts else None
    events_count = db.query(func.count(CloudEvent.id)).filter(CloudEvent.is_demo == is_demo).scalar() or 0
    findings_count = (
        db.query(func.count(GuardDutyFinding.id))
        .filter(GuardDutyFinding.is_demo == is_demo)
        .scalar()
        or 0
    )
    return AwsStatusOut(
        mode=settings.mode,
        aws_region=settings.aws_region,
        aws_configured=has_aws_configuration(settings),
        aws_account_id=latest.account_id if latest else None,
        demo_data_available=True,
        counts={
            "accounts": len(accounts),
            "cloudtrail_events": int(events_count),
            "guardduty_findings": int(findings_count),
        },
        last_cloudtrail_sync_at=latest.last_cloudtrail_sync_at if latest else None,
        last_guardduty_sync_at=latest.last_guardduty_sync_at if latest else None,
    )


@router.get("/accounts", response_model=list[AwsAccountOut])
def list_accounts(db: Session = Depends(get_db)) -> list[AwsAccount]:
    settings = get_settings()
    return (
        db.query(AwsAccount)
        .filter(AwsAccount.mode == settings.mode)
        .order_by(AwsAccount.id)
        .all()
    )


@router.get("/cloudtrail", response_model=Page[CloudEventOut])
def list_cloudtrail_events(
    db: Session = Depends(get_db),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    event_name: str | None = None,
    service: str | None = None,
    principal: str | None = None,
    source_ip: str | None = None,
    region: str | None = None,
    success: bool | None = None,
) -> dict:
    settings = get_settings()
    query = db.query(CloudEvent).filter(CloudEvent.is_demo == (settings.mode == "demo"))
    if event_name:
        query = query.filter(CloudEvent.event_name == event_name)
    if service:
        query = query.filter(CloudEvent.aws_service == service)
    if principal:
        query = query.filter(CloudEvent.principal_arn.ilike(f"%{principal}%"))
    if source_ip:
        query = query.filter(CloudEvent.source_ip == source_ip)
    if region:
        query = query.filter(CloudEvent.aws_region == region)
    if success is not None:
        query = query.filter(CloudEvent.success == success)

    total = query.count()
    events = (
        query.order_by(CloudEvent.event_time.desc(), CloudEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return _as_page(events, total, limit, offset)


@router.get("/guardduty", response_model=Page[GuardDutyFindingOut])
def list_guardduty_findings(
    db: Session = Depends(get_db),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    severity_label: str | None = None,
    status: str | None = None,
    finding_type: str | None = None,
) -> dict:
    settings = get_settings()
    query = db.query(GuardDutyFinding).filter(
        GuardDutyFinding.is_demo == (settings.mode == "demo")
    )
    if severity_label:
        query = query.filter(GuardDutyFinding.severity_label == severity_label)
    if status:
        query = query.filter(GuardDutyFinding.status == status.upper())
    if finding_type:
        query = query.filter(GuardDutyFinding.finding_type.ilike(f"%{finding_type}%"))

    total = query.count()
    findings = (
        query.order_by(GuardDutyFinding.severity.desc(), GuardDutyFinding.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return _as_page(findings, total, limit, offset)


@router.post("/cloudtrail/ingest", response_model=IngestOutcomeOut, dependencies=[Depends(require_roles("Admin"))])
def ingest_cloudtrail(actor: User = Depends(current_user),
    payload: IngestRequest | None = None,
    db: Session = Depends(get_db),
) -> IngestOutcomeOut:
    try:
        outcome = sync_cloudtrail(db, commit=False, days=payload.days if payload else None)
    except ModeIsolationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AwsNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AwsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    db.add(AuditLog(actor_id=actor.id, actor_username=actor.username, action="aws.cloudtrail_ingested",
                    details={"mode": get_settings().mode}, outcome="success"))
    db.commit()
    return IngestOutcomeOut(**outcome.__dict__)


@router.post("/guardduty/ingest", response_model=IngestOutcomeOut, dependencies=[Depends(require_roles("Admin"))])
def ingest_guardduty(actor: User = Depends(current_user), db: Session = Depends(get_db)) -> IngestOutcomeOut:
    try:
        outcome = sync_guardduty(db, commit=False)
    except ModeIsolationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except AwsNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AwsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    db.add(AuditLog(actor_id=actor.id, actor_username=actor.username, action="aws.guardduty_ingested",
                    details={"mode": get_settings().mode}, outcome="success"))
    db.commit()
    return IngestOutcomeOut(**outcome.__dict__)


def _posture_response(report_factory: Callable[[], PostureReportOut]) -> PostureReportOut:
    try:
        return report_factory()
    except AwsNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AwsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/iam", response_model=PostureReportOut)
def iam_posture_report() -> PostureReportOut:
    return _posture_response(get_iam_report)


@router.get("/s3", response_model=PostureReportOut)
def s3_posture_report() -> PostureReportOut:
    return _posture_response(get_s3_report)


@router.get("/cloudtrail/configuration", response_model=PostureReportOut)
def cloudtrail_configuration_report() -> PostureReportOut:
    return _posture_response(get_cloudtrail_configuration_report)
