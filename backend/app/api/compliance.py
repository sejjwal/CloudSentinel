from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, require_roles
from app.models.user import User
from app.schemas.common import Page
from app.schemas.compliance import (
    ComplianceAssessmentCreate,
    ComplianceAssessmentDetailOut,
    ComplianceAssessmentOut,
    ComplianceCatalogOut,
)
from app.services.compliance import (
    catalog_payload,
    get_assessment,
    list_assessments,
    run_assessment,
)
from app.services.errors import (
    AwsNotConfiguredError,
    AwsRequestError,
    ComplianceAssessmentNotFoundError,
    ComplianceValidationError,
)

router = APIRouter(prefix="/compliance", tags=["compliance"], dependencies=[Depends(current_user)])


@router.get("/frameworks", response_model=ComplianceCatalogOut)
def compliance_frameworks() -> ComplianceCatalogOut:
    return ComplianceCatalogOut.model_validate(catalog_payload())


@router.post("/assessments", response_model=ComplianceAssessmentDetailOut, status_code=201, dependencies=[Depends(require_roles("Admin", "Analyst"))])
def create_assessment(
    payload: ComplianceAssessmentCreate | None = None,
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Admin", "Analyst")),
    http_request: Request = None,
) -> object:
    settings = get_settings()
    request = payload or ComplianceAssessmentCreate()
    try:
        return run_assessment(
            db,
            mode=settings.mode,
            scope=request.scope,
            frameworks=request.frameworks,
            actor_id=actor.id,
            actor_username=actor.username,
            source_ip=http_request.client.host if http_request and http_request.client else None,
        )
    except ComplianceValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except AwsNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AwsRequestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/assessments", response_model=Page[ComplianceAssessmentOut])
def list_assessments_endpoint(
    db: Session = Depends(get_db),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict:
    settings = get_settings()
    items, total = list_assessments(
        db, mode=settings.mode, limit=limit, offset=offset
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/assessments/{assessment_id}", response_model=ComplianceAssessmentDetailOut)
def get_assessment_detail(
    assessment_id: int, db: Session = Depends(get_db)
) -> object:
    settings = get_settings()
    try:
        return get_assessment(db, assessment_id, mode=settings.mode)
    except ComplianceAssessmentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
