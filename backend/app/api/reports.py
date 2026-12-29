from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user
from app.models.user import User
from app.schemas.reports import ReportCatalogOut
from app.services.errors import (
    ComplianceAssessmentNotFoundError,
    ReportNotFoundError,
    ReportValidationError,
)
from app.services.reports import catalog_payload, export_report

router = APIRouter(prefix="/reports", tags=["reports"], dependencies=[Depends(current_user)])


@router.get("", response_model=ReportCatalogOut)
def list_reports() -> ReportCatalogOut:
    return ReportCatalogOut.model_validate(catalog_payload())


@router.get("/{report_type}")
def download_report(
    report_type: str,
    db: Session = Depends(get_db),
    file_format: Annotated[str, Query(alias="format")] = "json",
    assessment_id: Annotated[int | None, Query(ge=1)] = None,
    actor: User = Depends(current_user),
    request: Request = None,
) -> Response:
    settings = get_settings()
    try:
        export = export_report(
            db,
            report_type=report_type,
            report_format=file_format,
            mode=settings.mode,
            assessment_id=assessment_id,
            actor_id=actor.id,
            actor_username=actor.username,
            source_ip=request.client.host if request and request.client else None,
        )
    except ReportNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ComplianceAssessmentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ReportValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return Response(
        content=export.content,
        media_type=export.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{export.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
