from fastapi import APIRouter, Response

from app.core.config import get_settings
from app.core.database import check_database

router = APIRouter(tags=["health"])


@router.get("/health")
def health(response: Response) -> dict[str, str]:
    settings = get_settings()
    db_ok = check_database()
    if not db_ok:
        response.status_code = 503
    return {
        "status": "ok" if db_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "mode": settings.mode,
        "database": "ok" if db_ok else "unavailable",
    }
