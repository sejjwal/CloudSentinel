import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.alerts import router as alerts_router
from app.api.auth import router as auth_router
from app.api.aws import router as aws_router
from app.api.compliance import router as compliance_router
from app.api.detections import router as detections_router
from app.api.health import router as health_router
from app.api.incidents import router as incidents_router
from app.api.reports import router as reports_router
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.database.init_db import init_db
from app.detections.engine import seed_rules

settings = get_settings()
logging.basicConfig(level=settings.log_level.upper())
logger = logging.getLogger("cloudsentinel")


@asynccontextmanager
async def lifespan(_: FastAPI):
    logger.info("CloudSentinel starting in %s mode", settings.mode)
    init_db()
    with SessionLocal() as db:
        seed_rules(db)
    yield
    logger.info("CloudSentinel stopping")


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Cloud security monitoring and threat detection API. Read-only AWS integration. "
            "Demo data is synthetic and never mixed with live telemetry."
        ),
        lifespan=lifespan,
    )
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request, exc):
        # Never reflect passwords or raw request bodies in validation errors.
        return JSONResponse(status_code=422, content={"detail": [
            {"loc": e["loc"], "type": e["type"], "msg": e["msg"]} for e in exc.errors()
        ]})

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(health_router, prefix=settings.api_prefix)
    app.include_router(auth_router, prefix=settings.api_prefix)
    app.include_router(aws_router, prefix=settings.api_prefix)
    app.include_router(detections_router, prefix=settings.api_prefix)
    app.include_router(alerts_router, prefix=settings.api_prefix)
    app.include_router(incidents_router, prefix=settings.api_prefix)
    app.include_router(compliance_router, prefix=settings.api_prefix)
    app.include_router(reports_router, prefix=settings.api_prefix)
    return app


app = create_app()
