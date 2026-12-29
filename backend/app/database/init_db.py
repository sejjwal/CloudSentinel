from app.core.database import Base, engine
from app.core.config import get_settings


def init_db() -> None:
    """Create missing tables. Safe to call on every startup.

    This does not modify existing tables. Schema changes use the migration
    procedure documented for each phase.
    """
    import app.models  # noqa: F401  (register all models on Base.metadata)

    settings = get_settings()
    if settings.auto_create_tables and settings.mode == "demo":
        Base.metadata.create_all(bind=engine)
