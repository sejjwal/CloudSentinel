"""Persist and index login throttle windows."""
from alembic import op
import app.models  # noqa: F401
from app.core.database import Base

revision = "0002_login_throttles"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    Base.metadata.create_all(bind=op.get_bind())


def downgrade():
    op.drop_table("login_throttles")
