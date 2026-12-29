"""Create the initial CloudSentinel schema and add auth/audit fields."""
from alembic import op
from sqlalchemy import Column, Integer, String, inspect

import app.models  # noqa: F401
from app.core.database import Base

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    inspector = inspect(bind)
    user_columns = {column["name"] for column in inspector.get_columns("users")}
    if "token_version" not in user_columns:
        op.add_column("users", Column("token_version", Integer(), nullable=False, server_default="0"))
    audit_columns = {column["name"] for column in inspector.get_columns("audit_logs")}
    if "outcome" not in audit_columns:
        op.add_column("audit_logs", Column("outcome", String(32), nullable=False, server_default="success"))


def downgrade():
    op.drop_column("audit_logs", "outcome")
    op.drop_column("users", "token_version")
