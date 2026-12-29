"""Enforce case-insensitive username uniqueness without deleting existing users."""
from alembic import op
import sqlalchemy as sa

revision = "0003_case_insensitive_username"
down_revision = "0002_login_throttles"
branch_labels = None
depends_on = None


def _has_case_insensitive_unique_index(bind) -> bool:
    """Check the database catalog, including expression definitions."""
    dialect = bind.dialect.name
    if dialect == "sqlite":
        rows = bind.execute(sa.text(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'users'"
        )).all()
        for name, definition in rows:
            normalized = (definition or "").lower().replace('"', "").replace(" ", "")
            if "uniqueindex" in normalized and "lower(username)" in normalized:
                return True
            if name == "uq_users_username_lower":
                raise RuntimeError("Index uq_users_username_lower exists but is not a unique lower(username) expression index.")
        return False
    if dialect == "postgresql":
        definitions = bind.execute(sa.text(
            "SELECT indexname, indexdef FROM pg_indexes "
            "WHERE schemaname = current_schema() AND tablename = 'users'"
        )).all()
        for name, definition in definitions:
            normalized = definition.lower().replace('"', "").replace(" ", "")
            if "createuniqueindex" in normalized and "lower(" in normalized and "username" in normalized:
                return True
            if name == "uq_users_username_lower":
                raise RuntimeError("Index uq_users_username_lower exists but is not a unique lower(username) expression index.")
        return False
    indexes = sa.inspect(bind).get_indexes("users")
    for index in indexes:
        expressions = " ".join(index.get("expressions") or [])
        if index.get("unique") and "lower" in expressions.lower() and "username" in expressions.lower():
            return True
    return False


def upgrade():
    conflicts = op.get_bind().execute(sa.text(
        "SELECT lower(username), count(*) FROM users GROUP BY lower(username) HAVING count(*) > 1"
    )).all()
    if conflicts:
        names = ", ".join(str(row[0]) for row in conflicts[:10])
        raise RuntimeError(
            "Case-insensitive username conflicts prevent migration; no user records were changed. "
            f"Resolve these duplicate groups and retry: {names}"
        )
    if not _has_case_insensitive_unique_index(op.get_bind()):
        op.create_index("uq_users_username_lower", "users", [sa.text("lower(username)")], unique=True)


def downgrade():
    op.drop_index("uq_users_username_lower", table_name="users")
