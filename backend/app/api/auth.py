from datetime import datetime, timedelta, timezone
import hashlib
import hmac

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from app.schemas.auth import Activation, NewUser, PasswordChange
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import current_user, hash_password, issue_token, require_roles, verify_password
from app.models.audit import AuditLog
from app.models.user import User
from app.models.login_throttle import LoginThrottle
from app.schemas.auth import AuditLogOut, LoginRequest, RoleUpdate, TokenOut, UserOut


def _record_attempt(db: Session, key: str, now: datetime) -> int:
    """Atomically count attempts across processes on SQLite and PostgreSQL."""
    dialect = db.bind.dialect.name
    insert = sqlite_insert if dialect == "sqlite" else pg_insert if dialect == "postgresql" else None
    if insert is None:
        raise RuntimeError(f"Login throttling does not support {dialect}.")
    statement = insert(LoginThrottle).values(key_hash=key, window_started_at=now, attempts=1)
    expired = LoginThrottle.window_started_at <= now - timedelta(seconds=900)
    statement = statement.on_conflict_do_update(
        index_elements=[LoginThrottle.key_hash],
        set_={
            "window_started_at": case((expired, now), else_=LoginThrottle.window_started_at),
            "attempts": case((expired, 1), else_=LoginThrottle.attempts + 1),
        },
    )
    db.execute(statement)
    db.flush()
    return db.execute(select(LoginThrottle.attempts).where(LoginThrottle.key_hash == key)).scalar_one()

router = APIRouter(prefix="/auth", tags=["authentication"])
_DUMMY_PASSWORD_HASH = hash_password("CloudSentinel-invalid-login-sentinel!")


@router.post("/login", response_model=TokenOut)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    now = datetime.now(timezone.utc)
    ip = request.client.host if request.client else "unknown"
    settings = get_settings()
    secret = settings.jwt_secret.get_secret_value().encode()
    ip_key = hmac.new(secret, ip.encode(), hashlib.sha256).hexdigest()
    db.query(LoginThrottle).filter(LoginThrottle.window_started_at < now - timedelta(days=1)).delete(synchronize_session=False)
    attempts = _record_attempt(db, ip_key, now)
    if attempts > 30:
        db.commit()
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.", headers={"Retry-After": "900"})
    user = db.query(User).filter(func.lower(User.username) == payload.username.strip().lower()).first()
    password_ok = verify_password(payload.password, user.hashed_password if user else _DUMMY_PASSWORD_HASH)
    if user is None or not user.is_active or not password_ok:
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid username or password.", headers={"WWW-Authenticate": "Bearer"})
    user.last_login_at = datetime.now(timezone.utc)
    token, expires = issue_token(user)
    db.add(AuditLog(actor_id=user.id, actor_username=user.username, action="auth.login", outcome="success"))
    db.commit()
    return TokenOut(access_token=token, expires_in=expires)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)) -> User:
    return user


@router.post("/logout", status_code=204)
def logout(user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    user.token_version = User.token_version + 1
    db.add(AuditLog(actor_id=user.id, actor_username=user.username, action="auth.logout", outcome="success"))
    db.commit()


@router.get("/users", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(require_roles("Admin"))) -> list[User]:
    return db.query(User).order_by(User.id).all()


def locked_user(db, user_id, actor):
    # Serialize administrative changes before counting active administrators.
    if db.bind.dialect.name == "sqlite":
        db.query(User).filter(User.id == actor.id).update({User.role: User.role}, synchronize_session=False)
    else:
        db.execute(select(User.id).order_by(User.id).with_for_update()).all()
    original_version = actor.token_version
    db.refresh(actor)
    if original_version != actor.token_version or not actor.is_active or actor.role != "Administrator":
        raise HTTPException(403, "Insufficient role.")
    user = db.get(User, user_id, populate_existing=True)
    if user is None:
        raise HTTPException(404, "User not found.")
    return user


def save_account(db, actor, user, action):
    db.add(AuditLog(actor_id=actor.id, actor_username=actor.username, action=action,
                    entity_type="user", entity_id=str(user.id), outcome="success",
                    details={"role": user.role, "active": user.is_active}))
    db.commit()
    db.refresh(user)
    return user


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: NewUser, db: Session = Depends(get_db), actor: User = Depends(require_roles("Admin"))):
    user = User(username=payload.username.lower(), email=payload.email.lower(), role=payload.role,
                hashed_password=hash_password(payload.password.get_secret_value()))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Username or email already exists.") from None
    return save_account(db, actor, user, "user.created")


@router.patch("/users/{user_id}/active", response_model=UserOut)
def activate(user_id: int, payload: Activation, db: Session = Depends(get_db), actor: User = Depends(require_roles("Admin"))):
    user = locked_user(db, user_id, actor)
    if not payload.is_active and user.is_active and user.role == "Administrator":
        if db.query(User).filter_by(role="Administrator", is_active=True).count() <= 1:
            raise HTTPException(409, "Cannot disable the last active administrator.")
    user.is_active = payload.is_active
    user.token_version = User.token_version + 1
    return save_account(db, actor, user, "user.activation_changed")


@router.patch("/users/{user_id}/password", response_model=UserOut)
def reset_password(user_id: int, payload: PasswordChange, db: Session = Depends(get_db), actor: User = Depends(require_roles("Admin"))):
    user = locked_user(db, user_id, actor)
    user.hashed_password = hash_password(payload.password.get_secret_value())
    user.token_version = User.token_version + 1
    return save_account(db, actor, user, "user.password_reset")


@router.patch("/users/{user_id}/role", response_model=UserOut)
def set_role(user_id: int, payload: RoleUpdate, db: Session = Depends(get_db), actor: User = Depends(require_roles("Admin"))) -> User:
    user = locked_user(db, user_id, actor)
    if user.is_active and user.role == "Administrator" and payload.role != "Administrator":
        admins = db.query(func.count(User.id)).filter(User.role == "Administrator", User.is_active.is_(True)).scalar() or 0
        if admins <= 1:
            raise HTTPException(status_code=409, detail="The last active administrator cannot be demoted.")
    user.role = payload.role
    user.token_version = User.token_version + 1
    db.add(AuditLog(actor_id=actor.id, actor_username=actor.username, action="user.role_updated", entity_type="user", entity_id=str(user.id), details={"role": user.role}, outcome="success"))
    db.commit()
    db.refresh(user)
    return user


@router.get("/audit", response_model=list[AuditLogOut])
def audit_logs(db: Session = Depends(get_db), _: User = Depends(require_roles("Admin"))) -> list[AuditLog]:
    return db.query(AuditLog).order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc()).limit(500).all()
