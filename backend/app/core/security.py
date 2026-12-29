from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.user import User

password_hash = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return password_hash.verify(password, hashed)
    except Exception:
        return False


def issue_token(user: User) -> tuple[str, int]:
    settings = get_settings()
    if settings.jwt_secret is None:
        raise HTTPException(status_code=503, detail="Authentication is not configured.")
    expires = timedelta(minutes=settings.jwt_access_token_minutes)
    token = jwt.encode(
        {"sub": str(user.id), "ver": user.token_version,
         "iat": datetime.now(timezone.utc), "exp": datetime.now(timezone.utc) + expires},
        settings.jwt_secret.get_secret_value(), algorithm="HS256",
    )
    return token, int(expires.total_seconds())


def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    settings = get_settings()
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or settings.jwt_secret is None:
        raise unauthorized
    try:
        payload = jwt.decode(credentials.credentials, settings.jwt_secret.get_secret_value(), algorithms=["HS256"], options={"require": ["exp", "iat", "sub", "ver"]})
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise unauthorized from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active or payload.get("ver") != user.token_version:
        raise unauthorized
    return user


def require_roles(*roles: str):
    def check(user: User = Depends(current_user)) -> User:
        role_aliases = {"Admin": "Administrator", "Analyst": "Security Analyst", "Viewer": "Read-only Viewer"}
        if user.role not in {role_aliases.get(role, role) for role in roles}:
            raise HTTPException(status_code=403, detail="Insufficient role.")
        return user
    return check
