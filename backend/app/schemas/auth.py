from datetime import datetime

from pydantic import SecretStr, field_validator, BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: str
    role: str
    is_active: bool


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class RoleUpdate(BaseModel):
    role: str = Field(pattern=r"^(Administrator|Security Analyst|Read-only Viewer)$")


class PasswordChange(BaseModel):
    password: SecretStr = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def strong(cls, value: SecretStr) -> SecretStr:
        password = value.get_secret_value()
        if not all(any(check(c) for c in password) for check in (
            str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum() and not c.isspace()
        )):
            raise ValueError("Use mixed case, a digit and a symbol.")
        return value


class NewUser(PasswordChange, RoleUpdate):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    email: str = Field(max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class Activation(BaseModel):
    is_active: bool = Field(strict=True)


class AuditLogOut(BaseModel):
    id: int
    occurred_at: datetime
    actor_id: int | None
    actor_username: str | None
    action: str
    entity_type: str | None
    entity_id: str | None
    details: dict | None
    source_ip: str | None
    outcome: str
