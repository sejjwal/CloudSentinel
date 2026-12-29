from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing import Annotated


class Settings(BaseSettings):
    """Application configuration loaded from environment variables.

    Application variables use the CLOUDSENTINEL_ prefix. AWS variables use the
    standard AWS names so boto3 and the application read the same values.
    Secrets are never given defaults.
    """

    model_config = SettingsConfigDict(
        env_prefix="CLOUDSENTINEL_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CloudSentinel"
    app_version: str = "0.8.0"
    mode: Literal["demo", "live"] = "demo"
    log_level: str = "INFO"
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./cloudsentinel.db"
    auto_create_tables: bool = True
    jwt_secret: SecretStr | None = None
    jwt_access_token_minutes: int = Field(default=30, ge=5, le=1440)
    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3001",
        "http://127.0.0.1:3001",
    ]

    # AWS (read-only). Keys stay in SecretStr so they never appear in logs or repr.
    aws_region: str = Field(
        default="us-east-1",
        validation_alias=AliasChoices("AWS_REGION", "CLOUDSENTINEL_AWS_REGION"),
    )
    aws_access_key_id: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices("AWS_ACCESS_KEY_ID", "CLOUDSENTINEL_AWS_ACCESS_KEY_ID"),
    )
    aws_secret_access_key: SecretStr | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "AWS_SECRET_ACCESS_KEY", "CLOUDSENTINEL_AWS_SECRET_ACCESS_KEY"
        ),
    )
    aws_session_token: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("AWS_SESSION_TOKEN", "CLOUDSENTINEL_AWS_SESSION_TOKEN")
    )
    aws_role_arn: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AWS_ROLE_ARN", "CLOUDSENTINEL_AWS_ROLE_ARN"),
    )
    cloudtrail_max_events: int = 500
    guardduty_max_findings: int = 200
    ingestion_window_days: int = 7

    # Detection thresholds (configurable per deployment).
    detection_auth_failure_threshold: int = 5
    detection_auth_failure_window_minutes: int = 10
    detection_unusual_min_principal_events: int = 3
    detection_unusual_max_ip_occurrences: int = 1
    detection_new_user_grant_window_minutes: int = 15

    @field_validator("cors_origins", mode="before")
    @classmethod
    def split_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            value = [item.strip() for item in value.split(",") if item.strip()]
        if not isinstance(value, list):
            raise ValueError("CORS origins must be a list or comma-separated string.")
        for origin in value:
            parsed = urlsplit(origin)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
                raise ValueError(f"Invalid CORS origin: {origin!r}.")
        return value

    @field_validator("jwt_secret")
    @classmethod
    def validate_jwt_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value()) < 32:
            raise ValueError("JWT secret must contain at least 32 characters.")
        return value

    @model_validator(mode="after")
    def validate_live_settings(self) -> "Settings":
        if self.jwt_secret is None:
            raise ValueError("CLOUDSENTINEL_JWT_SECRET is required.")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
