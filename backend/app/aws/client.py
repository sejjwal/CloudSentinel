"""Boto3 session factory. All collectors use read-only API calls."""

from __future__ import annotations

import os

import boto3

from app.core.config import Settings, get_settings


class AwsConfigurationError(RuntimeError):
    """Raised when live AWS access is requested without usable configuration."""


def has_aws_configuration(settings: Settings | None = None) -> bool:
    """Best-effort check for live AWS configuration.

    boto3 can also use instance profiles or SSO caches, which cannot be
    detected here, so a False result is advisory.
    """
    config = settings or get_settings()
    if config.aws_role_arn:
        return True
    if (
        config.aws_access_key_id
        and config.aws_secret_access_key
        and config.aws_access_key_id.get_secret_value().strip()
        and config.aws_secret_access_key.get_secret_value().strip()
    ):
        return True
    if os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"):
        return True
    return bool(os.getenv("AWS_PROFILE") or os.getenv("AWS_WEB_IDENTITY_TOKEN_FILE"))


def get_boto3_session(settings: Settings | None = None) -> boto3.Session:
    """Build a session from settings, an assumed read-only role, or the default chain."""
    config = settings or get_settings()
    base_kwargs: dict[str, str] = {"region_name": config.aws_region}
    if (
        config.aws_access_key_id
        and config.aws_secret_access_key
        and config.aws_access_key_id.get_secret_value().strip()
        and config.aws_secret_access_key.get_secret_value().strip()
    ):
        base_kwargs["aws_access_key_id"] = config.aws_access_key_id.get_secret_value()
        base_kwargs["aws_secret_access_key"] = config.aws_secret_access_key.get_secret_value()
        if config.aws_session_token and config.aws_session_token.get_secret_value().strip():
            base_kwargs["aws_session_token"] = config.aws_session_token.get_secret_value()

    if config.aws_role_arn:
        base_session = boto3.Session(**base_kwargs)
        response = base_session.client("sts").assume_role(
            RoleArn=config.aws_role_arn,
            RoleSessionName="CloudSentinelReadOnly",
            DurationSeconds=900,
        )
        credentials = response["Credentials"]
        return boto3.Session(
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
            region_name=config.aws_region,
        )

    return boto3.Session(**base_kwargs)


def get_aws_client(service_name: str, settings: Settings | None = None):
    return get_boto3_session(settings).client(service_name)
