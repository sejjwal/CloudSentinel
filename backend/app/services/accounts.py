"""AWS account registry helpers."""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from app.models.telemetry import AwsAccount
from app.services.errors import ModeIsolationError, ServiceError

ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")
DEMO_ACCOUNT_ID = "111122223333"
DEMO_ACCOUNT_ALIAS = "CloudSentinel Demo Account (synthetic)"
DEMO_REGION = "us-east-1"


def ensure_account(
    db: Session,
    account_id: str,
    *,
    region: str,
    mode: str,
    alias: str | None = None,
    is_demo: bool = False,
) -> AwsAccount:
    """Return the account row, creating it when needed.

    An account number cannot switch between demo and live mode. This prevents
    sample data from being attached to a real account record.
    """
    if not account_id or not ACCOUNT_ID_PATTERN.fullmatch(account_id):
        raise ServiceError("Invalid AWS account ID. Expected 12 digits.")
    if mode not in {"demo", "live"}:
        raise ServiceError("mode must be 'demo' or 'live'.")

    existing = db.query(AwsAccount).filter_by(account_id=account_id).one_or_none()
    if existing is not None:
        if existing.is_demo != is_demo:
            raise ModeIsolationError(
                "This AWS account is registered in a different operating mode."
            )
        return existing

    account = AwsAccount(
        account_id=account_id,
        alias=alias,
        region=region,
        mode=mode,
        is_demo=is_demo,
    )
    db.add(account)
    db.flush()
    return account
