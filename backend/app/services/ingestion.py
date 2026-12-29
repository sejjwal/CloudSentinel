"""Telemetry ingestion with normalisation, deduplication and mode isolation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.aws.cloudtrail import fetch_cloudtrail_events
from app.aws.cloudtrail_parser import EventParseError, parse_cloudtrail_record
from app.aws.guardduty import fetch_guardduty_findings
from app.aws.guardduty_parser import FindingParseError, parse_guardduty_finding
from app.aws.identity import get_caller_identity
from app.core.config import get_settings
from app.core.database import ensure_outer_transaction
from app.models.telemetry import AwsAccount, CloudEvent, GuardDutyFinding
from app.services.accounts import (
    DEMO_ACCOUNT_ALIAS,
    DEMO_ACCOUNT_ID,
    DEMO_REGION,
    ensure_account,
)
from app.services.demo import (
    DemoDataError,
    load_demo_cloudtrail_records,
    load_demo_guardduty_findings,
)
from app.services.errors import (
    AwsNotConfiguredError,
    AwsRequestError,
    ModeIsolationError,
    ServiceError,
)

MAX_REPORTED_ERRORS = 20


@dataclass
class IngestOutcome:
    total: int = 0
    ingested: int = 0
    updated: int = 0
    duplicates: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    data_source: str = "demo"

    def add_error(self, message: str) -> None:
        if len(self.errors) < MAX_REPORTED_ERRORS:
            self.errors.append(message)


def enforce_mode_isolation(is_demo: bool, mode: str | None = None) -> None:
    """Block any attempt to mix sample data and live telemetry."""
    current = mode or get_settings().mode
    if current == "demo" and not is_demo:
        raise ModeIsolationError("Live AWS telemetry cannot be ingested in demo mode.")
    if current == "live" and is_demo:
        raise ModeIsolationError("Demo sample data cannot be ingested in live mode.")


def _same_instant(left: datetime | None, right: datetime | None) -> bool:
    if left is None or right is None:
        return left is right
    left_utc = left.replace(tzinfo=timezone.utc) if left.tzinfo is None else left
    right_utc = right.replace(tzinfo=timezone.utc) if right.tzinfo is None else right
    return left_utc == right_utc


def ingest_cloudtrail_records(
    db: Session,
    records: list[Any],
    account: AwsAccount,
    *,
    is_demo: bool,
    mode: str | None = None,
    commit: bool = True,
) -> IngestOutcome:
    """Parse, normalise and store CloudTrail records. Duplicates are skipped."""
    enforce_mode_isolation(is_demo, mode)
    ensure_outer_transaction(db)
    outcome = IngestOutcome(total=len(records), data_source="demo" if is_demo else "live")

    for index, record in enumerate(records):
        try:
            parsed = parse_cloudtrail_record(record)
        except EventParseError as exc:
            outcome.skipped += 1
            outcome.add_error(f"record {index}: {exc}")
            continue

        try:
            with db.begin_nested():
                db.add(
                    CloudEvent(
                        account_id=account.id,
                        is_demo=is_demo,
                        **parsed.model_dump(exclude={"recipient_account_id"}),
                    )
                )
                db.flush()
            outcome.ingested += 1
        except IntegrityError:
            outcome.duplicates += 1

    if commit:
        db.commit()
    else:
        db.flush()
    return outcome


def ingest_guardduty_records(
    db: Session,
    findings: list[Any],
    account: AwsAccount,
    *,
    is_demo: bool,
    mode: str | None = None,
    commit: bool = True,
) -> IngestOutcome:
    """Parse, normalise and store GuardDuty findings.

    Existing findings are updated when status or severity changes; otherwise
    they count as duplicates. New findings are inserted once by finding_id.
    """
    enforce_mode_isolation(is_demo, mode)
    ensure_outer_transaction(db)
    outcome = IngestOutcome(total=len(findings), data_source="demo" if is_demo else "live")

    for index, raw in enumerate(findings):
        try:
            parsed = parse_guardduty_finding(raw)
        except FindingParseError as exc:
            outcome.skipped += 1
            outcome.add_error(f"finding {index}: {exc}")
            continue

        try:
            finding_account = account
            if parsed.aws_account_id and parsed.aws_account_id != account.account_id:
                finding_account = ensure_account(
                    db,
                    parsed.aws_account_id,
                    region=parsed.region or account.region,
                    mode="demo" if is_demo else "live",
                    is_demo=is_demo,
                )
        except (ModeIsolationError, ServiceError) as exc:
            outcome.skipped += 1
            outcome.add_error(f"finding {index}: {exc}")
            continue

        existing = (
            db.query(GuardDutyFinding)
            .filter_by(finding_id=parsed.finding_id)
            .one_or_none()
        )
        if existing is not None:
            if existing.is_demo != is_demo or existing.account_id != finding_account.id:
                raise ModeIsolationError("Finding belongs to a different account or mode.")
            changed = False
            for attr in ("status", "severity", "severity_label", "title", "description"):
                value = getattr(parsed, attr)
                if value != getattr(existing, attr):
                    setattr(existing, attr, value)
                    changed = True
            if not _same_instant(existing.last_seen_at, parsed.last_seen_at):
                existing.last_seen_at = parsed.last_seen_at
                changed = True
            if changed:
                outcome.updated += 1
            else:
                outcome.duplicates += 1
            continue

        try:
            with db.begin_nested():
                db.add(
                    GuardDutyFinding(
                        account_id=finding_account.id,
                        is_demo=is_demo,
                        **parsed.model_dump(exclude={"aws_account_id"}),
                    )
                )
                db.flush()
            outcome.ingested += 1
        except IntegrityError:
            outcome.duplicates += 1

    if commit:
        db.commit()
    else:
        db.flush()
    return outcome


def _aws_error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def sync_cloudtrail(db: Session, *, days: int | None = None, mode: str | None = None, commit: bool = True) -> IngestOutcome:
    """Ingest CloudTrail events from demo fixtures or live AWS, based on mode."""
    settings = get_settings()
    current_mode = mode or settings.mode

    if current_mode == "demo":
        try:
            records = load_demo_cloudtrail_records()
        except DemoDataError as exc:
            raise AwsRequestError(str(exc)) from exc
        account = ensure_account(
            db,
            DEMO_ACCOUNT_ID,
            region=DEMO_REGION,
            mode="demo",
            alias=DEMO_ACCOUNT_ALIAS,
            is_demo=True,
        )
        outcome = ingest_cloudtrail_records(
            db, records, account, commit=False, is_demo=True, mode="demo"
        )
    else:
        try:
            identity = get_caller_identity()
            records = fetch_cloudtrail_events(
                days=days if days is not None else settings.ingestion_window_days
            )
        except NoCredentialsError as exc:
            raise AwsNotConfiguredError(
                "AWS credentials are not configured for live mode."
            ) from exc
        except ClientError as exc:
            raise AwsRequestError(
                f"AWS CloudTrail request failed ({_aws_error_code(exc)})."
            ) from exc
        except BotoCoreError as exc:
            raise AwsRequestError("AWS CloudTrail request failed.") from exc
        account_id = str(identity.get("Account") or "")
        account = ensure_account(
            db, account_id, region=settings.aws_region, mode="live", is_demo=False
        )
        outcome = ingest_cloudtrail_records(
            db, records, account, commit=False, is_demo=False, mode="live"
        )

    account.last_cloudtrail_sync_at = datetime.now(timezone.utc)
    if commit:
        db.commit()
    else:
        db.flush()
    return outcome


def sync_guardduty(db: Session, *, mode: str | None = None, commit: bool = True) -> IngestOutcome:
    """Ingest GuardDuty findings from demo fixtures or live AWS, based on mode."""
    settings = get_settings()
    current_mode = mode or settings.mode

    if current_mode == "demo":
        try:
            findings = load_demo_guardduty_findings()
        except DemoDataError as exc:
            raise AwsRequestError(str(exc)) from exc
        account = ensure_account(
            db,
            DEMO_ACCOUNT_ID,
            region=DEMO_REGION,
            mode="demo",
            alias=DEMO_ACCOUNT_ALIAS,
            is_demo=True,
        )
        outcome = ingest_guardduty_records(
            db, findings, account, commit=False, is_demo=True, mode="demo"
        )
    else:
        try:
            identity = get_caller_identity()
            findings = fetch_guardduty_findings()
        except NoCredentialsError as exc:
            raise AwsNotConfiguredError(
                "AWS credentials are not configured for live mode."
            ) from exc
        except ClientError as exc:
            raise AwsRequestError(
                f"AWS GuardDuty request failed ({_aws_error_code(exc)})."
            ) from exc
        except BotoCoreError as exc:
            raise AwsRequestError("AWS GuardDuty request failed.") from exc
        account_id = str(identity.get("Account") or "")
        account = ensure_account(
            db, account_id, region=settings.aws_region, mode="live", is_demo=False
        )
        outcome = ingest_guardduty_records(
            db, findings, account, commit=False, is_demo=False, mode="live"
        )

    account.last_guardduty_sync_at = datetime.now(timezone.utc)
    if commit:
        db.commit()
    else:
        db.flush()
    return outcome
