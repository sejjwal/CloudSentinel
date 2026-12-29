"""Read-only configuration posture reports for IAM, S3 and CloudTrail.

Demo mode analyzes synthetic fixtures only. Live mode calls read-only AWS APIs
only. The two sources are never mixed.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Literal

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from app.aws.cloudtrail_config import fetch_cloudtrail_config
from app.aws.iam import fetch_iam_snapshot
from app.aws.identity import get_caller_identity
from app.aws.s3 import fetch_s3_snapshot
from app.core.config import get_settings
from app.posture.base import PostureAccumulator, parse_datetime
from app.posture.cloudtrail import analyze_cloudtrail_config
from app.posture.iam import analyze_iam
from app.posture.s3 import analyze_s3
from app.schemas.posture import PostureCategory, PostureReportOut, PostureSummaryOut
from app.services.demo import (
    DemoDataError,
    load_demo_cloudtrail_config_snapshot,
    load_demo_iam_snapshot,
    load_demo_s3_snapshot,
)
from app.services.errors import AwsNotConfiguredError, AwsRequestError


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _error_code(exc: ClientError) -> str:
    return str((exc.response or {}).get("Error", {}).get("Code", "Unknown"))


def _build_report(
    *,
    category: PostureCategory,
    mode: Literal["demo", "live"],
    snapshot: dict[str, Any],
    outcome: PostureAccumulator,
    generated_at: datetime,
) -> PostureReportOut:
    return PostureReportOut(
        category=category,
        mode=mode,
        is_demo=mode == "demo",
        account_id=snapshot.get("account_id"),
        region=snapshot.get("region"),
        generated_at=generated_at,
        summary=PostureSummaryOut(
            checks_evaluated=outcome.evaluated,
            checks_passed=outcome.passed,
            checks_failed=len(outcome.findings),
            by_severity=outcome.by_severity(),
        ),
        findings=outcome.findings,
    )


def _demo_snapshot(loader: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return loader()
    except DemoDataError as exc:
        raise AwsRequestError(str(exc)) from exc


def _live_snapshot(fetch: Callable[[], dict[str, Any]], label: str) -> dict[str, Any]:
    try:
        snapshot = fetch()
        identity = get_caller_identity()
    except NoCredentialsError as exc:
        raise AwsNotConfiguredError(
            "AWS credentials are not configured for live mode."
        ) from exc
    except ClientError as exc:
        raise AwsRequestError(f"AWS {label} request failed ({_error_code(exc)}).") from exc
    except BotoCoreError as exc:
        raise AwsRequestError(f"AWS {label} request failed.") from exc
    account_id = str(identity.get("Account") or "").strip()
    snapshot["account_id"] = account_id or None
    return snapshot


def get_iam_report(*, mode: Literal["demo", "live"] | None = None) -> PostureReportOut:
    current = mode or get_settings().mode
    if current == "demo":
        snapshot = _demo_snapshot(load_demo_iam_snapshot)
    else:
        snapshot = _live_snapshot(fetch_iam_snapshot, "IAM")
    generated_at = parse_datetime(snapshot.get("generated_at")) or _utcnow()
    outcome = analyze_iam(snapshot, now=generated_at)
    return _build_report(
        category="iam",
        mode=current,
        snapshot=snapshot,
        outcome=outcome,
        generated_at=generated_at,
    )


def get_s3_report(*, mode: Literal["demo", "live"] | None = None) -> PostureReportOut:
    current = mode or get_settings().mode
    if current == "demo":
        snapshot = _demo_snapshot(load_demo_s3_snapshot)
    else:
        snapshot = _live_snapshot(fetch_s3_snapshot, "S3")
    generated_at = parse_datetime(snapshot.get("generated_at")) or _utcnow()
    outcome = analyze_s3(snapshot, now=generated_at)
    return _build_report(
        category="s3",
        mode=current,
        snapshot=snapshot,
        outcome=outcome,
        generated_at=generated_at,
    )


def get_cloudtrail_configuration_report(
    *, mode: Literal["demo", "live"] | None = None
) -> PostureReportOut:
    current = mode or get_settings().mode
    if current == "demo":
        snapshot = _demo_snapshot(load_demo_cloudtrail_config_snapshot)
    else:
        snapshot = _live_snapshot(fetch_cloudtrail_config, "CloudTrail")
    generated_at = parse_datetime(snapshot.get("generated_at")) or _utcnow()
    outcome = analyze_cloudtrail_config(snapshot)
    return _build_report(
        category="cloudtrail",
        mode=current,
        snapshot=snapshot,
        outcome=outcome,
        generated_at=generated_at,
    )
