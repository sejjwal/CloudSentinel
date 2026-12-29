"""Read-only CloudTrail configuration snapshot collector.

Only read APIs are used: describe_trails, get_trail_status and the S3
get_bucket_logging call for each trail bucket. Nothing is modified.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import ClientError

from app.aws.client import get_aws_client


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if value in (None, ""):
        return None
    return str(value)


def fetch_cloudtrail_config(
    *,
    client: Any | None = None,
    s3_client: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return a read-only snapshot of CloudTrail trails and trail bucket logging."""
    api = client or get_aws_client("cloudtrail")
    s3 = s3_client or get_aws_client("s3")
    generated_at = now or datetime.now(timezone.utc)

    trails: list[dict[str, Any]] = []
    for raw in api.describe_trails(includeShadowTrails=False).get("trailList", []):
        name = raw.get("Name")
        status = api.get_trail_status(Name=name) if name else {}
        bucket_name = raw.get("S3BucketName")
        bucket_exists = False
        bucket_logging = False
        if bucket_name:
            try:
                logging_response = s3.get_bucket_logging(Bucket=bucket_name)
                bucket_exists = True
                bucket_logging = bool(logging_response.get("LoggingEnabled"))
            except ClientError as exc:
                code = str((exc.response or {}).get("Error", {}).get("Code", "Unknown"))
                if code != "NoSuchBucket":
                    raise

        trails.append(
            {
                "name": name,
                "arn": raw.get("TrailARN"),
                "home_region": raw.get("HomeRegion"),
                "s3_bucket_name": bucket_name,
                "s3_key_prefix": raw.get("S3KeyPrefix"),
                "is_multi_region": bool(raw.get("IsMultiRegionTrail", False)),
                "include_global_service_events": bool(
                    raw.get("IncludeGlobalServiceEvents", False)
                ),
                "log_file_validation_enabled": bool(
                    raw.get("LogFileValidationEnabled", False)
                ),
                "is_logging": bool(status.get("IsLogging", False)),
                "kms_key_id": raw.get("KmsKeyId"),
                "cloudwatch_logs_log_group_arn": raw.get("CloudWatchLogsLogGroupArn"),
                "bucket_exists": bucket_exists,
                "bucket_server_access_logging": bucket_logging,
            }
        )

    return {
        "account_id": None,
        "region": getattr(getattr(api, "meta", None), "region_name", None),
        "generated_at": _iso(generated_at),
        "trails": trails,
    }
