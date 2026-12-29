"""CloudTrail configuration checks. Read-only: findings are recommendations."""

from __future__ import annotations

from typing import Any

from app.posture.base import PostureAccumulator

CATEGORY = "cloudtrail"


def analyze_cloudtrail_config(snapshot: dict[str, Any]) -> PostureAccumulator:
    """Evaluate CloudTrail configuration checks against a read-only snapshot."""
    acc = PostureAccumulator()
    trails = snapshot.get("trails") or []
    account_id = str(snapshot.get("account_id") or "unknown-account")

    if not trails:
        acc.fail(
            check_id="CT-001",
            category=CATEGORY,
            title="No CloudTrail trail is configured",
            resource=account_id,
            resource_type="AWS account",
            severity="High",
            description=(
                "No CloudTrail trail is configured in the region. API activity is not recorded "
                "in a durable log."
            ),
            evidence={"trails_found": 0},
            remediation=(
                "Create a multi-region CloudTrail trail that logs management events to a "
                "dedicated, protected S3 bucket."
            ),
        )
        return acc

    for trail in trails:
        name = str(trail.get("name") or "unknown-trail")
        base = {
            "trail": name,
            "arn": trail.get("arn"),
            "home_region": trail.get("home_region"),
        }

        # CT-001: logging enabled.
        if bool(trail.get("is_logging")):
            acc.pass_check()
        else:
            acc.fail(
                check_id="CT-001",
                category=CATEGORY,
                title="CloudTrail trail logging is stopped",
                resource=name,
                resource_type="CloudTrail trail",
                severity="High",
                description=(
                    "This trail exists but logging is stopped. API activity is not recorded."
                ),
                evidence={**base, "is_logging": False},
                remediation=(
                    "Start logging for the trail. Investigate why logging was stopped and "
                    "review CloudTrail events for the StopLogging action."
                ),
            )

        # CT-002: multi-region trail.
        if bool(trail.get("is_multi_region")):
            acc.pass_check()
        else:
            acc.fail(
                check_id="CT-002",
                category=CATEGORY,
                title="CloudTrail trail is not multi-region",
                resource=name,
                resource_type="CloudTrail trail",
                severity="Medium",
                description=(
                    "This trail records events only in its home region. Activity in other "
                    "regions is not captured by this trail."
                ),
                evidence={**base, "is_multi_region": False},
                remediation=(
                    "Enable the multi-region option on the trail, or add equivalent trails in "
                    "every region in use."
                ),
            )

        # CT-003: log file validation.
        if bool(trail.get("log_file_validation_enabled")):
            acc.pass_check()
        else:
            acc.fail(
                check_id="CT-003",
                category=CATEGORY,
                title="CloudTrail log file validation is disabled",
                resource=name,
                resource_type="CloudTrail trail",
                severity="Medium",
                description=(
                    "Log file validation is disabled. You cannot verify whether delivered log "
                    "files were modified or deleted after delivery."
                ),
                evidence={**base, "log_file_validation_enabled": False},
                remediation=(
                    "Enable log file validation on the trail so CloudTrail creates digest "
                    "files for delivered logs."
                ),
            )

        # CT-004: server access logging on the trail S3 bucket.
        bucket_name = trail.get("s3_bucket_name")
        bucket_exists = bool(trail.get("bucket_exists"))
        bucket_logging = bool(trail.get("bucket_server_access_logging"))
        if bucket_name and bucket_exists and bucket_logging:
            acc.pass_check()
        else:
            if not bucket_name:
                reason = "The trail has no S3 bucket."
            elif not bucket_exists:
                reason = "The configured trail S3 bucket does not exist."
            else:
                reason = "The trail S3 bucket does not have server access logging enabled."
            acc.fail(
                check_id="CT-004",
                category=CATEGORY,
                title="CloudTrail S3 bucket does not have server access logging",
                resource=name,
                resource_type="CloudTrail trail",
                severity="Medium",
                description=reason,
                evidence={
                    **base,
                    "s3_bucket_name": bucket_name,
                    "bucket_exists": bucket_exists,
                    "bucket_server_access_logging": bucket_logging,
                },
                remediation=(
                    "Enable server access logging on the S3 bucket that receives CloudTrail "
                    "logs, and confirm that the bucket exists."
                ),
            )

    acc.findings.sort(key=lambda item: (item.check_id, item.resource, item.title))
    return acc
