"""S3 bucket configuration checks. Read-only: findings are recommendations."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.posture.base import (
    PostureAccumulator,
    is_public_principal,
    policy_statements,
)

CATEGORY = "s3"

PUBLIC_GRANTEE_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

PUBLIC_ACCESS_BLOCK_FIELDS = (
    ("block_public_acls", "Block public ACLs"),
    ("ignore_public_acls", "Ignore public ACLs"),
    ("block_public_policy", "Block public bucket policies"),
    ("restrict_public_buckets", "Restrict public bucket access"),
)


def _public_policy_statements(policy: Any) -> list[dict[str, Any]]:
    """Return Allow statements that grant access to any principal without conditions."""
    public: list[dict[str, Any]] = []
    for statement in policy_statements(policy):
        if statement.get("Effect") != "Allow":
            continue
        if statement.get("Condition"):
            continue
        if is_public_principal(statement.get("Principal")):
            public.append(
                {
                    "action": statement.get("Action"),
                    "resource": statement.get("Resource"),
                }
            )
    return public


def analyze_s3(snapshot: dict[str, Any], *, now: datetime | None = None) -> PostureAccumulator:
    """Evaluate S3 checks against a read-only configuration snapshot."""
    del now  # S3 checks do not depend on credential age.
    acc = PostureAccumulator()

    for bucket in snapshot.get("buckets") or []:
        name = str(bucket.get("name") or "unknown-bucket")
        base = {
            "bucket": name,
            "region": bucket.get("region"),
        }

        # S3-001: public access block.
        block = bucket.get("public_access_block")
        missing: list[str] = []
        if not isinstance(block, dict):
            missing = [label for _, label in PUBLIC_ACCESS_BLOCK_FIELDS]
        else:
            missing = [
                label for field, label in PUBLIC_ACCESS_BLOCK_FIELDS if not bool(block.get(field))
            ]
        if missing:
            acc.fail(
                check_id="S3-001",
                category=CATEGORY,
                title="S3 Block Public Access is not fully enabled",
                resource=name,
                resource_type="S3 bucket",
                severity="High",
                description=(
                    "One or more S3 Block Public Access settings are disabled for this bucket. "
                    "Public access can be granted by accident."
                ),
                evidence={
                    **base,
                    "public_access_block": block,
                    "disabled_settings": missing,
                },
                remediation=(
                    "Enable all four Block Public Access settings on the bucket, or at the "
                    "account level, unless public access is explicitly required and reviewed."
                ),
            )
        else:
            acc.pass_check()

        # S3-002: public ACL grants.
        public_grants = [
            grant
            for grant in (bucket.get("acl_grants") or [])
            if str(grant.get("uri") or "") in PUBLIC_GRANTEE_URIS
        ]
        if public_grants:
            acc.fail(
                check_id="S3-002",
                category=CATEGORY,
                title="Bucket ACL grants access to public groups",
                resource=name,
                resource_type="S3 bucket",
                severity="High",
                description=(
                    "The bucket ACL grants permissions to AllUsers or AuthenticatedUsers, "
                    "which exposes the bucket to principals outside the account."
                ),
                evidence={**base, "public_grants": public_grants},
                remediation=(
                    "Remove public ACL grants and use bucket policies with explicit principals "
                    "for any required cross-account access."
                ),
            )
        else:
            acc.pass_check()

        # S3-003: bucket policy allows public access.
        public_statements = _public_policy_statements(bucket.get("policy"))
        if public_statements:
            acc.fail(
                check_id="S3-003",
                category=CATEGORY,
                title="Bucket policy allows public access",
                resource=name,
                resource_type="S3 bucket",
                severity="Critical",
                description=(
                    "The bucket policy has an Allow statement for Principal '*' without "
                    "conditions. Data in the bucket may be accessible to anyone."
                ),
                evidence={**base, "public_statements": public_statements},
                remediation=(
                    "Restrict the bucket policy to specific principals and add conditions "
                    "such as aws:PrincipalArn or aws:SourceVpce. Remove public access unless it "
                    "is explicitly required and approved."
                ),
            )
        else:
            acc.pass_check()

        # S3-004: default encryption.
        encryption = bucket.get("encryption")
        rules = encryption.get("rules") if isinstance(encryption, dict) else None
        algorithms = [
            str(rule.get("algorithm"))
            for rule in (rules or [])
            if isinstance(rule, dict) and rule.get("algorithm")
        ]
        if algorithms:
            acc.pass_check()
        else:
            acc.fail(
                check_id="S3-004",
                category=CATEGORY,
                title="Bucket does not have default encryption enabled",
                resource=name,
                resource_type="S3 bucket",
                severity="Medium",
                description=(
                    "The bucket has no default server-side encryption configuration. New "
                    "objects are not encrypted unless each upload specifies encryption."
                ),
                evidence={**base, "encryption": encryption},
                remediation=(
                    "Enable default server-side encryption with SSE-S3 or SSE-KMS in the S3 "
                    "bucket properties."
                ),
            )

        # S3-005: versioning.
        versioning = bucket.get("versioning")
        if str(versioning or "") == "Enabled":
            acc.pass_check()
        else:
            acc.fail(
                check_id="S3-005",
                category=CATEGORY,
                title="Bucket versioning is not enabled",
                resource=name,
                resource_type="S3 bucket",
                severity="Low",
                description=(
                    "Versioning is not enabled. Overwritten or deleted objects cannot be "
                    "recovered from previous versions."
                ),
                evidence={**base, "versioning": versioning},
                remediation=(
                    "Enable bucket versioning. Add lifecycle rules to manage noncurrent "
                    "versions and cost."
                ),
            )

        # S3-006: server access logging.
        logging_config = bucket.get("logging")
        if isinstance(logging_config, dict) and logging_config.get("target_bucket"):
            acc.pass_check()
        else:
            acc.fail(
                check_id="S3-006",
                category=CATEGORY,
                title="Bucket server access logging is not enabled",
                resource=name,
                resource_type="S3 bucket",
                severity="Medium",
                description=(
                    "Server access logging is not enabled for this bucket. Requests to the "
                    "bucket are not recorded in a log bucket."
                ),
                evidence={**base, "logging": logging_config},
                remediation=(
                    "Enable server access logging to a dedicated log bucket with restricted "
                    "access."
                ),
            )

    acc.findings.sort(key=lambda item: (item.check_id, item.resource, item.title))
    return acc
