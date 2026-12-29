"""Read-only S3 bucket configuration snapshot collector.

Only read APIs are used: list_buckets, get_bucket_location,
get_public_access_block, get_bucket_policy, get_bucket_acl,
get_bucket_encryption, get_bucket_versioning and get_bucket_logging.
Nothing in S3 is modified.
"""

from __future__ import annotations

import json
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


def _optional(
    call: Any,
    *,
    codes: set[str],
    key: str,
    **kwargs: Any,
) -> Any:
    """Call a read API and return None when the resource has no such configuration."""
    try:
        return call(**kwargs).get(key)
    except ClientError as exc:
        code = str((exc.response or {}).get("Error", {}).get("Code", "Unknown"))
        if code in codes:
            return None
        raise


def fetch_s3_snapshot(
    *, client: Any | None = None, now: datetime | None = None
) -> dict[str, Any]:
    """Return a read-only snapshot of S3 bucket configuration."""
    api = client or get_aws_client("s3")
    generated_at = now or datetime.now(timezone.utc)

    buckets: list[dict[str, Any]] = []
    summaries = []
    params = {}
    while True:
        page = api.list_buckets(**params)
        summaries.extend(page.get("Buckets", []))
        if not page.get("ContinuationToken"):
            break
        params = {"ContinuationToken": page["ContinuationToken"]}
    for summary in summaries:
        name = summary["Name"]
        location = api.get_bucket_location(Bucket=name).get("LocationConstraint")
        region = location or "us-east-1"
        if region == "EU":
            region = "eu-west-1"

        pab_raw = _optional(
            api.get_public_access_block,
            codes={"NoSuchPublicAccessBlockConfiguration"},
            key="PublicAccessBlockConfiguration",
            Bucket=name,
        )
        public_access_block: dict[str, bool] | None = None
        if isinstance(pab_raw, dict):
            public_access_block = {
                "block_public_acls": bool(pab_raw.get("BlockPublicAcls", False)),
                "ignore_public_acls": bool(pab_raw.get("IgnorePublicAcls", False)),
                "block_public_policy": bool(pab_raw.get("BlockPublicPolicy", False)),
                "restrict_public_buckets": bool(pab_raw.get("RestrictPublicBuckets", False)),
            }

        policy_raw = _optional(
            api.get_bucket_policy,
            codes={"NoSuchBucketPolicy"},
            key="Policy",
            Bucket=name,
        )
        policy: dict[str, Any] | None = None
        if policy_raw:
            try:
                parsed = json.loads(policy_raw) if isinstance(policy_raw, str) else policy_raw
            except json.JSONDecodeError:
                parsed = None
            policy = parsed if isinstance(parsed, dict) else None

        acl_raw = api.get_bucket_acl(Bucket=name)
        acl_grants: list[dict[str, Any]] = []
        for grant in acl_raw.get("Grants", []):
            grantee = grant.get("Grantee") or {}
            acl_grants.append(
                {
                    "type": grantee.get("Type"),
                    "uri": grantee.get("URI"),
                    "permission": grant.get("Permission"),
                }
            )

        encryption_raw = _optional(
            api.get_bucket_encryption,
            codes={"ServerSideEncryptionConfigurationNotFoundError"},
            key="ServerSideEncryptionConfiguration",
            Bucket=name,
        )
        encryption: dict[str, Any] | None = None
        if isinstance(encryption_raw, dict):
            rules: list[dict[str, Any]] = []
            for rule in encryption_raw.get("Rules", []):
                default = rule.get("ApplyServerSideEncryptionByDefault") or {}
                rules.append(
                    {
                        "algorithm": default.get("SSEAlgorithm"),
                        "kms_key_id": default.get("KMSMasterKeyID"),
                    }
                )
            encryption = {"rules": rules}

        versioning = api.get_bucket_versioning(Bucket=name).get("Status")
        logging_raw = api.get_bucket_logging(Bucket=name).get("LoggingEnabled")
        logging_config: dict[str, Any] | None = None
        if isinstance(logging_raw, dict):
            logging_config = {
                "target_bucket": logging_raw.get("TargetBucket"),
                "target_prefix": logging_raw.get("TargetPrefix", ""),
            }

        buckets.append(
            {
                "name": name,
                "region": region,
                "creation_date": _iso(summary.get("CreationDate")),
                "public_access_block": public_access_block,
                "acl_grants": acl_grants,
                "policy": policy,
                "encryption": encryption,
                "versioning": versioning,
                "logging": logging_config,
            }
        )

    return {
        "account_id": None,
        "region": getattr(getattr(api, "meta", None), "region_name", None),
        "generated_at": _iso(generated_at),
        "buckets": buckets,
    }
