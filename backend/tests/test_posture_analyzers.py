from collections import Counter
from datetime import datetime, timezone

from app.posture.base import parse_datetime
from app.posture.cloudtrail import analyze_cloudtrail_config
from app.posture.iam import analyze_iam
from app.posture.s3 import analyze_s3
from app.services.demo import (
    load_demo_cloudtrail_config_snapshot,
    load_demo_iam_snapshot,
    load_demo_s3_snapshot,
)

STRONG_PASSWORD_POLICY = {
    "minimum_password_length": 14,
    "require_symbols": True,
    "require_numbers": True,
    "require_uppercase_characters": True,
    "require_lowercase_characters": True,
    "allow_users_to_change_password": True,
    "expire_passwords": True,
    "password_reuse_prevention": 24,
    "max_password_age": 90,
}

COMPLIANT_PAB = {
    "block_public_acls": True,
    "ignore_public_acls": True,
    "block_public_policy": True,
    "restrict_public_buckets": True,
}


def test_demo_iam_analysis_matches_expected_shape() -> None:
    snapshot = load_demo_iam_snapshot()
    outcome = analyze_iam(snapshot, now=parse_datetime(snapshot["generated_at"]))

    assert (outcome.evaluated, outcome.passed, len(outcome.findings)) == (36, 20, 16)
    assert outcome.by_severity() == {
        "Critical": 1,
        "High": 8,
        "Medium": 7,
        "Low": 0,
        "Informational": 0,
    }
    assert Counter(finding.check_id for finding in outcome.findings) == {
        "IAM-001": 1,
        "IAM-002": 1,
        "IAM-003": 3,
        "IAM-004": 3,
        "IAM-005": 1,
        "IAM-006": 2,
        "IAM-007": 4,
        "IAM-008": 1,
    }
    for finding in outcome.findings:
        assert finding.category == "iam"
        assert finding.title and finding.description
        assert finding.remediation and finding.evidence

    root = next(f for f in outcome.findings if f.check_id == "IAM-001")
    assert root.resource == "111122223333"
    assert root.severity == "Critical"
    assert root.evidence["root_mfa_enabled"] is False

    mfa_users = [f.resource for f in outcome.findings if f.check_id == "IAM-003"]
    assert mfa_users == ["cloud-ops", "svc-backup", "temp-admin"]
    assert not any(f.resource == "break-glass" for f in outcome.findings)

    old_keys = [f for f in outcome.findings if f.check_id == "IAM-004"]
    assert {f.resource for f in old_keys} == {"analyst-svc", "ci-deployer"}
    assert all(f.evidence["age_days"] > 90 for f in old_keys)

    trust = next(f for f in outcome.findings if f.check_id == "IAM-008")
    assert trust.resource == "demo-cross-account-role"
    assert trust.severity == "High"


def test_iam_clean_snapshot_passes_all_checks() -> None:
    snapshot = {
        "account_id": "999900001111",
        "generated_at": "2026-12-20T00:00:00Z",
        "root_mfa_enabled": True,
        "password_policy": STRONG_PASSWORD_POLICY,
        "policies": {},
        "users": [
            {
                "name": "auditor",
                "arn": "arn:aws:iam::999900001111:user/auditor",
                "create_date": "2026-10-01T00:00:00Z",
                "console_access": True,
                "mfa_enabled": True,
                "password_last_used": "2026-12-19T00:00:00Z",
                "attached_policies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
                "inline_policies": {},
                "access_keys": [],
            }
        ],
        "roles": [
            {
                "name": "readonly-role",
                "arn": "arn:aws:iam::999900001111:role/readonly-role",
                "trust_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999900001111:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": ["arn:aws:iam::aws:policy/ReadOnlyAccess"],
                "inline_policies": {},
            }
        ],
    }

    outcome = analyze_iam(snapshot, now=datetime(2026, 12, 20, tzinfo=timezone.utc))

    assert outcome.findings == []
    assert outcome.evaluated == outcome.passed == 8


def test_iam_flags_external_trust_missing_policy_and_inline_wildcard() -> None:
    snapshot = {
        "account_id": "999900001111",
        "generated_at": "2026-12-20T00:00:00Z",
        "root_mfa_enabled": True,
        "password_policy": None,
        "policies": {},
        "users": [
            {
                "name": "ops",
                "arn": "arn:aws:iam::999900001111:user/ops",
                "create_date": "2026-12-01T00:00:00Z",
                "console_access": False,
                "mfa_enabled": False,
                "attached_policies": [],
                "inline_policies": {
                    "ops-inline": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}
                        ],
                    }
                },
                "access_keys": [],
            }
        ],
        "roles": [
            {
                "name": "partner-role",
                "arn": "arn:aws:iam::999900001111:role/partner-role",
                "trust_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [],
                "inline_policies": {},
            }
        ],
    }

    outcome = analyze_iam(snapshot, now=datetime(2026, 12, 20, tzinfo=timezone.utc))
    by_check = {finding.check_id: finding for finding in outcome.findings}

    assert set(by_check) == {"IAM-002", "IAM-007", "IAM-008"}
    assert "s3:*" in by_check["IAM-007"].evidence["reasons"][0]
    trust = by_check["IAM-008"]
    assert trust.severity == "Medium"
    assert trust.resource == "partner-role"
    assert "444455556666" in trust.evidence["reasons"][0]


def test_iam_inactive_credentials_use_snapshot_time() -> None:
    snapshot = {
        "account_id": "999900001111",
        "generated_at": "2026-12-20T00:00:00Z",
        "root_mfa_enabled": True,
        "password_policy": STRONG_PASSWORD_POLICY,
        "policies": {},
        "users": [
            {
                "name": "dormant",
                "arn": "arn:aws:iam::999900001111:user/dormant",
                "create_date": "2025-01-01T00:00:00Z",
                "console_access": False,
                "mfa_enabled": False,
                "attached_policies": [],
                "inline_policies": {},
                "access_keys": [
                    {
                        "access_key_id": "AKIAEXAMPLE00001",
                        "status": "Active",
                        "create_date": "2026-11-01T00:00:00Z",
                        "last_used_date": "2026-08-01T00:00:00Z",
                    }
                ],
            }
        ],
        "roles": [],
    }

    outcome = analyze_iam(snapshot, now=datetime(2026, 12, 20, tzinfo=timezone.utc))

    assert [finding.check_id for finding in outcome.findings] == ["IAM-006"]
    finding = outcome.findings[0]
    assert finding.resource == "dormant"
    assert finding.evidence["last_used"]["access_key:AKIAEXAMPLE00001"] == "2026-08-01T00:00:00Z"


def test_demo_s3_analysis_matches_expected_shape() -> None:
    outcome = analyze_s3(load_demo_s3_snapshot())

    assert (outcome.evaluated, outcome.passed, len(outcome.findings)) == (24, 13, 11)
    assert outcome.by_severity() == {
        "Critical": 1,
        "High": 3,
        "Medium": 5,
        "Low": 2,
        "Informational": 0,
    }
    assert Counter(finding.check_id for finding in outcome.findings) == {
        "S3-001": 2,
        "S3-002": 1,
        "S3-003": 1,
        "S3-004": 2,
        "S3-005": 2,
        "S3-006": 3,
    }
    public_bucket = {
        finding.check_id
        for finding in outcome.findings
        if finding.resource == "cloudsentinel-demo-public-bucket"
    }
    assert public_bucket == {"S3-001", "S3-002", "S3-003", "S3-004", "S3-005", "S3-006"}
    assert not any(finding.resource == "cloudsentinel-demo-logs" for finding in outcome.findings)
    archive = {
        finding.check_id
        for finding in outcome.findings
        if finding.resource == "cloudsentinel-demo-archive"
    }
    assert archive == {"S3-006"}
    public_policy = next(f for f in outcome.findings if f.check_id == "S3-003")
    assert public_policy.severity == "Critical"


def test_s3_conditional_or_deny_public_policy_is_not_public_access() -> None:
    snapshot = {
        "buckets": [
            {
                "name": "conditional-bucket",
                "region": "us-east-1",
                "public_access_block": COMPLIANT_PAB,
                "acl_grants": [],
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::conditional-bucket/*",
                            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-demo"}},
                        },
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": "arn:aws:s3:::conditional-bucket/*",
                        },
                    ],
                },
                "encryption": {"rules": [{"algorithm": "AES256", "kms_key_id": None}]},
                "versioning": "Enabled",
                "logging": {"target_bucket": "log-bucket", "target_prefix": "logs/"},
            }
        ]
    }

    outcome = analyze_s3(snapshot)

    assert outcome.findings == []
    assert outcome.evaluated == outcome.passed == 6


def test_demo_cloudtrail_analysis_matches_expected_shape() -> None:
    outcome = analyze_cloudtrail_config(load_demo_cloudtrail_config_snapshot())

    assert (outcome.evaluated, outcome.passed, len(outcome.findings)) == (8, 4, 4)
    assert outcome.by_severity() == {
        "Critical": 0,
        "High": 1,
        "Medium": 3,
        "Low": 0,
        "Informational": 0,
    }
    assert {(finding.check_id, finding.resource) for finding in outcome.findings} == {
        ("CT-001", "cloudsentinel-demo-trail"),
        ("CT-002", "cloudsentinel-demo-trail"),
        ("CT-003", "cloudsentinel-demo-trail"),
        ("CT-004", "cloudsentinel-org-trail"),
    }


def test_cloudtrail_without_trails_fails_logging_check() -> None:
    outcome = analyze_cloudtrail_config({"account_id": "111122223333", "trails": []})

    assert outcome.evaluated == 1
    assert outcome.passed == 0
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding.check_id == "CT-001"
    assert finding.severity == "High"
    assert finding.resource == "111122223333"


def test_cloudtrail_complete_trail_passes_all_checks() -> None:
    snapshot = {
        "account_id": "111122223333",
        "trails": [
            {
                "name": "complete-trail",
                "arn": "arn:aws:cloudtrail:us-east-1:111122223333:trail/complete-trail",
                "home_region": "us-east-1",
                "s3_bucket_name": "trail-logs",
                "is_multi_region": True,
                "log_file_validation_enabled": True,
                "is_logging": True,
                "bucket_exists": True,
                "bucket_server_access_logging": True,
            }
        ],
    }

    outcome = analyze_cloudtrail_config(snapshot)

    assert outcome.findings == []
    assert outcome.evaluated == outcome.passed == 4
