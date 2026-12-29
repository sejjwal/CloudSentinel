import json
from datetime import datetime, timezone

from moto import mock_aws

from app.aws.client import get_boto3_session
from app.aws.cloudtrail_config import fetch_cloudtrail_config
from app.aws.iam import decode_policy_document, fetch_iam_snapshot
from app.aws.s3 import fetch_s3_snapshot
from app.posture.cloudtrail import analyze_cloudtrail_config
from app.posture.iam import analyze_iam
from app.posture.s3 import analyze_s3
from app.services import posture as posture_service

FIXED_NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


def test_decode_policy_document_handles_url_encoded_and_broken_values() -> None:
    encoded = "%7B%22Version%22%3A%222012-10-17%22%7D"
    assert decode_policy_document(encoded) == {"Version": "2012-10-17"}
    assert decode_policy_document({"Version": "2012-10-17"}) == {"Version": "2012-10-17"}
    assert decode_policy_document("not-json") == {}
    assert decode_policy_document(None) == {}


@mock_aws
def test_iam_collector_and_analyzer_read_moto_configuration() -> None:
    session = get_boto3_session()
    iam = session.client("iam", region_name="us-east-1")
    iam.update_account_password_policy(
        MinimumPasswordLength=14,
        RequireSymbols=True,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
        PasswordReusePrevention=24,
        MaxPasswordAge=90,
    )

    wide_document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    }
    policy_arn = iam.create_policy(
        PolicyName="wide-policy", PolicyDocument=json.dumps(wide_document)
    )["Policy"]["Arn"]

    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="DemoPassword1!")
    iam.create_access_key(UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn=policy_arn)
    iam.put_user_policy(
        UserName="alice",
        PolicyName="inline-wide",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
            }
        ),
    )

    iam.create_user(UserName="bob")
    iam.create_login_profile(UserName="bob", Password="DemoPassword2!")
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="bob")["VirtualMFADevice"]
    iam.enable_mfa_device(
        UserName="bob",
        SerialNumber=mfa["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName="open-role", AssumeRolePolicyDocument=json.dumps(trust_policy)
    )

    snapshot = fetch_iam_snapshot(client=iam, now=FIXED_NOW)
    snapshot["account_id"] = "123456789012"

    assert snapshot["root_mfa_enabled"] is False
    assert snapshot["password_policy"]["minimum_password_length"] == 14
    assert snapshot["password_policy"]["password_reuse_prevention"] == 24

    users = {user["name"]: user for user in snapshot["users"]}
    assert users["alice"]["console_access"] is True
    assert users["alice"]["mfa_enabled"] is False
    assert len(users["alice"]["access_keys"]) == 1
    assert users["alice"]["access_keys"][0]["status"] == "Active"
    assert users["bob"]["console_access"] is True
    assert users["bob"]["mfa_enabled"] is True
    assert snapshot["policies"][policy_arn]["name"] == "wide-policy"
    assert snapshot["policies"][policy_arn]["document"] == wide_document
    assert snapshot["roles"][0]["name"] == "open-role"
    assert snapshot["roles"][0]["trust_policy"]["Statement"][0]["Principal"] == {"AWS": "*"}

    outcome = analyze_iam(snapshot)
    failures = {(finding.check_id, finding.resource) for finding in outcome.findings}

    assert ("IAM-001", "123456789012") in failures
    assert not any(finding[0] == "IAM-002" for finding in failures)
    assert ("IAM-003", "alice") in failures
    assert ("IAM-003", "bob") not in failures
    assert ("IAM-004", "alice") not in failures
    assert ("IAM-007", "alice") in failures
    assert ("IAM-008", "open-role") in failures


@mock_aws
def test_s3_collector_and_analyzer_read_moto_configuration() -> None:
    session = get_boto3_session()
    s3 = session.client("s3", region_name="us-east-1")

    s3.create_bucket(Bucket="log-demo-bucket")
    s3.put_bucket_acl(
        Bucket="log-demo-bucket",
        GrantWrite="uri=http://acs.amazonaws.com/groups/s3/LogDelivery",
        GrantReadACP="uri=http://acs.amazonaws.com/groups/s3/LogDelivery",
    )
    s3.create_bucket(Bucket="secure-demo-bucket")
    s3.put_public_access_block(
        Bucket="secure-demo-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket="secure-demo-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_versioning(
        Bucket="secure-demo-bucket", VersioningConfiguration={"Status": "Enabled"}
    )
    s3.put_bucket_logging(
        Bucket="secure-demo-bucket",
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": "log-demo-bucket", "TargetPrefix": "logs/"}
        },
    )

    s3.create_bucket(Bucket="public-demo-bucket")
    s3.put_bucket_acl(Bucket="public-demo-bucket", ACL="public-read")
    s3.put_bucket_policy(
        Bucket="public-demo-bucket",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::public-demo-bucket/*",
                    }
                ],
            }
        ),
    )

    snapshot = fetch_s3_snapshot(client=s3, now=FIXED_NOW)
    buckets = {bucket["name"]: bucket for bucket in snapshot["buckets"]}

    secure = buckets["secure-demo-bucket"]
    assert secure["public_access_block"]["block_public_policy"] is True
    assert secure["encryption"]["rules"][0]["algorithm"] == "AES256"
    assert secure["versioning"] == "Enabled"
    assert secure["logging"]["target_bucket"] == "log-demo-bucket"

    public = buckets["public-demo-bucket"]
    assert public["public_access_block"] is None
    assert public["encryption"] is None
    assert public["versioning"] is None
    assert public["logging"] is None
    assert public["policy"]["Statement"][0]["Principal"] == "*"
    grant_uris = [grant["uri"] for grant in public["acl_grants"]]
    assert "http://acs.amazonaws.com/groups/global/AllUsers" in grant_uris

    outcome = analyze_s3(snapshot)
    by_bucket: dict[str, set[str]] = {}
    for finding in outcome.findings:
        by_bucket.setdefault(finding.resource, set()).add(finding.check_id)

    assert "secure-demo-bucket" not in by_bucket
    assert by_bucket["public-demo-bucket"] == {
        "S3-001",
        "S3-002",
        "S3-003",
        "S3-004",
        "S3-005",
        "S3-006",
    }


@mock_aws
def test_cloudtrail_config_collector_and_analyzer_read_moto_configuration() -> None:
    session = get_boto3_session()
    s3 = session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="access-log-bucket")
    s3.put_bucket_acl(
        Bucket="access-log-bucket",
        GrantWrite="uri=http://acs.amazonaws.com/groups/s3/LogDelivery",
        GrantReadACP="uri=http://acs.amazonaws.com/groups/s3/LogDelivery",
    )
    s3.create_bucket(Bucket="trail-demo-bucket")
    s3.put_bucket_logging(
        Bucket="trail-demo-bucket",
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": "access-log-bucket", "TargetPrefix": "trail/"}
        },
    )

    cloudtrail = session.client("cloudtrail", region_name="us-east-1")
    cloudtrail.create_trail(
        Name="secure-demo-trail",
        S3BucketName="trail-demo-bucket",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=True,
    )
    cloudtrail.start_logging(Name="secure-demo-trail")

    snapshot = fetch_cloudtrail_config(client=cloudtrail, s3_client=s3, now=FIXED_NOW)
    trail = snapshot["trails"][0]

    assert trail["name"] == "secure-demo-trail"
    assert trail["is_logging"] is True
    assert trail["is_multi_region"] is True
    assert trail["log_file_validation_enabled"] is True
    assert trail["bucket_exists"] is True
    assert trail["bucket_server_access_logging"] is True
    assert analyze_cloudtrail_config(snapshot).findings == []

    cloudtrail.stop_logging(Name="secure-demo-trail")
    stopped = fetch_cloudtrail_config(client=cloudtrail, s3_client=s3, now=FIXED_NOW)
    findings = analyze_cloudtrail_config(stopped).findings
    assert [(finding.check_id, finding.resource) for finding in findings] == [
        ("CT-001", "secure-demo-trail")
    ]


@mock_aws
def test_live_cloudtrail_report_without_trails_reports_missing_trail() -> None:
    report = posture_service.get_cloudtrail_configuration_report(mode="live")

    assert report.mode == "live"
    assert report.is_demo is False
    assert report.account_id == "123456789012"
    assert len(report.findings) == 1
    assert report.findings[0].check_id == "CT-001"
    assert report.summary.checks_evaluated == 1


def test_demo_mode_never_calls_aws_collectors(monkeypatch) -> None:
    def fail(*args, **kwargs):
        raise AssertionError("demo mode must not call AWS collectors")

    for name in ("fetch_iam_snapshot", "fetch_s3_snapshot", "fetch_cloudtrail_config"):
        monkeypatch.setattr(posture_service, name, fail)
    monkeypatch.setattr(posture_service, "get_caller_identity", fail)

    iam_report = posture_service.get_iam_report()
    s3_report = posture_service.get_s3_report(mode="demo")
    ct_report = posture_service.get_cloudtrail_configuration_report(mode="demo")

    for report in (iam_report, s3_report, ct_report):
        assert report.mode == "demo"
        assert report.is_demo is True
        assert report.account_id == "111122223333"


@mock_aws
def test_live_mode_reads_aws_and_never_demo_fixtures(monkeypatch) -> None:
    def fail():
        raise AssertionError("live mode must not load demo fixtures")

    for name in (
        "load_demo_iam_snapshot",
        "load_demo_s3_snapshot",
        "load_demo_cloudtrail_config_snapshot",
    ):
        monkeypatch.setattr(posture_service, name, fail)

    iam_report = posture_service.get_iam_report(mode="live")
    s3_report = posture_service.get_s3_report(mode="live")
    ct_report = posture_service.get_cloudtrail_configuration_report(mode="live")

    for report in (iam_report, s3_report, ct_report):
        assert report.mode == "live"
        assert report.is_demo is False
        assert report.account_id == "123456789012"
