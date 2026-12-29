from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.detections.base import DetectionContext
from app.detections.engine import run_detections
from app.detections.rules import (
    AccessKeyCreationRule,
    CloudTrailConfigurationChangeRule,
    GuardDutyHighSeverityRule,
    IamPolicyModificationRule,
    IamPrivilegeEscalationRule,
    PublicS3ExposureRule,
    RepeatedAuthenticationFailuresRule,
    RootAccountActivityRule,
    SecurityGroupModificationRule,
    UnusualApiActivityRule,
    get_rules,
)
from app.models.detection import Alert, DetectionRule
from app.models.telemetry import AwsAccount, CloudEvent, GuardDutyFinding
from app.services.accounts import DEMO_ACCOUNT_ALIAS, DEMO_ACCOUNT_ID, DEMO_REGION, ensure_account
from app.services.demo import load_demo_cloudtrail_records, load_demo_guardduty_findings
from app.services.ingestion import ingest_cloudtrail_records, ingest_guardduty_records

BASE_TIME = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)


def make_account(db: Session) -> AwsAccount:
    account = ensure_account(
        db,
        DEMO_ACCOUNT_ID,
        region=DEMO_REGION,
        mode="demo",
        alias=DEMO_ACCOUNT_ALIAS,
        is_demo=True,
    )
    db.commit()
    return account


def add_event(db: Session, account: AwsAccount, **overrides) -> CloudEvent:
    values = {
        "account_id": account.id,
        "event_id": f"evt-{uuid4().hex}",
        "event_time": BASE_TIME,
        "event_name": "DescribeInstances",
        "event_source": "ec2.amazonaws.com",
        "aws_service": "ec2",
        "event_type": "AwsApiCall",
        "principal_type": "IAMUser",
        "principal_arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/analyst",
        "principal_name": "analyst",
        "principal_account_id": DEMO_ACCOUNT_ID,
        "source_ip": "203.0.113.10",
        "user_agent": "pytest-agent",
        "aws_region": "us-east-1",
        "request_parameters": None,
        "response_elements": None,
        "error_code": None,
        "error_message": None,
        "success": True,
        "is_demo": True,
    }
    values.update(overrides)
    event = CloudEvent(**values)
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def add_finding(db: Session, account: AwsAccount, **overrides) -> GuardDutyFinding:
    values = {
        "account_id": account.id,
        "finding_id": f"gd-{uuid4().hex}",
        "finding_type": "UnauthorizedAccess:EC2/SSHBruteForce",
        "title": "SSH brute force",
        "description": "Synthetic test finding",
        "severity": 8.0,
        "severity_label": "High",
        "status": "ACTIVE",
        "region": "us-east-1",
        "resource_type": "Instance",
        "resource_id": "i-test",
        "is_demo": True,
    }
    values.update(overrides)
    finding = GuardDutyFinding(**values)
    db.add(finding)
    db.commit()
    db.refresh(finding)
    return finding


def ctx(db: Session, **overrides) -> DetectionContext:
    return DetectionContext(db=db, is_demo=True, **overrides)


def failed_login(db: Session, account: AwsAccount, when: datetime, ip: str = "198.51.100.23"):
    return add_event(
        db,
        account,
        event_time=when,
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        aws_service="signin",
        success=False,
        error_code="Failed authentication",
        error_message="Failed authentication",
        source_ip=ip,
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/svc-backup",
        principal_name="svc-backup",
        request_parameters={"userName": "svc-backup"},
    )


# ---------------------------------------------------------------- RULE-001


def test_rule_001_root_activity(db_session: Session) -> None:
    account = make_account(db_session)
    root = add_event(
        db_session,
        account,
        principal_type="Root",
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:root",
        principal_name="root",
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        aws_service="signin",
    )
    add_event(db_session, account)  # normal IAM user

    matches = RootAccountActivityRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    match = matches[0]
    assert match.event is not None and match.event.id == root.id
    assert match.rule_id == "RULE-001"
    assert match.severity == "High"
    assert match.sensitivity == "critical"
    assert match.exposure == "public"
    assert "Root" in match.detection_reason
    assert match.investigation_steps


def test_rule_001_detects_root_arn_without_type(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        principal_type="IAMUser",
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:root",
        source_ip="10.0.0.5",
    )
    matches = RootAccountActivityRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].exposure == "internal"


# ---------------------------------------------------------------- RULE-002


def test_rule_002_repeated_auth_failures_threshold(db_session: Session) -> None:
    account = make_account(db_session)
    for minute in range(4):
        failed_login(db_session, account, BASE_TIME + timedelta(minutes=minute))
    assert RepeatedAuthenticationFailuresRule().evaluate(ctx(db_session)) == []

    failed_login(db_session, account, BASE_TIME + timedelta(minutes=4))
    matches = RepeatedAuthenticationFailuresRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    match = matches[0]
    assert match.rule_id == "RULE-002"
    assert match.frequency == 5
    assert match.event is not None
    assert match.event.event_time.replace(tzinfo=timezone.utc) == BASE_TIME + timedelta(minutes=4)
    assert "5 failed ConsoleLogin" in match.detection_reason


def test_rule_002_slow_failures_outside_window_do_not_match(db_session: Session) -> None:
    account = make_account(db_session)
    for index in range(6):
        failed_login(db_session, account, BASE_TIME + timedelta(minutes=20 * index))
    assert RepeatedAuthenticationFailuresRule().evaluate(ctx(db_session)) == []


def test_rule_002_separate_source_ips_are_not_combined(db_session: Session) -> None:
    account = make_account(db_session)
    for minute in range(3):
        failed_login(db_session, account, BASE_TIME + timedelta(minutes=minute), ip="198.51.100.23")
    for minute in range(3):
        failed_login(db_session, account, BASE_TIME + timedelta(minutes=minute), ip="198.51.100.99")
    assert RepeatedAuthenticationFailuresRule().evaluate(ctx(db_session)) == []


def test_rule_002_thresholds_are_configurable(db_session: Session) -> None:
    account = make_account(db_session)
    for minute in range(3):
        failed_login(db_session, account, BASE_TIME + timedelta(minutes=minute))
    config = ctx(db_session, auth_failure_threshold=3, auth_failure_window_minutes=5)
    matches = RepeatedAuthenticationFailuresRule().evaluate(config)
    assert len(matches) == 1
    assert matches[0].frequency == 3


def test_rule_002_successful_logins_are_ignored(db_session: Session) -> None:
    account = make_account(db_session)
    for minute in range(6):
        add_event(
            db_session,
            account,
            event_time=BASE_TIME + timedelta(minutes=minute),
            event_name="ConsoleLogin",
            event_source="signin.amazonaws.com",
            aws_service="signin",
            success=True,
        )
    assert RepeatedAuthenticationFailuresRule().evaluate(ctx(db_session)) == []


# ---------------------------------------------------------------- RULE-003


def test_rule_003_iam_policy_modifications(db_session: Session) -> None:
    account = make_account(db_session)
    cases = [
        ("AttachUserPolicy", {"userName": "analyst-svc", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "user/analyst-svc"),
        ("AttachRolePolicy", {"roleName": "ci-role", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "role/ci-role"),
        ("PutUserPolicy", {"userName": "analyst-svc", "policyName": "inline"}, "user/analyst-svc"),
        ("PutRolePolicy", {"roleName": "ci-role", "policyName": "inline"}, "role/ci-role"),
        ("CreatePolicyVersion", {"policyArn": "arn:aws:iam::111122223333:policy/demo"}, "arn:aws:iam::111122223333:policy/demo"),
    ]
    for event_name, params, _ in cases:
        add_event(
            db_session,
            account,
            event_name=event_name,
            event_source="iam.amazonaws.com",
            aws_service="iam",
            request_parameters=params,
        )
    add_event(
        db_session,
        account,
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={"userName": "x"},
        success=False,
        error_code="AccessDenied",
    )
    add_event(db_session, account, event_name="CreateUser", event_source="iam.amazonaws.com", aws_service="iam")

    matches = IamPolicyModificationRule().evaluate(ctx(db_session))
    assert len(matches) == 5
    assert {match.title for match in matches} == {
        f"IAM policy modification: {name}" for name, _, _ in cases
    }
    resources = {match.affected_resource for match in matches}
    assert "user/analyst-svc" in resources
    assert "role/ci-role" in resources
    assert "arn:aws:iam::111122223333:policy/demo" in resources
    assert all(match.severity == "High" for match in matches)


# ---------------------------------------------------------------- RULE-004


def sg_params(port: int, cidr: str = "0.0.0.0/0", protocol: str = "tcp"):
    return {
        "groupId": "sg-12345",
        "ipPermissions": {
            "items": [
                {
                    "ipProtocol": protocol,
                    "fromPort": port,
                    "toPort": port,
                    "ipRanges": {"items": [{"cidrIp": cidr}]},
                }
            ]
        },
    }


def test_rule_004_public_ssh_is_critical(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="AuthorizeSecurityGroupIngress",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=sg_params(22),
    )
    matches = SecurityGroupModificationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    match = matches[0]
    assert match.severity == "Critical"
    assert match.affected_resource == "security-group/sg-12345"
    assert "0.0.0.0/0" in match.detection_reason
    assert "22" in match.detection_reason


def test_rule_004_public_non_sensitive_port_is_high(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="AuthorizeSecurityGroupIngress",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=sg_params(443),
    )
    matches = SecurityGroupModificationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "High"


def test_rule_004_all_protocols_and_ipv6_are_critical(db_session: Session) -> None:
    account = make_account(db_session)
    params = {
        "GroupId": "sg-ipv6",
        "IpPermissions": {
            "items": [
                {
                    "IpProtocol": "-1",
                    "Ipv6Ranges": {"items": [{"CidrIpv6": "::/0"}]},
                }
            ]
        },
    }
    add_event(
        db_session,
        account,
        event_name="AuthorizeSecurityGroupIngress",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=params,
    )
    matches = SecurityGroupModificationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "Critical"
    assert "::/0" in matches[0].detection_reason


def test_rule_004_private_cidr_and_failed_call_are_ignored(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="AuthorizeSecurityGroupIngress",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=sg_params(22, cidr="10.0.0.0/8"),
    )
    add_event(
        db_session,
        account,
        event_name="AuthorizeSecurityGroupIngress",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=sg_params(22),
        success=False,
        error_code="InvalidPermission.Duplicate",
    )
    add_event(db_session, account, event_name="DescribeSecurityGroups", event_source="ec2.amazonaws.com", aws_service="ec2")
    assert SecurityGroupModificationRule().evaluate(ctx(db_session)) == []


def test_rule_004_modify_security_group_rules(db_session: Session) -> None:
    account = make_account(db_session)
    params = {
        "groupId": "sg-modify",
        "securityGroupRules": {
            "items": [
                {
                    "securityGroupRuleId": "sgr-1",
                    "cidrIpv4": "0.0.0.0/0",
                    "fromPort": 3389,
                    "toPort": 3389,
                    "ipProtocol": "tcp",
                }
            ]
        },
    }
    add_event(
        db_session,
        account,
        event_name="ModifySecurityGroupRules",
        event_source="ec2.amazonaws.com",
        aws_service="ec2",
        request_parameters=params,
    )
    matches = SecurityGroupModificationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "Critical"


# ---------------------------------------------------------------- RULE-005


def test_rule_005_cloudtrail_changes(db_session: Session) -> None:
    account = make_account(db_session)
    stop = add_event(
        db_session,
        account,
        event_name="StopLogging",
        event_source="cloudtrail.amazonaws.com",
        aws_service="cloudtrail",
        request_parameters={"name": "demo-trail"},
    )
    add_event(
        db_session,
        account,
        event_name="UpdateTrail",
        event_source="cloudtrail.amazonaws.com",
        aws_service="cloudtrail",
        request_parameters={"name": "demo-trail"},
    )
    add_event(
        db_session,
        account,
        event_name="DescribeTrails",
        event_source="cloudtrail.amazonaws.com",
        aws_service="cloudtrail",
    )
    add_event(
        db_session,
        account,
        event_name="DeleteTrail",
        event_source="cloudtrail.amazonaws.com",
        aws_service="cloudtrail",
        success=False,
        error_code="AccessDenied",
    )

    matches = CloudTrailConfigurationChangeRule().evaluate(ctx(db_session))
    assert len(matches) == 2
    by_event = {match.event.event_id: match for match in matches if match.event}
    assert by_event[stop.event_id].severity == "Critical"
    assert by_event[stop.event_id].affected_resource == "trail/demo-trail"
    assert sorted(match.severity for match in matches) == ["Critical", "High"]


# ---------------------------------------------------------------- RULE-006


def test_rule_006_unusual_source_ip(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(db_session, account, event_time=BASE_TIME, source_ip="203.0.113.10")
    add_event(db_session, account, event_time=BASE_TIME + timedelta(minutes=1), source_ip="203.0.113.10")
    unusual = add_event(
        db_session,
        account,
        event_time=BASE_TIME + timedelta(minutes=2),
        source_ip="198.51.100.77",
        event_name="DeleteUser",
    )
    matches = UnusualApiActivityRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    match = matches[0]
    assert match.rule_id == "RULE-006"
    assert match.event is not None and match.event.id == unusual.id
    assert match.severity == "Medium"
    assert "198.51.100.77" in match.detection_reason
    assert "203.0.113.10" in match.detection_reason
    assert "does not prove malicious activity" in match.description


def test_rule_006_requires_baseline_size_and_multiple_ips(db_session: Session) -> None:
    account = make_account(db_session)
    # Two events only: below the minimum baseline size.
    add_event(db_session, account, source_ip="203.0.113.10")
    add_event(db_session, account, source_ip="198.51.100.77")
    assert UnusualApiActivityRule().evaluate(ctx(db_session)) == []


def test_rule_006_does_not_flag_single_ip_or_internal_values(db_session: Session) -> None:
    account = make_account(db_session)
    for _ in range(4):
        add_event(db_session, account, source_ip="203.0.113.10")
    assert UnusualApiActivityRule().evaluate(ctx(db_session)) == []

    account2 = make_account(db_session)
    for ip in ("AWS Internal", "cloudtrail.amazonaws.com", "10.1.2.3", "203.0.113.10", "203.0.113.10"):
        add_event(db_session, account2, source_ip=ip)
    assert UnusualApiActivityRule().evaluate(ctx(db_session)) == []


def test_rule_006_thresholds_are_configurable(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(db_session, account, source_ip="203.0.113.10")
    add_event(db_session, account, source_ip="203.0.113.10")
    add_event(db_session, account, source_ip="198.51.100.77")
    # With a rare limit of 2, the common IP is no longer an established baseline.
    relaxed = ctx(db_session, unusual_max_ip_occurrences=2)
    assert UnusualApiActivityRule().evaluate(relaxed) == []
    strict = ctx(db_session, unusual_min_principal_events=3, unusual_max_ip_occurrences=1)
    assert len(UnusualApiActivityRule().evaluate(strict)) == 1


# ---------------------------------------------------------------- RULE-007


def test_rule_007_public_bucket_acl_and_policy(db_session: Session) -> None:
    account = make_account(db_session)
    acl = add_event(
        db_session,
        account,
        event_name="PutBucketAcl",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={"bucketName": "demo-bucket", "x-amz-acl": "public-read"},
    )
    policy = add_event(
        db_session,
        account,
        event_name="PutBucketPolicy",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={
            "bucketName": "demo-bucket",
            "policyDocument": '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::demo-bucket/*"}]}',
        },
    )
    delete_block = add_event(
        db_session,
        account,
        event_name="DeletePublicAccessBlock",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={"bucketName": "demo-bucket"},
    )
    matches = PublicS3ExposureRule().evaluate(ctx(db_session))
    assert len(matches) == 3
    ids = {match.event.event_id for match in matches if match.event}
    assert ids == {acl.event_id, policy.event_id, delete_block.event_id}
    assert all(match.severity == "High" for match in matches)
    assert all(match.affected_resource == "arn:aws:s3:::demo-bucket" for match in matches)


def test_rule_007_private_bucket_changes_are_ignored(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="PutBucketAcl",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={"bucketName": "private-bucket", "x-amz-acl": "private"},
    )
    add_event(
        db_session,
        account,
        event_name="PutBucketPolicy",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={
            "bucketName": "private-bucket",
            "policyDocument": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::private-bucket/*"}]}',
        },
    )
    add_event(
        db_session,
        account,
        event_name="PutBucketAcl",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={"bucketName": "private-bucket", "x-amz-acl": "public-read"},
        success=False,
        error_code="AccessDenied",
    )
    assert PublicS3ExposureRule().evaluate(ctx(db_session)) == []


def test_rule_007_accepts_url_encoded_policy_document(db_session: Session) -> None:
    from urllib.parse import quote

    account = make_account(db_session)
    document = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}'
    add_event(
        db_session,
        account,
        event_name="PutBucketPolicy",
        event_source="s3.amazonaws.com",
        aws_service="s3",
        request_parameters={"bucketName": "encoded-bucket", "policyDocument": quote(document)},
    )
    matches = PublicS3ExposureRule().evaluate(ctx(db_session))
    assert len(matches) == 1


# ---------------------------------------------------------------- RULE-008


def test_rule_008_guardduty_high_severity_active_findings(db_session: Session) -> None:
    account = make_account(db_session)
    critical = add_finding(db_session, account, severity=9.0, severity_label="Critical")
    high = add_finding(db_session, account, severity=7.0, severity_label="High")
    add_finding(db_session, account, severity=6.9, severity_label="Medium")
    add_finding(db_session, account, severity=9.5, severity_label="Critical", status="ARCHIVED")

    matches = GuardDutyHighSeverityRule().evaluate(ctx(db_session))
    assert len(matches) == 2
    by_finding = {match.finding.finding_id: match for match in matches if match.finding}
    assert by_finding[critical.finding_id].severity == "Critical"
    assert by_finding[critical.finding_id].exposure == "public"
    assert by_finding[high.finding_id].severity == "High"
    assert all(match.event is None for match in matches)
    assert all("GuardDuty" in match.detection_reason for match in matches)


def test_rule_008_exposure_depends_on_finding_type(db_session: Session) -> None:
    account = make_account(db_session)
    add_finding(
        db_session,
        account,
        finding_type="CredentialAccess:IAMUser/AnomalousBehavior",
        severity=8.0,
        severity_label="High",
    )
    matches = GuardDutyHighSeverityRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].exposure == "authenticated"


# ---------------------------------------------------------------- RULE-009


def test_rule_009_access_key_creation(db_session: Session) -> None:
    account = make_account(db_session)
    created = add_event(
        db_session,
        account,
        event_name="CreateAccessKey",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={"userName": "ci-deployer"},
        response_elements={"accessKey": {"accessKeyId": "AKIADEMOEXAMPLE00001", "status": "Active"}},
    )
    add_event(
        db_session,
        account,
        event_name="CreateAccessKey",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={"userName": "ci-deployer"},
        success=False,
        error_code="LimitExceeded",
    )
    matches = AccessKeyCreationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    match = matches[0]
    assert match.event is not None and match.event.id == created.id
    assert match.rule_id == "RULE-009"
    assert match.affected_resource == "user/ci-deployer"
    assert "AKIADEMOEXAMPLE00001" in match.detection_reason
    assert match.severity == "Medium"


# ---------------------------------------------------------------- RULE-010


def test_rule_010_admin_policy_attach(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "userName": "analyst-svc",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    )
    matches = IamPrivilegeEscalationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "Critical"
    assert "AdministratorAccess" in matches[0].detection_reason
    assert "does not prove malicious activity" in matches[0].description


def test_rule_010_wildcard_policy_document(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="CreatePolicyVersion",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "policyArn": "arn:aws:iam::111122223333:policy/ci-policy",
            "setAsDefault": True,
            "policyDocument": '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
        },
    )
    matches = IamPrivilegeEscalationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "Critical"
    assert "wildcard" in matches[0].detection_reason


def test_rule_010_escalation_actions_in_inline_policy(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="PutRolePolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "roleName": "ci-deployer-role",
            "policyName": "inline-escalation",
            "policyDocument": '{"Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:AttachUserPolicy","iam:PassRole"],"Resource":"*"}]}',
        },
    )
    matches = IamPrivilegeEscalationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "High"
    assert "iam:createaccesskey" in matches[0].detection_reason
    assert "iam:passrole" in matches[0].detection_reason


def test_rule_010_risky_trust_policy(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="UpdateAssumeRolePolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "roleName": "demo-cross-account-role",
            "policyDocument": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}',
        },
    )
    matches = IamPrivilegeEscalationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].severity == "High"
    assert "Trust policy" in matches[0].detection_reason


def test_rule_010_new_user_granted_permissions(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_time=BASE_TIME,
        event_name="CreateUser",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/cloud-ops",
        principal_name="cloud-ops",
        request_parameters={"userName": "temp-admin"},
    )
    attach = add_event(
        db_session,
        account,
        event_time=BASE_TIME + timedelta(minutes=1),
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/cloud-ops",
        principal_name="cloud-ops",
        request_parameters={
            "userName": "temp-admin",
            "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        },
    )
    matches = IamPrivilegeEscalationRule().evaluate(ctx(db_session))
    assert len(matches) == 1
    assert matches[0].event is not None and matches[0].event.id == attach.id
    assert "created and granted permissions" in matches[0].detection_reason
    assert matches[0].severity == "High"


def test_rule_010_new_user_grant_outside_window_or_non_admin_ignored(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_time=BASE_TIME,
        event_name="CreateUser",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={"userName": "temp-admin"},
    )
    # Outside the 15 minute window.
    add_event(
        db_session,
        account,
        event_time=BASE_TIME + timedelta(minutes=30),
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "userName": "temp-admin",
            "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        },
    )
    # Inside the window but a harmless policy and a different actor.
    add_event(
        db_session,
        account,
        event_time=BASE_TIME + timedelta(minutes=1),
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        principal_arn=f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/other-actor",
        principal_name="other-actor",
        request_parameters={
            "userName": "temp-admin",
            "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        },
    )
    add_event(
        db_session,
        account,
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={
            "userName": "analyst-svc",
            "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
    )
    assert IamPrivilegeEscalationRule().evaluate(ctx(db_session)) == []


def test_rule_010_ignores_failed_and_non_iam_events(db_session: Session) -> None:
    account = make_account(db_session)
    add_event(
        db_session,
        account,
        event_name="AttachUserPolicy",
        event_source="iam.amazonaws.com",
        aws_service="iam",
        request_parameters={"userName": "x", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        success=False,
        error_code="AccessDenied",
    )
    add_event(db_session, account, event_name="DescribeInstances")
    assert IamPrivilegeEscalationRule().evaluate(ctx(db_session)) == []


# ---------------------------------------------------------------- registry / engine


def test_all_ten_rules_are_registered_with_unique_ids() -> None:
    rules = get_rules()
    assert len(rules) == 10
    assert [rule.rule_id for rule in rules] == [f"RULE-{index:03d}" for index in range(1, 11)]
    assert all(rule.name and rule.description and rule.category for rule in rules)


def test_demo_dataset_rule_counts_and_engine_dedup(db_session: Session) -> None:
    account = make_account(db_session)
    ct = ingest_cloudtrail_records(
        db_session, load_demo_cloudtrail_records(), account, is_demo=True, mode="demo"
    )
    gd = ingest_guardduty_records(
        db_session, load_demo_guardduty_findings(), account, is_demo=True, mode="demo"
    )
    assert ct.ingested == 23 and gd.ingested == 6

    context = ctx(db_session)
    expected = {
        "RULE-001": 2,
        "RULE-002": 1,
        "RULE-003": 5,
        "RULE-004": 1,
        "RULE-005": 2,
        "RULE-006": 2,
        "RULE-007": 2,
        "RULE-008": 3,
        "RULE-009": 2,
        "RULE-010": 6,
    }
    for rule in get_rules():
        matches = rule.evaluate(context)
        assert len(matches) == expected[rule.rule_id], rule.rule_id
        for match in matches:
            assert match.title
            assert match.detection_reason
            assert match.investigation_steps
            assert match.event is not None or match.finding is not None

    summary = run_detections(db_session, mode="demo")
    assert summary.rules_evaluated == 10
    assert summary.matches_total == 26
    assert summary.alerts_created == 26
    assert summary.duplicates == 0
    assert summary.per_rule == expected

    second = run_detections(db_session, mode="demo")
    assert second.alerts_created == 0
    assert second.duplicates == 26
    assert db_session.query(Alert).count() == 26

    guardduty_alert = (
        db_session.query(Alert).filter(Alert.rule_id == "RULE-008").order_by(Alert.risk_score.desc()).first()
    )
    assert guardduty_alert is not None
    assert guardduty_alert.risk_score == 100.0
    assert guardduty_alert.severity == "Critical"
    assert guardduty_alert.scoring_factors["scoring_version"] == "1.0"
    assert guardduty_alert.status == "New"
    assert len(guardduty_alert.status_history) == 1
    assert guardduty_alert.status_history[0].to_status == "New"

    seeded = db_session.query(DetectionRule).order_by(DetectionRule.rule_id).all()
    assert len(seeded) == 10


def test_disabled_rule_is_not_evaluated(db_session: Session) -> None:
    account = make_account(db_session)
    ingest_guardduty_records(
        db_session, load_demo_guardduty_findings(), account, is_demo=True, mode="demo"
    )
    run_detections(db_session, mode="demo")  # seeds rules, creates guardduty alerts
    db_session.query(Alert).delete()
    db_session.commit()

    rule = db_session.query(DetectionRule).filter_by(rule_id="RULE-008").one()
    rule.enabled = False
    db_session.commit()

    summary = run_detections(db_session, mode="demo")
    assert summary.rules_evaluated == 9
    assert summary.per_rule.get("RULE-008") is None
    assert db_session.query(Alert).filter_by(rule_id="RULE-008").count() == 0
