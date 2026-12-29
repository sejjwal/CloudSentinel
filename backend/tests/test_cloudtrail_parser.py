from datetime import timezone

import pytest

from app.aws.cloudtrail_parser import (
    EventParseError,
    parse_cloudtrail_record,
    parse_timestamp,
    sanitize,
    service_from_source,
)


def make_record(**overrides):
    record = {
        "eventID": "evt-1",
        "eventName": "DescribeInstances",
        "eventSource": "ec2.amazonaws.com",
        "eventTime": "2026-12-20T09:00:00Z",
        "eventType": "AwsApiCall",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "aws-cli/2.17.0",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::111122223333:user/analyst-svc",
            "accountId": "111122223333",
            "userName": "analyst-svc",
        },
        "requestParameters": {"instanceIds": ["i-1"]},
        "responseElements": None,
    }
    record.update(overrides)
    return record


def test_parses_iam_user_event() -> None:
    event = parse_cloudtrail_record(make_record())
    assert event.event_id == "evt-1"
    assert event.event_name == "DescribeInstances"
    assert event.aws_service == "ec2"
    assert event.principal_type == "IAMUser"
    assert event.principal_name == "analyst-svc"
    assert event.principal_arn == "arn:aws:iam::111122223333:user/analyst-svc"
    assert event.source_ip == "203.0.113.10"
    assert event.aws_region == "us-east-1"
    assert event.success is True
    assert event.event_time == parse_timestamp("2026-12-20T09:00:00Z")
    assert event.event_time.tzinfo == timezone.utc


def test_parses_root_identity_and_missing_arn() -> None:
    record = make_record(
        userIdentity={"type": "Root", "accountId": "111122223333", "principalId": "111122223333"},
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
    )
    event = parse_cloudtrail_record(record)
    assert event.principal_type == "Root"
    assert event.principal_name == "root"
    assert event.principal_arn == "arn:aws:iam::111122223333:root"
    assert event.aws_service == "signin"


def test_parses_assumed_role_and_service_identity() -> None:
    record = make_record(
        userIdentity={
            "type": "AssumedRole",
            "arn": "arn:aws:sts::111122223333:assumed-role/ci-deployer-role/ci-session",
            "accountId": "111122223333",
            "sessionIssuer": {"type": "Role", "userName": "ci-deployer-role"},
        }
    )
    event = parse_cloudtrail_record(record)
    assert event.principal_name == "ci-deployer-role"
    assert event.principal_arn.endswith("assumed-role/ci-deployer-role/ci-session")

    internal = parse_cloudtrail_record(make_record(sourceIPAddress="AWS Internal"))
    assert internal.source_ip == "AWS Internal"


def test_failed_event_is_marked_unsuccessful() -> None:
    event = parse_cloudtrail_record(
        make_record(errorCode="AccessDenied", errorMessage="User is not authorized")
    )
    assert event.success is False
    assert event.error_code == "AccessDenied"
    assert event.error_message == "User is not authorized"


def test_parses_lookup_events_wrapper_json_string() -> None:
    import json

    inner = json.dumps(make_record(eventID="evt-wrapped"))
    wrapper = {"EventId": "evt-wrapped", "CloudTrailEvent": inner, "EventName": "DescribeInstances"}
    event = parse_cloudtrail_record(wrapper)
    assert event.event_id == "evt-wrapped"
    assert event.event_name == "DescribeInstances"


def test_accepts_json_string_record() -> None:
    import json

    event = parse_cloudtrail_record(json.dumps(make_record(eventID="evt-str")))
    assert event.event_id == "evt-str"


@pytest.mark.parametrize(
    "bad_record",
    [
        {"eventName": "X", "eventTime": "2026-12-20T09:00:00Z"},
        {"eventID": "1", "eventTime": "2026-12-20T09:00:00Z"},
        {"eventID": "1", "eventName": "X"},
        {"eventID": "1", "eventName": "X", "eventTime": "not-a-date"},
        {"eventID": "", "eventName": "X", "eventTime": "2026-12-20T09:00:00Z"},
    ],
)
def test_rejects_malformed_records(bad_record: dict) -> None:
    with pytest.raises(EventParseError):
        parse_cloudtrail_record(bad_record)


def test_rejects_invalid_json_and_non_object() -> None:
    with pytest.raises(EventParseError):
        parse_cloudtrail_record("{not json")
    with pytest.raises(EventParseError):
        parse_cloudtrail_record("[1, 2, 3]")  # type: ignore[arg-type]


def test_timestamp_parsing_variants() -> None:
    assert parse_timestamp("2026-12-20T09:00:00+00:00").hour == 9
    assert parse_timestamp("2026-12-20T10:00:00+01:00").hour == 9
    assert parse_timestamp("2026-12-20T09:00:00").tzinfo == timezone.utc
    assert parse_timestamp(1766221200).year == 2025
    with pytest.raises(EventParseError):
        parse_timestamp("")


def test_sanitize_redacts_secret_keys_and_limits_depth() -> None:
    raw = {
        "password": "p",
        "SecretAccessKey": "s",
        "sessionToken": "t",
        "X-Amz-Credential": "c",
        "userName": "analyst",
        "nested": {"Authorization": "Bearer x", "items": [1, 2, {"apiKey": "k"}]},
    }
    clean = sanitize(raw)
    assert clean["password"] == "[REDACTED]"
    assert clean["SecretAccessKey"] == "[REDACTED]"
    assert clean["sessionToken"] == "[REDACTED]"
    assert clean["X-Amz-Credential"] == "[REDACTED]"
    assert clean["userName"] == "analyst"
    assert clean["nested"]["Authorization"] == "[REDACTED]"
    assert clean["nested"]["items"][0] == 1

    deep: dict = {}
    cursor = deep
    for _ in range(15):
        cursor["nested"] = {}
        cursor = cursor["nested"]
    assert "[TRUNCATED]" in str(sanitize(deep))


def test_service_from_source() -> None:
    assert service_from_source("iam.amazonaws.com") == "iam"
    assert service_from_source("S3.AmazonAWS.com") == "s3"
    assert service_from_source("") == "unknown"


def test_parser_redacts_secrets_in_stored_fields() -> None:
    event = parse_cloudtrail_record(
        make_record(
            responseElements={
                "accessKey": {
                    "accessKeyId": "AKIADEMO",
                    "secretAccessKey": "NOT-A-REAL-SECRET",
                    "sessionToken": "NOT-A-REAL-TOKEN",
                }
            }
        )
    )
    assert event.response_elements["accessKey"]["secretAccessKey"] == "[REDACTED]"
    assert event.response_elements["accessKey"]["sessionToken"] == "[REDACTED]"
    assert event.response_elements["accessKey"]["accessKeyId"] == "AKIADEMO"
    assert "NOT-A-REAL-SECRET" not in str(event.raw_event)
