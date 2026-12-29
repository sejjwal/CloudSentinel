import pytest

from app.aws.guardduty_parser import (
    FindingParseError,
    parse_guardduty_finding,
    severity_label,
)


def make_finding(**overrides):
    finding = {
        "SchemaVersion": "2.0",
        "AccountId": "111122223333",
        "Region": "us-east-1",
        "Id": "gd-1",
        "DetectorId": "det-1",
        "Type": "UnauthorizedAccess:EC2/SSHBruteForce",
        "Title": "SSH brute force",
        "Description": "Instance is brute forcing SSH.",
        "Severity": 8.0,
        "Status": "ACTIVE",
        "CreatedAt": "2026-12-20T14:00:00Z",
        "UpdatedAt": "2026-12-20T14:20:00Z",
        "Resource": {
            "ResourceType": "Instance",
            "Region": "us-east-1",
            "InstanceDetails": {"InstanceId": "i-0demo"},
        },
        "Service": {
            "Archived": False,
            "Count": 14,
            "EventFirstSeen": "2026-12-20T14:00:00Z",
            "EventLastSeen": "2026-12-20T14:20:00Z",
        },
    }
    finding.update(overrides)
    return finding


@pytest.mark.parametrize(
    ("score", "label"),
    [(10.0, "Critical"), (9.0, "Critical"), (8.9, "High"), (7.0, "High"), (6.9, "Medium"),
     (4.0, "Medium"), (3.9, "Low"), (1.0, "Low"), (0.5, "Informational"), (0.0, "Informational")],
)
def test_severity_labels(score: float, label: str) -> None:
    assert severity_label(score) == label


def test_parses_instance_finding() -> None:
    parsed = parse_guardduty_finding(make_finding())
    assert parsed.finding_id == "gd-1"
    assert parsed.finding_type == "UnauthorizedAccess:EC2/SSHBruteForce"
    assert parsed.severity == 8.0
    assert parsed.severity_label == "High"
    assert parsed.status == "ACTIVE"
    assert parsed.region == "us-east-1"
    assert parsed.aws_account_id == "111122223333"
    assert parsed.detector_id == "det-1"
    assert parsed.resource_type == "Instance"
    assert parsed.resource_id == "i-0demo"
    assert parsed.first_seen_at is not None and parsed.last_seen_at is not None
    assert parsed.affected_resources == [
        {"type": "Instance", "id": "i-0demo", "region": "us-east-1", "arn": None}
    ]


def test_extracts_access_key_and_bucket_resources() -> None:
    ak = parse_guardduty_finding(
        make_finding(
            Resource={
                "ResourceType": "AccessKey",
                "AccessKeyDetails": {"AccessKeyId": "AKIADEMO0003", "UserName": "svc"},
            }
        )
    )
    assert ak.resource_id == "AKIADEMO0003"

    bucket = parse_guardduty_finding(
        make_finding(
            Resource={
                "ResourceType": "S3Bucket",
                "S3BucketDetails": [{"Name": "demo-bucket", "Arn": "arn:aws:s3:::demo-bucket"}],
            }
        )
    )
    assert bucket.resource_id == "demo-bucket"


def test_handles_missing_optional_fields() -> None:
    parsed = parse_guardduty_finding({"Id": "gd-min", "Type": "Recon:EC2/Portscan"})
    assert parsed.severity == 0.0
    assert parsed.severity_label == "Informational"
    assert parsed.status == "ACTIVE"
    assert parsed.title == "Recon:EC2/Portscan"
    assert parsed.resource_type is None
    assert parsed.affected_resources is None
    assert parsed.first_seen_at is None


@pytest.mark.parametrize(
    "bad",
    [
        {"Type": "Recon:EC2/Portscan"},
        {"Id": "x"},
        {"Id": "x", "Type": "T", "Severity": "high"},
        {"Id": "", "Type": "T"},
        "not-a-dict",
    ],
)
def test_rejects_malformed_findings(bad) -> None:
    with pytest.raises(FindingParseError):
        parse_guardduty_finding(bad)  # type: ignore[arg-type]
