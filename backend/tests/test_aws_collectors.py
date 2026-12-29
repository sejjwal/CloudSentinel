import json

from botocore.stub import ANY, Stubber
from moto import mock_aws

from app.aws.client import get_boto3_session
from app.aws.cloudtrail import fetch_cloudtrail_events
from app.aws.guardduty import fetch_guardduty_findings
from app.aws.identity import get_caller_identity
from app.services.demo import load_demo_guardduty_findings


@mock_aws
def test_sts_identity_is_read_only_and_moto_backed() -> None:
    identity = get_caller_identity()
    assert identity["Account"] == "123456789012"
    assert "123456789012" in identity["Arn"]


@mock_aws
def test_cloudtrail_collector_uses_read_only_lookup_events() -> None:
    session = get_boto3_session()
    s3 = session.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="cloudsentinel-demo-logs")
    cloudtrail = session.client("cloudtrail", region_name="us-east-1")
    cloudtrail.create_trail(Name="demo-trail", S3BucketName="cloudsentinel-demo-logs")

    # Moto implements trail management but not lookup_events, so the read call
    # is verified with a botocore Stubber against the Moto-backed client.
    with Stubber(cloudtrail) as stubber:
        stubber.add_response(
            "lookup_events",
            {"Events": []},
            {"StartTime": ANY, "EndTime": ANY, "MaxResults": ANY},
        )
        records = fetch_cloudtrail_events(days=1, max_events=10, client=cloudtrail)
    assert records == []

    sample = {"EventId": "e1", "EventName": "ConsoleLogin", "CloudTrailEvent": "{}"}
    with Stubber(cloudtrail) as stubber:
        stubber.add_response(
            "lookup_events",
            {"Events": [sample]},
            {"StartTime": ANY, "EndTime": ANY, "MaxResults": ANY},
        )
        records = fetch_cloudtrail_events(days=1, max_events=10, client=cloudtrail)
    assert records == [sample]


@mock_aws
def test_guardduty_collector_returns_empty_without_detector() -> None:
    session = get_boto3_session()
    guardduty = session.client("guardduty", region_name="us-east-1")
    assert fetch_guardduty_findings(client=guardduty) == []


@mock_aws
def test_guardduty_collector_reads_findings_from_detector() -> None:
    session = get_boto3_session()
    guardduty = session.client("guardduty", region_name="us-east-1")
    detector_id = guardduty.create_detector(Enable=True)["DetectorId"]
    finding = load_demo_guardduty_findings()[0]

    class FindingSource:
        """Uses the real Moto client for list_detectors; Moto cannot seed findings."""

        def __init__(self, real_client) -> None:
            self._client = real_client

        def list_detectors(self):
            return self._client.list_detectors()

        def list_findings(self, **kwargs):
            assert kwargs["DetectorId"] == detector_id
            assert kwargs["FindingCriteria"]["Criterion"]["service.archived"]["Eq"] == ["false"]
            return {"FindingIds": [finding["Id"]]}

        def get_findings(self, **kwargs):
            assert kwargs["FindingIds"] == [finding["Id"]]
            return {"Findings": [finding]}

    results = fetch_guardduty_findings(client=FindingSource(guardduty), max_findings=10)
    assert len(results) == 1
    assert results[0]["Id"] == finding["Id"]
    assert results[0]["Type"] == "UnauthorizedAccess:EC2/SSHBruteForce"


@mock_aws
def test_guardduty_collector_respects_max_findings() -> None:
    session = get_boto3_session()
    guardduty = session.client("guardduty", region_name="us-east-1")
    detector_id = guardduty.create_detector(Enable=True)["DetectorId"]
    findings = load_demo_guardduty_findings()

    class FindingSource:
        def list_detectors(self):
            return {"DetectorIds": [detector_id]}

        def list_findings(self, **kwargs):
            return {"FindingIds": [item["Id"] for item in findings]}

        def get_findings(self, **kwargs):
            wanted = set(kwargs["FindingIds"])
            return {"Findings": [item for item in findings if item["Id"] in wanted]}

    results = fetch_guardduty_findings(client=FindingSource(), max_findings=2)
    assert len(results) == 2


def test_demo_fixtures_have_demo_label_and_are_synthetic() -> None:
    from app.services.demo import (
        CLOUDTRAIL_CONFIG_FILE,
        CLOUDTRAIL_FILE,
        GUARDDUTY_FILE,
        IAM_FILE,
        S3_FILE,
        SAMPLE_DATA_DIR,
    )

    for filename in (CLOUDTRAIL_FILE, GUARDDUTY_FILE, IAM_FILE, S3_FILE, CLOUDTRAIL_CONFIG_FILE):
        data = json.loads((SAMPLE_DATA_DIR / filename).read_text(encoding="utf-8"))
        assert "DEMO DATA" in data["_label"].upper()
        assert data["account_id"] == "111122223333"
