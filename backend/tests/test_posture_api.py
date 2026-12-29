from collections import Counter

from fastapi.testclient import TestClient

from app.api import aws as aws_api
from app.services.errors import AwsNotConfiguredError, AwsRequestError


def test_iam_report_endpoint_returns_demo_analysis(client: TestClient) -> None:
    response = client.get("/api/aws/iam")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["category"] == "iam"
    assert body["mode"] == "demo"
    assert body["is_demo"] is True
    assert body["account_id"] == "111122223333"
    assert body["region"] == "us-east-1"
    assert body["generated_at"].startswith("2026-12-20T14:00:00")
    assert body["summary"] == {
        "checks_evaluated": 36,
        "checks_passed": 20,
        "checks_failed": 16,
        "by_severity": {
            "Critical": 1,
            "High": 8,
            "Medium": 7,
            "Low": 0,
            "Informational": 0,
        },
    }
    findings = body["findings"]
    assert len(findings) == 16
    assert Counter(finding["check_id"] for finding in findings) == {
        "IAM-001": 1,
        "IAM-002": 1,
        "IAM-003": 3,
        "IAM-004": 3,
        "IAM-005": 1,
        "IAM-006": 2,
        "IAM-007": 4,
        "IAM-008": 1,
    }
    for finding in findings:
        assert finding["category"] == "iam"
        assert finding["evidence"]
        assert finding["description"]
        assert finding["remediation"]
    assert "secret" not in response.text.lower()


def test_s3_report_endpoint_returns_demo_analysis(client: TestClient) -> None:
    response = client.get("/api/aws/s3")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["category"] == "s3"
    assert body["mode"] == "demo"
    assert body["is_demo"] is True
    assert body["summary"] == {
        "checks_evaluated": 24,
        "checks_passed": 13,
        "checks_failed": 11,
        "by_severity": {
            "Critical": 1,
            "High": 3,
            "Medium": 5,
            "Low": 2,
            "Informational": 0,
        },
    }
    assert len(body["findings"]) == 11
    critical = [finding for finding in body["findings"] if finding["severity"] == "Critical"]
    assert len(critical) == 1
    assert critical[0]["check_id"] == "S3-003"
    assert critical[0]["resource"] == "cloudsentinel-demo-public-bucket"


def test_cloudtrail_configuration_endpoint_returns_demo_analysis(client: TestClient) -> None:
    response = client.get("/api/aws/cloudtrail/configuration")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["category"] == "cloudtrail"
    assert body["mode"] == "demo"
    assert body["is_demo"] is True
    assert body["summary"] == {
        "checks_evaluated": 8,
        "checks_passed": 4,
        "checks_failed": 4,
        "by_severity": {
            "Critical": 0,
            "High": 1,
            "Medium": 3,
            "Low": 0,
            "Informational": 0,
        },
    }
    assert {(finding["check_id"], finding["resource"]) for finding in body["findings"]} == {
        ("CT-001", "cloudsentinel-demo-trail"),
        ("CT-002", "cloudsentinel-demo-trail"),
        ("CT-003", "cloudsentinel-demo-trail"),
        ("CT-004", "cloudsentinel-org-trail"),
    }


def test_posture_endpoints_map_service_errors(client: TestClient, monkeypatch) -> None:
    def not_configured():
        raise AwsNotConfiguredError("AWS credentials are not configured for live mode.")

    monkeypatch.setattr(aws_api, "get_iam_report", not_configured)
    iam_response = client.get("/api/aws/iam")
    assert iam_response.status_code == 503
    assert "credentials" in iam_response.json()["detail"]

    def request_failed():
        raise AwsRequestError("AWS S3 request failed (AccessDenied).")

    monkeypatch.setattr(aws_api, "get_s3_report", request_failed)
    s3_response = client.get("/api/aws/s3")
    assert s3_response.status_code == 502
    assert "AccessDenied" in s3_response.json()["detail"]

    def cloudtrail_failed():
        raise AwsRequestError("AWS CloudTrail request failed.")

    monkeypatch.setattr(aws_api, "get_cloudtrail_configuration_report", cloudtrail_failed)
    ct_response = client.get("/api/aws/cloudtrail/configuration")
    assert ct_response.status_code == 502
