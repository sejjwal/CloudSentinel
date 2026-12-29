import csv
import io
import json
import re

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.detection import Alert

ALERT_FIELDS = [
    "id",
    "rule_id",
    "title",
    "severity",
    "risk_score",
    "confidence",
    "status",
    "affected_resource",
    "detection_reason",
    "resolution",
    "is_demo",
    "created_at",
    "updated_at",
    "acknowledged_at",
    "resolved_at",
]


def setup_demo(client: TestClient) -> None:
    assert client.post("/api/aws/cloudtrail/ingest").status_code == 200
    assert client.post("/api/aws/guardduty/ingest").status_code == 200
    run = client.post("/api/detections/run")
    assert run.status_code == 200
    assert run.json()["alerts_created"] == 26


def csv_rows(response) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(response.text))
    return list(reader.fieldnames or []), list(reader)


def filename_from(response) -> str:
    header = response.headers["content-disposition"]
    match = re.search(r'attachment; filename="([^"]+)"', header)
    assert match, header
    return match.group(1)


def test_report_catalog_lists_types_and_formats(client: TestClient) -> None:
    response = client.get("/api/reports")
    assert response.status_code == 200, response.text
    body = response.json()
    assert [item["key"] for item in body["reports"]] == [
        "alerts",
        "incidents",
        "posture",
        "assessments",
    ]
    assert body["formats"] == ["json", "csv"]
    assert all(item["name"] and item["description"] for item in body["reports"])
    assert "never include credentials" in body["notice"]


def test_alert_report_exports_json_and_csv_with_mode_isolation(
    client: TestClient, db_session: Session
) -> None:
    setup_demo(client)
    demo_alert = client.get("/api/alerts", params={"limit": 1}).json()["items"][0]
    live_alert = Alert(
        dedup_key="live-only-alert",
        rule_id=demo_alert["rule_id"],
        cloud_event_id=demo_alert["cloud_event_id"],
        title="Live-only alert must not appear in demo exports",
        description="Live record.",
        severity="High",
        risk_score=50.0,
        confidence=0.5,
        status="New",
        detection_reason="Live only.",
        is_demo=False,
    )
    db_session.add(live_alert)
    db_session.commit()

    response = client.get("/api/reports/alerts", params={"format": "json"})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    filename = filename_from(response)
    assert filename.startswith("cloudsentinel-alerts-demo-")
    assert filename.endswith(".json")
    body = response.json()
    assert body["report_type"] == "alerts"
    assert body["mode"] == "demo"
    assert body["demo_data"] is True
    assert "DEMO DATA" in body["notice"]
    assert body["total"] == 26
    assert len(body["alerts"]) == 26
    assert all(item["is_demo"] is True for item in body["alerts"])
    assert live_alert.title not in response.text
    assert "aws_secret" not in response.text.lower()
    assert "secret_access_key" not in response.text.lower()

    csv_response = client.get("/api/reports/alerts", params={"format": "csv"})
    assert csv_response.status_code == 200, csv_response.text
    assert csv_response.headers["content-type"] == "text/csv; charset=utf-8"
    csv_name = filename_from(csv_response)
    assert csv_name.startswith("cloudsentinel-alerts-demo-")
    assert csv_name.endswith(".csv")
    fields, rows = csv_rows(csv_response)
    assert fields == ALERT_FIELDS
    assert len(rows) == 26
    assert all(row["is_demo"] == "true" for row in rows)
    assert live_alert.title not in csv_response.text

    db_session.expire_all()
    audits = (
        db_session.query(AuditLog).filter(AuditLog.action == "report.exported").all()
    )
    assert len(audits) == 2
    assert {audit.entity_type for audit in audits} == {"report"}
    assert {audit.entity_id for audit in audits} == {"alerts"}
    assert {audit.details["format"] for audit in audits} == {"json", "csv"}
    assert all(audit.details["record_count"] == 26 for audit in audits)
    assert all(audit.details["mode"] == "demo" for audit in audits)
    assert all(audit.actor_id is not None for audit in audits)


def test_incident_report_includes_linked_alerts_timeline_and_notes(
    client: TestClient,
) -> None:
    setup_demo(client)
    alert = client.get("/api/alerts", params={"limit": 1}).json()["items"][0]
    created = client.post("/api/incidents", json={"alert_ids": [alert["id"]]})
    assert created.status_code == 201, created.text
    incident = created.json()
    note = client.post(
        f"/api/incidents/{incident['id']}/notes",
        json={"content": "Triage started."},
    )
    assert note.status_code == 201, note.text

    response = client.get("/api/reports/incidents", params={"format": "json"})
    assert response.status_code == 200, response.text
    assert filename_from(response).startswith("cloudsentinel-incidents-demo-")
    body = response.json()
    assert body["report_type"] == "incidents"
    assert body["mode"] == "demo"
    assert body["total"] == 1
    item = body["incidents"][0]
    assert item["reference"] == incident["reference"]
    assert item["alert_ids"] == [alert["id"]]
    assert item["alerts"][0]["id"] == alert["id"]
    assert [entry["event_type"] for entry in item["timeline"]] == [
        "incident_created",
        "note_added",
    ]
    assert item["notes"][0]["content"] == "Triage started."

    csv_response = client.get("/api/reports/incidents", params={"format": "csv"})
    assert csv_response.status_code == 200, csv_response.text
    fields, rows = csv_rows(csv_response)
    assert fields[0] == "id"
    assert "timeline_events" in fields
    assert len(rows) == 1
    assert rows[0]["reference"] == incident["reference"]
    assert rows[0]["alert_ids"] == f"[{alert['id']}]"
    assert rows[0]["timeline_events"] == "2"
    assert rows[0]["notes_count"] == "1"
    assert rows[0]["is_demo"] == "true"


def test_posture_report_exports_all_categories(client: TestClient) -> None:
    response = client.get("/api/reports/posture", params={"format": "json"})
    assert response.status_code == 200, response.text
    assert filename_from(response).startswith("cloudsentinel-posture-demo-")
    body = response.json()
    assert body["report_type"] == "posture"
    assert body["mode"] == "demo"
    assert body["demo_data"] is True
    assert set(body["reports"]) == {"iam", "s3", "cloudtrail"}
    summary = body["summary"]
    assert summary["checks_evaluated"] == 68
    assert summary["checks_passed"] == 37
    assert summary["checks_failed"] == 31
    assert summary["by_category"]["iam"]["checks_failed"] == 16
    assert summary["by_category"]["s3"]["checks_failed"] == 11
    assert summary["by_category"]["cloudtrail"]["checks_failed"] == 4
    assert len(body["reports"]["iam"]["findings"]) == 16

    csv_response = client.get("/api/reports/posture", params={"format": "csv"})
    assert csv_response.status_code == 200, csv_response.text
    fields, rows = csv_rows(csv_response)
    assert fields[0] == "category"
    assert len(rows) == 31
    assert {row["category"] for row in rows} == {"iam", "s3", "cloudtrail"}
    root = next(row for row in rows if row["check_id"] == "IAM-001")
    assert root["resource_type"] == "AWS account"
    assert json.loads(root["evidence"])["root_mfa_enabled"] is False
    assert root["remediation"]


def test_assessment_report_exports_latest_or_selected_assessment(
    client: TestClient,
) -> None:
    setup_demo(client)
    missing = client.get("/api/reports/assessments")
    assert missing.status_code == 404
    assert "Run an assessment first" in missing.json()["detail"]

    full = client.post("/api/compliance/assessments")
    assert full.status_code == 201, full.text
    full_id = full.json()["id"]
    ops = client.post("/api/compliance/assessments", json={"scope": "operations"})
    assert ops.status_code == 201, ops.text
    ops_id = ops.json()["id"]

    latest = client.get("/api/reports/assessments", params={"format": "json"})
    assert latest.status_code == 200, latest.text
    assert filename_from(latest).startswith("cloudsentinel-assessments-demo-")
    body = latest.json()
    assert body["report_type"] == "assessments"
    assert body["mode"] == "demo"
    assert body["disclaimer"]
    assessment = body["assessment"]
    assert assessment["id"] == ops_id
    assert assessment["scope"] == "operations"
    assert assessment["summary"]["total"] == 4
    assert len(assessment["checks"]) == 4

    selected = client.get(
        "/api/reports/assessments",
        params={"format": "csv", "assessment_id": full_id},
    )
    assert selected.status_code == 200, selected.text
    fields, rows = csv_rows(selected)
    assert fields[0] == "assessment_id"
    assert len(rows) == 30
    assert {row["assessment_id"] for row in rows} == {str(full_id)}
    cis_root = next(
        row for row in rows if row["framework"] == "CIS" and row["control_id"] == "1.05"
    )
    assert cis_root["result"] == "Fail"
    assert cis_root["risk_level"] == "Critical"
    assert cis_root["automated"] == "true"
    assert json.loads(cis_root["evidence"])["source"] == "posture"

    unknown = client.get("/api/reports/assessments", params={"assessment_id": 999999})
    assert unknown.status_code == 404


def test_csv_export_neutralizes_formula_cells(
    client: TestClient, db_session: Session
) -> None:
    setup_demo(client)
    demo_alert = client.get("/api/alerts", params={"limit": 1}).json()["items"][0]
    formulas = [
        "=1+1",
        "+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)",
    ]
    for index, title in enumerate(formulas):
        db_session.add(
            Alert(
                dedup_key=f"formula-alert-{index}",
                rule_id=demo_alert["rule_id"],
                cloud_event_id=demo_alert["cloud_event_id"],
                title=title,
                description="Formula text for CSV hardening test.",
                severity="Low",
                risk_score=10.0,
                confidence=0.5,
                status="New",
                detection_reason="Formula test.",
                is_demo=True,
            )
        )
    db_session.commit()

    csv_response = client.get("/api/reports/alerts", params={"format": "csv"})
    assert csv_response.status_code == 200, csv_response.text
    _, rows = csv_rows(csv_response)
    titles = {row["title"] for row in rows}
    for title in formulas:
        assert f"'{title}" in titles
        assert title not in titles
    assert any(
        row["id"] == str(demo_alert["id"]) and row["title"] == demo_alert["title"]
        for row in rows
    )
    assert not any(row["title"].startswith(("=", "+", "-", "@")) for row in rows)

    json_response = client.get("/api/reports/alerts", params={"format": "json"})
    assert json_response.status_code == 200, json_response.text
    json_titles = {item["title"] for item in json_response.json()["alerts"]}
    assert set(formulas) <= json_titles


def test_report_validation_errors(client: TestClient) -> None:
    assert client.get("/api/reports/unknown").status_code == 404
    assert (
        client.get("/api/reports/alerts", params={"format": "xml"}).status_code == 422
    )
    assert (
        client.get("/api/reports/posture", params={"format": "pdf"}).status_code == 422
    )
    assert (
        client.get("/api/reports/alerts", params={"assessment_id": 0}).status_code
        == 422
    )
