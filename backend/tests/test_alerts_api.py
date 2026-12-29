from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.detections.engine import seed_rules
from app.models.audit import AuditLog
from app.models.detection import Alert, AlertStatusHistory
from app.models.telemetry import AwsAccount, GuardDutyFinding


def create_demo_alerts(client: TestClient) -> None:
    assert client.post("/api/aws/cloudtrail/ingest").status_code == 200
    assert client.post("/api/aws/guardduty/ingest").status_code == 200
    run = client.post("/api/detections/run")
    assert run.status_code == 200
    assert run.json()["alerts_created"] == 26


def first_alert_id(client: TestClient) -> int:
    items = client.get("/api/alerts", params={"limit": 1}).json()["items"]
    assert items
    return int(items[0]["id"])


def test_list_alerts_filters_and_pagination(client: TestClient) -> None:
    create_demo_alerts(client)

    page = client.get("/api/alerts", params={"limit": 10, "offset": 0}).json()
    assert page["total"] == 26
    assert len(page["items"]) == 10
    assert page["limit"] == 10
    assert page["offset"] == 0
    assert all(item["is_demo"] is True for item in page["items"])
    assert all("status_history" not in item for item in page["items"])
    times = [item["created_at"] for item in page["items"]]
    assert times == sorted(times, reverse=True)

    page2 = client.get("/api/alerts", params={"limit": 10, "offset": 10}).json()
    assert page2["items"][0]["id"] != page["items"][0]["id"]

    new_alerts = client.get("/api/alerts", params={"status": "New"}).json()
    assert new_alerts["total"] == 26
    assert client.get("/api/alerts", params={"status": "Resolved"}).json()["total"] == 0

    critical = client.get("/api/alerts", params={"severity": "Critical"}).json()
    assert critical["total"] > 0
    assert all(item["severity"] == "Critical" for item in critical["items"])

    rule_alerts = client.get("/api/alerts", params={"rule_id": "RULE-008"}).json()
    assert rule_alerts["total"] == 3
    assert all(item["rule_id"] == "RULE-008" for item in rule_alerts["items"])

    root = client.get("/api/alerts", params={"q": "Root account"}).json()
    assert root["total"] == 2

    assert client.get("/api/alerts", params={"limit": 0}).status_code == 422
    assert client.get("/api/alerts", params={"limit": 500}).status_code == 422
    assert client.get("/api/alerts", params={"offset": -1}).status_code == 422


def test_alert_detail_includes_initial_status_history(client: TestClient) -> None:
    create_demo_alerts(client)
    alert_id = first_alert_id(client)

    response = client.get(f"/api/alerts/{alert_id}")
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["id"] == alert_id
    assert body["status"] == "New"
    assert body["resolution"] is None
    assert body["acknowledged_at"] is None
    assert body["resolved_at"] is None
    assert body["is_demo"] is True
    assert len(body["status_history"]) == 1
    initial = body["status_history"][0]
    assert initial["from_status"] is None
    assert initial["to_status"] == "New"
    assert initial["changed_by"] is None
    assert initial["note"] == "Alert created by the detection engine."
    assert initial["changed_at"] is not None

    assert client.get("/api/alerts/999999").status_code == 404


def test_status_workflow_records_history_and_audit(
    client: TestClient, db_session: Session
) -> None:
    create_demo_alerts(client)
    alert_id = first_alert_id(client)
    original = client.get(f"/api/alerts/{alert_id}").json()
    assert original["status"] == "New"

    ack = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Acknowledged", "note": "Taking ownership."},
    )
    assert ack.status_code == 200, ack.text
    ack_body = ack.json()
    assert ack_body["status"] == "Acknowledged"
    assert ack_body["acknowledged_at"] is not None
    assert ack_body["resolved_at"] is None
    assert len(ack_body["status_history"]) == 2
    ack_row = ack_body["status_history"][-1]
    assert ack_row["from_status"] == "New"
    assert ack_row["to_status"] == "Acknowledged"
    assert ack_row["note"] == "Taking ownership."
    assert ack_row["changed_by"] is not None
    ack_time = ack_body["acknowledged_at"]

    investigating = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Investigating"},
    )
    assert investigating.status_code == 200
    inv_body = investigating.json()
    assert inv_body["status"] == "Investigating"
    assert inv_body["acknowledged_at"] == ack_time
    assert len(inv_body["status_history"]) == 3
    inv_row = inv_body["status_history"][-1]
    assert (inv_row["from_status"], inv_row["to_status"]) == ("Acknowledged", "Investigating")
    assert inv_row["note"] is None

    missing_note = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "Resolved"}
    )
    assert missing_note.status_code == 422
    blank_note = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "Resolved", "note": "   "}
    )
    assert blank_note.status_code == 422
    assert client.get(f"/api/alerts/{alert_id}").json()["status"] == "Investigating"

    resolve_note = "Key deactivated and owner notified."
    resolved = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Resolved", "note": resolve_note},
    )
    assert resolved.status_code == 200
    res_body = resolved.json()
    assert res_body["status"] == "Resolved"
    assert res_body["resolved_at"] is not None
    assert res_body["resolution"] == resolve_note
    assert len(res_body["status_history"]) == 4

    invalid = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "Acknowledged"}
    )
    assert invalid.status_code == 409
    assert "Cannot change alert status" in invalid.json()["detail"]

    same = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Resolved", "note": "Again."},
    )
    assert same.status_code == 409
    assert "already in status" in same.json()["detail"]

    bad_status = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "Closed"}
    )
    assert bad_status.status_code == 422

    reopened = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Investigating", "note": "New evidence found."},
    )
    assert reopened.status_code == 200
    reopened_body = reopened.json()
    assert reopened_body["status"] == "Investigating"
    assert reopened_body["resolved_at"] is None
    assert reopened_body["resolution"] is None
    assert reopened_body["acknowledged_at"] == ack_time
    assert len(reopened_body["status_history"]) == 5

    db_session.expire_all()
    logs = (
        db_session.query(AuditLog)
        .filter(
            AuditLog.action == "alert.status_changed",
            AuditLog.entity_id == str(alert_id),
        )
        .order_by(AuditLog.id)
        .all()
    )
    assert len(logs) == 4
    assert [
        (log.details["from_status"], log.details["to_status"]) for log in logs
    ] == [
        ("New", "Acknowledged"),
        ("Acknowledged", "Investigating"),
        ("Investigating", "Resolved"),
        ("Resolved", "Investigating"),
    ]
    assert all(log.entity_type == "alert" for log in logs)
    assert all(log.actor_id is not None and log.actor_username == "test-admin" for log in logs)
    assert all(log.occurred_at is not None for log in logs)
    assert logs[0].details["note"] == "Taking ownership."
    assert logs[2].details["note"] == resolve_note
    assert logs[2].details["rule_id"] == original["rule_id"]
    assert logs[3].details["note"] == "New evidence found."

    history_rows = (
        db_session.query(AlertStatusHistory)
        .filter(AlertStatusHistory.alert_id == alert_id)
        .order_by(AlertStatusHistory.id)
        .all()
    )
    assert [row.to_status for row in history_rows] == [
        "New",
        "Acknowledged",
        "Investigating",
        "Resolved",
        "Investigating",
    ]
    assert [row.from_status for row in history_rows] == [
        None,
        "New",
        "Acknowledged",
        "Investigating",
        "Resolved",
    ]

    filtered = client.get("/api/alerts", params={"status": "Investigating"}).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["id"] == alert_id


def test_false_positive_flow_requires_note_and_is_audited(
    client: TestClient, db_session: Session
) -> None:
    create_demo_alerts(client)
    alert_id = first_alert_id(client)

    no_note = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "False Positive"}
    )
    assert no_note.status_code == 422

    investigating = client.patch(
        f"/api/alerts/{alert_id}/status", json={"status": "Investigating"}
    )
    assert investigating.status_code == 200
    assert investigating.json()["acknowledged_at"] is not None

    false_positive = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "False Positive", "note": "Synthetic demo activity."},
    )
    assert false_positive.status_code == 200
    body = false_positive.json()
    assert body["status"] == "False Positive"
    assert body["resolution"] == "Synthetic demo activity."
    assert body["resolved_at"] is None
    assert len(body["status_history"]) == 3

    reopened = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "Investigating", "note": "Reopened after review."},
    )
    assert reopened.status_code == 200
    assert reopened.json()["resolution"] is None
    assert reopened.json()["status"] == "Investigating"

    db_session.expire_all()
    logs = (
        db_session.query(AuditLog)
        .filter(AuditLog.entity_id == str(alert_id))
        .order_by(AuditLog.id)
        .all()
    )
    assert [
        (log.details["from_status"], log.details["to_status"]) for log in logs
    ] == [
        ("New", "Investigating"),
        ("Investigating", "False Positive"),
        ("False Positive", "Investigating"),
    ]


def test_unknown_alert_returns_404_and_writes_no_audit(
    client: TestClient, db_session: Session
) -> None:
    assert client.get("/api/alerts/99999").status_code == 404
    response = client.patch("/api/alerts/99999/status", json={"status": "Acknowledged"})
    assert response.status_code == 404
    assert "Alert not found" in response.json()["detail"]

    db_session.expire_all()
    assert db_session.query(AuditLog).count() == 0


def test_alerts_from_other_mode_are_not_visible(
    client: TestClient, db_session: Session
) -> None:
    seed_rules(db_session)
    account = AwsAccount(
        account_id="222233334444", region="us-east-1", mode="live", is_demo=False
    )
    db_session.add(account)
    db_session.flush()
    finding = GuardDutyFinding(
        account_id=account.id,
        finding_id="live-gd-0001",
        finding_type="Test:Live/Finding",
        title="Live finding",
        description="Synthetic live-mode row for mode isolation test.",
        severity=5.0,
        severity_label="Medium",
        status="ACTIVE",
        is_demo=False,
    )
    db_session.add(finding)
    db_session.flush()
    alert = Alert(
        dedup_key="RULE-008:finding:live-test",
        rule_id="RULE-008",
        guardduty_finding_id=finding.id,
        title="Live alert",
        description="Live alert for mode isolation test.",
        severity="High",
        risk_score=75.0,
        confidence=0.7,
        status="New",
        detection_reason="Synthetic live-mode alert.",
        is_demo=False,
    )
    db_session.add(alert)
    db_session.commit()
    live_alert_id = alert.id

    assert client.get("/api/alerts").json()["total"] == 0
    assert client.get(f"/api/alerts/{live_alert_id}").status_code == 404
    response = client.patch(
        f"/api/alerts/{live_alert_id}/status", json={"status": "Acknowledged"}
    )
    assert response.status_code == 404

    db_session.expire_all()
    assert db_session.query(AuditLog).count() == 0
