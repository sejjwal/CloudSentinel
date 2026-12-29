from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.detections.engine import seed_rules
from app.models.audit import AuditLog
from app.models.detection import Alert
from app.models.incident import Incident, IncidentTimeline, InvestigationNote
from app.models.telemetry import AwsAccount, GuardDutyFinding

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


def setup_demo_alerts(client: TestClient) -> None:
    assert client.post("/api/aws/cloudtrail/ingest").status_code == 200
    assert client.post("/api/aws/guardduty/ingest").status_code == 200
    run = client.post("/api/detections/run")
    assert run.status_code == 200
    assert run.json()["alerts_created"] == 26


def demo_alert_ids(client: TestClient, limit: int = 5) -> list[int]:
    items = client.get("/api/alerts", params={"limit": limit}).json()["items"]
    assert len(items) == limit
    return [int(item["id"]) for item in items]


def create_incident(client: TestClient, alert_ids: list[int], **extra) -> dict:
    response = client.post("/api/incidents", json={"alert_ids": alert_ids, **extra})
    assert response.status_code == 201, response.text
    return response.json()


def test_create_incident_from_alert_and_list_filters(
    client: TestClient, db_session: Session
) -> None:
    setup_demo_alerts(client)
    alert = client.get("/api/alerts", params={"limit": 1}).json()["items"][0]
    alert_id = int(alert["id"])

    response = client.post("/api/incidents", json={"alert_ids": [alert_id]})
    assert response.status_code == 201, response.text
    body = response.json()

    assert body["reference"] == "INC-000001"
    assert body["status"] == "Detection"
    assert body["severity"] == alert["severity"]
    assert body["title"] == alert["title"]
    assert body["description"] == f"Opened from alert #{alert_id}: {alert['detection_reason']}"
    assert body["is_demo"] is True
    assert body["alert_ids"] == [alert_id]
    assert body["owner_id"] is None
    assert body["resolution_details"] is None
    assert body["closed_at"] is None
    assert [item["id"] for item in body["alerts"]] == [alert_id]
    assert body["alerts"][0]["rule_id"] == alert["rule_id"]
    assert body["notes"] == []
    assert len(body["timeline"]) == 1
    assert body["timeline"][0]["event_type"] == "incident_created"
    assert f"#{alert_id}" in body["timeline"][0]["description"]
    assert body["timeline"][0]["actor_id"] is not None
    incident_id = int(body["id"])

    # The source alert status does not change when an incident is opened.
    assert client.get(f"/api/alerts/{alert_id}").json()["status"] == "New"

    duplicate = client.post("/api/incidents", json={"alert_ids": [alert_id]})
    assert duplicate.status_code == 409
    assert "INC-000001" in duplicate.json()["detail"]

    missing = client.post("/api/incidents", json={"alert_ids": [999999]})
    assert missing.status_code == 404
    assert "#999999" in missing.json()["detail"]

    assert client.post("/api/incidents", json={"alert_ids": []}).status_code == 422
    assert client.post("/api/incidents", json={"alert_ids": [-1]}).status_code == 422
    assert (
        client.post("/api/incidents", json={"alert_ids": [999999], "severity": "Bogus"}).status_code
        == 422
    )

    other_alert_id = next(
        item_id for item_id in demo_alert_ids(client, 10) if item_id != alert_id
    )
    second = create_incident(client, [other_alert_id])
    assert second["reference"] == "INC-000002"

    listing = client.get("/api/incidents").json()
    assert listing["total"] == 2
    assert [item["id"] for item in listing["items"]] == [second["id"], incident_id]
    assert listing["items"][1]["alert_ids"] == [alert_id]

    page = client.get("/api/incidents", params={"limit": 1, "offset": 0}).json()
    assert page["total"] == 2
    assert len(page["items"]) == 1
    assert page["limit"] == 1 and page["offset"] == 0

    assert client.get("/api/incidents", params={"status": "Detection"}).json()["total"] == 2
    assert client.get("/api/incidents", params={"status": "Triage"}).json()["total"] == 0

    by_severity = client.get(
        "/api/incidents", params={"severity": alert["severity"]}
    ).json()
    assert incident_id in [item["id"] for item in by_severity["items"]]

    by_alert = client.get("/api/incidents", params={"alert_id": alert_id}).json()
    assert by_alert["total"] == 1
    assert by_alert["items"][0]["id"] == incident_id

    by_reference = client.get("/api/incidents", params={"q": "INC-000001"}).json()
    assert by_reference["total"] == 1
    assert by_reference["items"][0]["id"] == incident_id

    assert client.get("/api/incidents", params={"limit": 0}).status_code == 422
    assert client.get("/api/incidents", params={"limit": 500}).status_code == 422
    assert client.get("/api/incidents", params={"offset": -1}).status_code == 422
    assert client.get("/api/incidents/999999").status_code == 404

    db_session.expire_all()
    created_logs = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "incident.created")
        .order_by(AuditLog.id)
        .all()
    )
    assert len(created_logs) == 2
    first_log = created_logs[0]
    assert first_log.entity_type == "incident"
    assert first_log.entity_id == str(incident_id)
    assert first_log.details["reference"] == "INC-000001"
    assert first_log.details["alert_ids"] == [alert_id]
    assert first_log.details["status"] == "Detection"
    assert first_log.details["severity"] == alert["severity"]
    assert first_log.actor_id is not None
    assert first_log.actor_username == "test-admin"
    assert first_log.occurred_at is not None


def test_incident_workflow_stages_timeline_and_audit(
    client: TestClient, db_session: Session
) -> None:
    setup_demo_alerts(client)
    alert_id = demo_alert_ids(client, 1)[0]
    incident = create_incident(
        client,
        [alert_id],
        title="Suspicious root activity",
        description="Custom incident description.",
    )
    incident_id = int(incident["id"])
    assert incident["title"] == "Suspicious root activity"
    assert incident["description"] == "Custom incident description."

    skip = client.patch(
        f"/api/incidents/{incident_id}/status", json={"status": "Investigation"}
    )
    assert skip.status_code == 409
    assert "Cannot change incident status from 'Detection' to 'Investigation'." in skip.json()[
        "detail"
    ]
    assert client.get(f"/api/incidents/{incident_id}").json()["status"] == "Detection"

    triage = client.patch(
        f"/api/incidents/{incident_id}/status", json={"status": "Triage"}
    )
    assert triage.status_code == 200, triage.text
    triage_body = triage.json()
    assert triage_body["status"] == "Triage"
    assert len(triage_body["timeline"]) == 2
    assert triage_body["timeline"][-1]["event_type"] == "status_changed"
    assert "Detection to Triage" in triage_body["timeline"][-1]["description"]

    investigating = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Investigation", "note": "Reviewing CloudTrail events."},
    )
    assert investigating.status_code == 200
    investigating_body = investigating.json()
    assert investigating_body["status"] == "Investigation"
    assert len(investigating_body["timeline"]) == 3
    assert "Reviewing CloudTrail events." in investigating_body["timeline"][-1]["description"]

    no_containment_note = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Containment Recommendation"},
    )
    assert no_containment_note.status_code == 422
    blank_containment_note = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Containment Recommendation", "note": "   "},
    )
    assert blank_containment_note.status_code == 422
    assert client.get(f"/api/incidents/{incident_id}").json()["status"] == "Investigation"

    containment_note = "Recommend disabling access key AKIADEMOEXAMPLE00004 after approval."
    containment = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Containment Recommendation", "note": containment_note},
    )
    assert containment.status_code == 200
    containment_body = containment.json()
    assert containment_body["status"] == "Containment Recommendation"
    assert containment_body["resolution_details"] is None
    assert containment_body["closed_at"] is None
    assert len(containment_body["timeline"]) == 4
    assert containment_note in containment_body["timeline"][-1]["description"]
    # A recommendation is only recorded. The alert and its resource are not changed.
    assert client.get(f"/api/alerts/{alert_id}").json()["status"] == "New"

    no_resolution_note = client.patch(
        f"/api/incidents/{incident_id}/status", json={"status": "Resolution"}
    )
    assert no_resolution_note.status_code == 422
    assert (
        client.get(f"/api/incidents/{incident_id}").json()["status"]
        == "Containment Recommendation"
    )

    resolution_note = "Access key deactivated and owner confirmed the change."
    resolution = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Resolution", "note": resolution_note},
    )
    assert resolution.status_code == 200
    resolution_body = resolution.json()
    assert resolution_body["status"] == "Resolution"
    assert resolution_body["resolution_details"] == resolution_note
    assert resolution_body["closed_at"] is None
    assert len(resolution_body["timeline"]) == 5

    closure = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Closure", "note": "Closing after follow-up."},
    )
    assert closure.status_code == 200
    closure_body = closure.json()
    assert closure_body["status"] == "Closure"
    assert closure_body["closed_at"] is not None
    assert closure_body["resolution_details"] == resolution_note
    assert len(closure_body["timeline"]) == 6

    from_closure_to_resolution = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Resolution", "note": "Again."},
    )
    assert from_closure_to_resolution.status_code == 409
    same_status = client.patch(
        f"/api/incidents/{incident_id}/status", json={"status": "Closure"}
    )
    assert same_status.status_code == 409
    assert "already in status 'Closure'" in same_status.json()["detail"]
    assert (
        client.patch(
            f"/api/incidents/{incident_id}/status", json={"status": "Closed"}
        ).status_code
        == 422
    )

    reopened = client.patch(
        f"/api/incidents/{incident_id}/status",
        json={"status": "Investigation", "note": "New evidence found."},
    )
    assert reopened.status_code == 200
    reopened_body = reopened.json()
    assert reopened_body["status"] == "Investigation"
    assert reopened_body["closed_at"] is None
    assert reopened_body["resolution_details"] is None
    assert len(reopened_body["timeline"]) == 7
    assert reopened_body["notes"] == []

    db_session.expire_all()
    logs = (
        db_session.query(AuditLog)
        .filter(
            AuditLog.entity_type == "incident",
            AuditLog.entity_id == str(incident_id),
        )
        .order_by(AuditLog.id)
        .all()
    )
    assert [log.action for log in logs] == ["incident.created"] + [
        "incident.status_changed"
    ] * 6
    assert [
        (log.details["from_status"], log.details["to_status"]) for log in logs[1:]
    ] == [
        ("Detection", "Triage"),
        ("Triage", "Investigation"),
        ("Investigation", "Containment Recommendation"),
        ("Containment Recommendation", "Resolution"),
        ("Resolution", "Closure"),
        ("Closure", "Investigation"),
    ]
    assert logs[1].details["note"] is None
    assert logs[2].details["note"] == "Reviewing CloudTrail events."
    assert logs[3].details["note"] == containment_note
    assert logs[4].details["note"] == resolution_note
    assert logs[5].details["note"] == "Closing after follow-up."
    assert logs[6].details["note"] == "New evidence found."
    assert all(log.details["reference"] == "INC-000001" for log in logs)
    assert all(log.actor_id is not None and log.actor_username == "test-admin" for log in logs)

    timeline_rows = (
        db_session.query(IncidentTimeline)
        .filter(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.id)
        .all()
    )
    assert len(timeline_rows) == 7
    assert timeline_rows[0].event_type == "incident_created"
    assert all(row.event_type == "status_changed" for row in timeline_rows[1:])
    assert all(row.description for row in timeline_rows)

    detail = client.get(f"/api/incidents/{incident_id}").json()
    assert len(detail["timeline"]) == 7
    assert detail["status"] == "Investigation"


def test_incident_notes_linking_alerts_and_multi_alert_creation(
    client: TestClient, db_session: Session
) -> None:
    setup_demo_alerts(client)
    first, second, third, fourth, fifth = demo_alert_ids(client, 5)
    incident = create_incident(client, [first])
    incident_id = int(incident["id"])

    note = client.post(
        f"/api/incidents/{incident_id}/notes",
        json={"content": "  Checking CloudTrail for related events.  "},
    )
    assert note.status_code == 201, note.text
    note_body = note.json()
    assert note_body["content"] == "Checking CloudTrail for related events."
    assert note_body["incident_id"] == incident_id
    assert note_body["author_id"] is not None
    assert note_body["created_at"] is not None

    assert (
        client.post(
            f"/api/incidents/{incident_id}/notes", json={"content": "   "}
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/incidents/{incident_id}/notes", json={"content": "x" * 4001}
        ).status_code
        == 422
    )
    assert (
        client.post("/api/incidents/999999/notes", json={"content": "Orphan note"}).status_code
        == 404
    )

    detail = client.get(f"/api/incidents/{incident_id}").json()
    assert len(detail["notes"]) == 1
    assert detail["notes"][0]["content"] == "Checking CloudTrail for related events."
    assert len(detail["timeline"]) == 2
    assert detail["timeline"][-1]["event_type"] == "note_added"
    assert "Checking CloudTrail for related events." in detail["timeline"][-1]["description"]

    linked = client.post(
        f"/api/incidents/{incident_id}/alerts", json={"alert_ids": [second]}
    )
    assert linked.status_code == 200, linked.text
    linked_body = linked.json()
    assert sorted(linked_body["alert_ids"]) == sorted([first, second])
    assert sorted(item["id"] for item in linked_body["alerts"]) == sorted([first, second])
    assert len(linked_body["timeline"]) == 3
    assert linked_body["timeline"][-1]["event_type"] == "alerts_linked"
    assert f"#{second}" in linked_body["timeline"][-1]["description"]

    same_incident = client.post(
        f"/api/incidents/{incident_id}/alerts", json={"alert_ids": [second]}
    )
    assert same_incident.status_code == 409
    assert "already linked to this incident" in same_incident.json()["detail"]

    other_incident = create_incident(client, [third])
    conflict = client.post(
        f"/api/incidents/{other_incident['id']}/alerts", json={"alert_ids": [second]}
    )
    assert conflict.status_code == 409
    assert "INC-000001" in conflict.json()["detail"]

    assert (
        client.post(
            f"/api/incidents/{incident_id}/alerts", json={"alert_ids": [999999]}
        ).status_code
        == 404
    )
    assert (
        client.post("/api/incidents/999999/alerts", json={"alert_ids": [fourth]}).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/incidents/{incident_id}/alerts", json={"alert_ids": []}
        ).status_code
        == 422
    )

    multi = create_incident(client, [fourth, fifth])
    assert multi["reference"] == "INC-000003"
    alert_rows = {
        int(item["id"]): item
        for item in client.get("/api/alerts", params={"limit": 200}).json()["items"]
    }
    expected_severity = min(
        [alert_rows[fourth]["severity"], alert_rows[fifth]["severity"]],
        key=lambda value: SEVERITY_RANK[value],
    )
    assert multi["severity"] == expected_severity
    assert sorted(multi["alert_ids"]) == sorted([fourth, fifth])
    assert len(multi["alerts"]) == 2
    assert "(+1 more)" in multi["title"]
    assert "Opened from 2 alerts:" in multi["description"]
    assert len(multi["timeline"]) == 1
    assert multi["timeline"][0]["event_type"] == "incident_created"
    assert f"#{fourth}" in multi["timeline"][0]["description"]
    assert f"#{fifth}" in multi["timeline"][0]["description"]

    db_session.expire_all()
    logs = (
        db_session.query(AuditLog)
        .filter(AuditLog.entity_type == "incident")
        .order_by(AuditLog.id)
        .all()
    )
    assert [log.action for log in logs] == [
        "incident.created",
        "incident.note_added",
        "incident.alerts_linked",
        "incident.created",
        "incident.created",
    ]
    note_log = logs[1]
    assert note_log.details["note_id"] == note_body["id"]
    assert note_log.details["reference"] == "INC-000001"
    link_log = logs[2]
    assert link_log.details["alert_ids"] == [second]
    assert link_log.details["reference"] == "INC-000001"

    note_rows = (
        db_session.query(InvestigationNote)
        .filter(InvestigationNote.incident_id == incident_id)
        .all()
    )
    assert len(note_rows) == 1
    assert note_rows[0].content == "Checking CloudTrail for related events."
    timeline_rows = (
        db_session.query(IncidentTimeline)
        .filter(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.id)
        .all()
    )
    assert [row.event_type for row in timeline_rows] == [
        "incident_created",
        "note_added",
        "alerts_linked",
    ]


def test_incidents_are_isolated_by_mode(
    client: TestClient, db_session: Session
) -> None:
    seed_rules(db_session)
    account = AwsAccount(
        account_id="333344445555", region="us-east-1", mode="live", is_demo=False
    )
    db_session.add(account)
    db_session.flush()
    finding = GuardDutyFinding(
        account_id=account.id,
        finding_id="live-gd-incident-0001",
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
    live_alert = Alert(
        dedup_key="RULE-008:finding:live-incident-test",
        rule_id="RULE-008",
        guardduty_finding_id=finding.id,
        title="Live incident source alert",
        description="Live alert for mode isolation test.",
        severity="High",
        risk_score=80.0,
        confidence=0.7,
        status="New",
        detection_reason="Synthetic live-mode alert.",
        is_demo=False,
    )
    db_session.add(live_alert)
    db_session.flush()
    live_incident = Incident(
        reference="INC-000001",
        title="Live incident",
        description="Live incident for mode isolation test.",
        severity="High",
        status="Detection",
        is_demo=False,
    )
    live_incident.alerts = [live_alert]
    db_session.add(live_incident)
    db_session.commit()
    live_incident_id = live_incident.id
    live_alert_id = live_alert.id

    assert client.get("/api/incidents").json()["total"] == 0
    assert client.get(f"/api/incidents/{live_incident_id}").status_code == 404
    assert (
        client.patch(
            f"/api/incidents/{live_incident_id}/status", json={"status": "Triage"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/incidents/{live_incident_id}/notes", json={"content": "Hidden"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/incidents/{live_incident_id}/alerts",
            json={"alert_ids": [live_alert_id]},
        ).status_code
        == 404
    )
    assert (
        client.post("/api/incidents", json={"alert_ids": [live_alert_id]}).status_code
        == 404
    )

    db_session.expire_all()
    assert db_session.query(AuditLog).count() == 0
