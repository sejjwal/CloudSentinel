from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.audit import AuditLog
from app.models.compliance import ComplianceCheck, SecurityAssessment
from app.models.detection import Alert
from app.models.incident import Incident
from app.models.telemetry import CloudEvent
from app.services.errors import AwsNotConfiguredError, AwsRequestError


def setup_demo_alerts(client: TestClient) -> None:
    assert client.post("/api/aws/cloudtrail/ingest").status_code == 200
    assert client.post("/api/aws/guardduty/ingest").status_code == 200
    run = client.post("/api/detections/run")
    assert run.status_code == 200
    assert run.json()["alerts_created"] == 26


def post_assessment(client: TestClient, payload: dict | None = None):
    if payload is None:
        return client.post("/api/compliance/assessments")
    return client.post("/api/compliance/assessments", json=payload)


def run_assessment(client: TestClient, payload: dict | None = None) -> dict:
    response = post_assessment(client, payload)
    assert response.status_code == 201, response.text
    return response.json()


def check_for(body: dict, framework: str, control_id: str) -> dict:
    return next(
        check
        for check in body["checks"]
        if check["framework"] == framework and check["control_id"] == control_id
    )


def test_full_demo_assessment_persists_evidence_and_has_audit_row(
    client: TestClient, db_session: Session
) -> None:
    setup_demo_alerts(client)
    alerts = client.get("/api/alerts", params={"limit": 200}).json()["items"]
    high_critical = [
        alert for alert in alerts if alert["severity"] in {"Critical", "High"}
    ]
    untriaged = [alert for alert in high_critical if alert["status"] == "New"]
    assert untriaged

    response = post_assessment(client)
    assert response.status_code == 201, response.text
    assert "aws_secret" not in response.text.lower()
    assert "secret_access_key" not in response.text.lower()
    body = response.json()

    assert body["mode"] == "demo"
    assert body["scope"] == "full"
    assert body["status"] == "completed"
    assert body["created_by"] is not None
    assert body["created_at"]
    assert body["checks_total"] == 30
    assert body["checks_passed"] == 2
    assert body["checks_failed"] == 28
    assert body["checks_manual"] == 0
    summary = body["summary"]
    assert summary["frameworks"] == ["CIS", "NIST", "SOC2"]
    assert summary["total"] == 30
    assert summary["pass_rate"] == 6.7
    assert summary["failed_by_risk_level"]["Critical"] == 5
    assert len(summary["by_framework"]) == 3

    checks = body["checks"]
    assert len(checks) == 30
    assert [check["id"] for check in checks] == sorted(check["id"] for check in checks)
    assert len({(check["framework"], check["control_id"]) for check in checks}) == 30

    cis_root = check_for(body, "CIS", "1.05")
    assert cis_root["result"] == "Fail"
    assert cis_root["risk_level"] == "Critical"
    assert cis_root["check_key"] == "IAM-001"
    assert cis_root["automated"] is True
    assert cis_root["remediation"]
    assert cis_root["evaluated_at"]
    assert cis_root["evidence"]["source"] == "posture"
    assert cis_root["evidence"]["failed_check_ids"] == ["IAM-001"]
    assert cis_root["evidence"]["checks"][0]["sample"][0]["resource"] == "111122223333"
    assert cis_root["evidence"]["reports"]["iam"]["mode"] == "demo"

    au6 = check_for(body, "NIST", "AU-6")
    assert au6["result"] == "Fail"
    assert au6["evidence"]["source"] == "operations"
    au6_checks = {item["check_id"]: item for item in au6["evidence"]["checks"]}
    assert au6_checks["ALERT-001"]["checked"] == len(high_critical)
    assert au6_checks["ALERT-001"]["failed"] == len(untriaged)
    sample_failures = au6_checks["ALERT-001"]["failures"]
    assert len(sample_failures) == 5
    assert {item["alert_id"] for item in sample_failures} <= {
        alert["id"] for alert in untriaged
    }
    assert au6_checks["ALERT-002"]["result"] == "Pass"
    assert au6_checks["ALERT-002"]["checked"] == 0
    assert check_for(body, "NIST", "IR-4")["result"] == "Pass"
    assert check_for(body, "SOC2", "CC7.3")["result"] == "Fail"
    assert check_for(body, "SOC2", "CC7.4")["result"] == "Pass"

    detail = client.get(f"/api/compliance/assessments/{body['id']}")
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["id"] == body["id"]
    assert len(detail_body["checks"]) == 30
    assert detail_body["summary"]["pass_rate"] == 6.7

    listing = client.get("/api/compliance/assessments").json()
    assert listing["total"] == 1
    assert listing["items"][0]["id"] == body["id"]
    assert "checks" not in listing["items"][0]
    assert len(listing["items"][0]["summary"]["by_framework"]) == 3

    db_session.expire_all()
    assert db_session.query(SecurityAssessment).count() == 1
    assert db_session.query(ComplianceCheck).count() == 30
    audit = (
        db_session.query(AuditLog)
        .filter(AuditLog.action == "compliance.assessment_created")
        .one()
    )
    assert audit.entity_type == "compliance_assessment"
    assert audit.entity_id == str(body["id"])
    assert audit.details["assessment_id"] == body["id"]
    assert audit.details["mode"] == "demo"
    assert audit.details["scope"] == "full"
    assert audit.details["frameworks"] == ["CIS", "NIST", "SOC2"]
    assert audit.details["checks_total"] == 30
    assert audit.details["checks_passed"] == 2
    assert audit.details["checks_failed"] == 28
    assert audit.actor_id is not None
    assert audit.actor_username == "test-admin"
    assert audit.occurred_at is not None


def test_catalog_subset_assessments_and_validation(client: TestClient) -> None:
    catalog = client.get("/api/compliance/frameworks")
    assert catalog.status_code == 200, catalog.text
    catalog_body = catalog.json()
    assert "Indicative mapping only" in catalog_body["disclaimer"]
    assert [
        (framework["key"], len(framework["controls"]))
        for framework in catalog_body["frameworks"]
    ] == [("CIS", 11), ("NIST", 11), ("SOC2", 8)]
    cis_first = catalog_body["frameworks"][0]["controls"][0]
    assert cis_first["control_id"] == "1.05"
    assert cis_first["check_keys"] == ["IAM-001"]
    assert cis_first["source"] == "posture"
    assert cis_first["automated"] is True
    assert cis_first["risk_level"] == "Critical"
    assert cis_first["description"]
    assert cis_first["remediation"]
    nist_controls = {
        control["control_id"]: control
        for control in catalog_body["frameworks"][1]["controls"]
    }
    assert nist_controls["IR-4"]["check_keys"] == ["INCIDENT-001", "INCIDENT-002"]
    assert nist_controls["IR-4"]["source"] == "operations"

    nist_posture = run_assessment(
        client, {"frameworks": ["NIST"], "scope": "posture"}
    )
    assert nist_posture["scope"] == "posture"
    assert nist_posture["checks_total"] == 9
    assert nist_posture["checks_passed"] == 0
    assert nist_posture["checks_failed"] == 9
    assert nist_posture["summary"]["frameworks"] == ["NIST"]
    assert nist_posture["summary"]["by_framework"] == [
        {
            "key": "NIST",
            "name": "NIST SP 800-53 Rev. 5",
            "total": 9,
            "passed": 0,
            "failed": 9,
            "manual": 0,
            "pass_rate": 0.0,
        }
    ]
    assert all(
        check["evidence"]["source"] == "posture"
        for check in nist_posture["checks"]
    )

    ops = run_assessment(client, {"frameworks": ["SOC2"], "scope": "operations"})
    assert ops["checks_total"] == 2
    assert ops["checks_passed"] == 2
    assert ops["checks_failed"] == 0
    assert ops["summary"]["frameworks"] == ["SOC2"]
    assert {check["control_id"] for check in ops["checks"]} == {"CC7.3", "CC7.4"}

    bad_responses = [
        client.post("/api/compliance/assessments", json={"scope": "bogus"}),
        client.post("/api/compliance/assessments", json={"frameworks": []}),
        client.post("/api/compliance/assessments", json={"frameworks": ["BOGUS"]}),
    ]
    assert [response.status_code for response in bad_responses] == [422, 422, 422]
    no_match = client.post(
        "/api/compliance/assessments",
        json={"scope": "operations", "frameworks": ["CIS"]},
    )
    assert no_match.status_code == 422
    assert "No compliance controls match" in no_match.json()["detail"]

    assert client.get("/api/compliance/assessments/999999").status_code == 404
    assert (
        client.get("/api/compliance/assessments", params={"limit": 0}).status_code == 422
    )
    assert (
        client.get("/api/compliance/assessments", params={"limit": 500}).status_code
        == 422
    )
    assert (
        client.get("/api/compliance/assessments", params={"offset": -1}).status_code
        == 422
    )

    listing = client.get(
        "/api/compliance/assessments", params={"limit": 1, "offset": 0}
    ).json()
    assert listing["total"] == 2
    assert len(listing["items"]) == 1
    assert listing["limit"] == 1
    assert listing["offset"] == 0
    assert listing["items"][0]["id"] == ops["id"]


def test_assessment_reflects_alert_and_incident_evidence(
    client: TestClient, db_session: Session
) -> None:
    setup_demo_alerts(client)

    first = run_assessment(client, {"scope": "operations"})
    au6 = check_for(first, "NIST", "AU-6")
    alert_checks = {item["check_id"]: item for item in au6["evidence"]["checks"]}
    assert au6["result"] == "Fail"
    assert alert_checks["ALERT-001"]["checked"] > 0
    assert alert_checks["ALERT-001"]["failed"] == alert_checks["ALERT-001"]["checked"]
    assert alert_checks["ALERT-002"]["result"] == "Pass"
    assert check_for(first, "NIST", "IR-4")["result"] == "Pass"

    alert_id = client.get("/api/alerts", params={"limit": 1}).json()["items"][0]["id"]
    incident_response = client.post("/api/incidents", json={"alert_ids": [alert_id]})
    assert incident_response.status_code == 201, incident_response.text
    incident = incident_response.json()

    second = run_assessment(client, {"scope": "operations"})
    ir4 = check_for(second, "NIST", "IR-4")
    assert ir4["result"] == "Fail"
    incident_checks = {item["check_id"]: item for item in ir4["evidence"]["checks"]}
    open_check = incident_checks["INCIDENT-001"]
    assert open_check["checked"] == 1
    assert open_check["failed"] == 1
    assert open_check["failures"][0]["incident_id"] == incident["id"]
    assert open_check["failures"][0]["reference"] == incident["reference"]
    assert open_check["failures"][0]["notes"] == 0
    assert incident_checks["INCIDENT-002"]["checked"] == 0

    note = client.post(
        f"/api/incidents/{incident['id']}/notes",
        json={"content": "Triage started."},
    )
    assert note.status_code == 201, note.text

    third = run_assessment(client, {"scope": "operations"})
    ir4_after_note = check_for(third, "NIST", "IR-4")
    assert ir4_after_note["result"] == "Pass"
    incident_checks = {
        item["check_id"]: item for item in ir4_after_note["evidence"]["checks"]
    }
    assert incident_checks["INCIDENT-001"]["checked"] == 1
    assert incident_checks["INCIDENT-001"]["failed"] == 0

    steps = [
        ("Triage", None),
        ("Investigation", None),
        ("Containment Recommendation", "Recommend disabling the access key."),
        ("Resolution", "The owner disabled the access key."),
        ("Closure", "Closing the incident."),
    ]
    for status, stage_note in steps:
        payload = {"status": status}
        if stage_note:
            payload["note"] = stage_note
        response = client.patch(
            f"/api/incidents/{incident['id']}/status", json=payload
        )
        assert response.status_code == 200, response.text

    fourth = run_assessment(client, {"scope": "operations"})
    ir4_closed = check_for(fourth, "NIST", "IR-4")
    assert ir4_closed["result"] == "Pass"
    incident_checks = {
        item["check_id"]: item for item in ir4_closed["evidence"]["checks"]
    }
    assert incident_checks["INCIDENT-002"]["checked"] == 1
    assert incident_checks["INCIDENT-002"]["failed"] == 0

    # Raw rows show how missing alert and incident records fail the checks.
    db_session.add(
        Incident(
            reference="INC-000099",
            title="Closed without resolution",
            description="Raw row for the compliance evidence test.",
            severity="Medium",
            status="Closure",
            resolution_details=None,
            closed_at=None,
            is_demo=True,
        )
    )
    event_id = (
        db_session.query(CloudEvent.id)
        .filter(CloudEvent.is_demo.is_(True))
        .order_by(CloudEvent.id)
        .first()[0]
    )
    raw_alert = Alert(
        dedup_key="RULE-001:event:raw-compliance-test",
        rule_id="RULE-001",
        cloud_event_id=event_id,
        title="Resolved without note",
        description="Raw row for the compliance evidence test.",
        severity="Low",
        risk_score=10.0,
        confidence=0.5,
        status="Resolved",
        affected_resource="user/demo",
        detection_reason="Raw row for the compliance evidence test.",
        resolution=None,
        is_demo=True,
    )
    db_session.add(raw_alert)
    db_session.commit()
    raw_alert_id = raw_alert.id

    fifth = run_assessment(client, {"scope": "operations"})
    fifth_checks = {
        check["control_id"]: check for check in fifth["checks"] if check["framework"] == "NIST"
    }
    au6_fifth = fifth_checks["AU-6"]
    alert_checks = {item["check_id"]: item for item in au6_fifth["evidence"]["checks"]}
    assert au6_fifth["result"] == "Fail"
    alert_note_check = alert_checks["ALERT-002"]
    assert alert_note_check["checked"] == 1
    assert alert_note_check["failed"] == 1
    assert alert_note_check["failures"][0]["alert_id"] == raw_alert_id
    assert alert_note_check["failures"][0]["status"] == "Resolved"
    assert alert_note_check["failures"][0]["title"] == "Resolved without note"

    ir4_fifth = fifth_checks["IR-4"]
    assert ir4_fifth["result"] == "Fail"
    incident_checks = {
        item["check_id"]: item for item in ir4_fifth["evidence"]["checks"]
    }
    closed_check = incident_checks["INCIDENT-002"]
    assert closed_check["checked"] == 2
    assert closed_check["failed"] == 1
    closing_failure = closed_check["failures"][0]
    assert closing_failure["reference"] == "INC-000099"
    assert closing_failure["has_resolution_details"] is False
    assert closing_failure["has_closed_at"] is False

    pending = [
        alert
        for alert in client.get("/api/alerts", params={"limit": 200}).json()["items"]
        if alert["severity"] in {"Critical", "High"} and alert["status"] == "New"
    ]
    assert pending
    for alert in pending:
        response = client.patch(
            f"/api/alerts/{alert['id']}/status", json={"status": "Acknowledged"}
        )
        assert response.status_code == 200, response.text

    sixth = run_assessment(client, {"scope": "operations"})
    sixth_au6 = check_for(sixth, "NIST", "AU-6")
    alert_checks = {
        item["check_id"]: item for item in sixth_au6["evidence"]["checks"]
    }
    assert alert_checks["ALERT-001"]["result"] == "Pass"
    assert alert_checks["ALERT-001"]["checked"] == len(pending)
    assert alert_checks["ALERT-001"]["failed"] == 0
    assert sixth_au6["result"] == "Fail"

    db_session.query(Alert).filter(Alert.id == raw_alert_id).update(
        {"resolution": "Reviewed and confirmed benign."}
    )
    db_session.commit()

    seventh = run_assessment(client, {"scope": "operations"})
    seventh_au6 = check_for(seventh, "NIST", "AU-6")
    alert_checks = {
        item["check_id"]: item for item in seventh_au6["evidence"]["checks"]
    }
    assert alert_checks["ALERT-002"]["result"] == "Pass"
    assert alert_checks["ALERT-002"]["checked"] == 1
    assert alert_checks["ALERT-002"]["failed"] == 0
    assert seventh_au6["result"] == "Pass"
    assert check_for(seventh, "NIST", "IR-4")["result"] == "Fail"


def test_assessment_mode_isolation_and_live_error_mapping(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    demo = run_assessment(client)
    live = SecurityAssessment(
        mode="live",
        scope="full",
        status="completed",
        summary=demo["summary"],
        checks_total=0,
        checks_passed=0,
        checks_failed=0,
        checks_manual=0,
    )
    db_session.add(live)
    db_session.commit()
    live_id = live.id

    listing = client.get("/api/compliance/assessments").json()
    assert listing["total"] == 1
    assert listing["items"][0]["id"] == demo["id"]
    assert client.get(f"/api/compliance/assessments/{live_id}").status_code == 404

    def deny(*args, **kwargs):
        raise AwsNotConfiguredError("AWS credentials are not configured for live mode.")

    monkeypatch.setattr("app.services.compliance.get_iam_report", deny)
    not_configured = client.post(
        "/api/compliance/assessments", json={"scope": "posture"}
    )
    assert not_configured.status_code == 503
    assert "AWS credentials are not configured" in not_configured.json()["detail"]

    def fail(*args, **kwargs):
        raise AwsRequestError("AWS IAM request failed (AccessDenied).")

    monkeypatch.setattr("app.services.compliance.get_iam_report", fail)
    request_failed = client.post(
        "/api/compliance/assessments", json={"scope": "posture"}
    )
    assert request_failed.status_code == 502
    assert "AccessDenied" in request_failed.json()["detail"]

    def unexpected(*args, **kwargs):
        raise AssertionError("Posture service called for an operations assessment.")

    monkeypatch.setattr("app.services.compliance.get_iam_report", unexpected)
    monkeypatch.setattr("app.services.compliance.get_s3_report", unexpected)
    monkeypatch.setattr(
        "app.services.compliance.get_cloudtrail_configuration_report", unexpected
    )
    ops = run_assessment(client, {"scope": "operations"})
    assert ops["checks_total"] == 4
    assert ops["checks_passed"] == 4
    assert ops["checks_failed"] == 0
    assert ops["summary"]["frameworks"] == ["NIST", "SOC2"]
    assert client.get("/api/compliance/assessments").json()["total"] == 2
