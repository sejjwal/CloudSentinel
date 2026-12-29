from fastapi.testclient import TestClient


def ingest_demo(client: TestClient) -> None:
    assert client.post("/api/aws/cloudtrail/ingest").status_code == 200
    assert client.post("/api/aws/guardduty/ingest").status_code == 200


def test_rules_endpoint_returns_ten_seeded_rules(client: TestClient) -> None:
    response = client.get("/api/detections/rules")
    assert response.status_code == 200
    rules = response.json()
    assert len(rules) == 10
    assert [rule["rule_id"] for rule in rules] == [f"RULE-{i:03d}" for i in range(1, 11)]
    assert all(rule["enabled"] is True for rule in rules)
    assert all(rule["name"] and rule["description"] and rule["default_severity"] for rule in rules)
    names = {rule["rule_id"]: rule["name"] for rule in rules}
    assert names["RULE-001"] == "Root Account Activity"
    assert names["RULE-010"] == "IAM Privilege Escalation Indicators"


def test_run_detections_with_no_telemetry_creates_no_alerts(client: TestClient) -> None:
    response = client.post("/api/detections/run")
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] == "demo"
    assert body["is_demo"] is True
    assert body["rules_evaluated"] == 10
    assert body["matches_total"] == 0
    assert body["alerts_created"] == 0
    assert body["duplicates"] == 0
    assert body["per_rule"] == {f"RULE-{i:03d}": 0 for i in range(1, 11)}


def test_run_detections_on_demo_data_and_dedup(client: TestClient) -> None:
    ingest_demo(client)
    first = client.post("/api/detections/run")
    assert first.status_code == 200
    body = first.json()
    assert body["rules_evaluated"] == 10
    assert body["matches_total"] == 26
    assert body["alerts_created"] == 26
    assert body["duplicates"] == 0
    assert body["per_rule"] == {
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

    second = client.post("/api/detections/run")
    assert second.status_code == 200
    payload = second.json()
    assert payload["alerts_created"] == 0
    assert payload["duplicates"] == 26
    assert payload["matches_total"] == 26

    listing = client.get("/api/detections", params={"limit": 200}).json()
    assert listing["total"] == 26
    assert len(listing["items"]) == 26
    assert "raw_event" not in listing["items"][0]


def test_detection_listing_filters_and_pagination(client: TestClient) -> None:
    ingest_demo(client)
    client.post("/api/detections/run")

    page = client.get("/api/detections", params={"limit": 10, "offset": 0}).json()
    assert page["total"] == 26
    assert len(page["items"]) == 10
    assert page["limit"] == 10 and page["offset"] == 0
    page2 = client.get("/api/detections", params={"limit": 10, "offset": 10}).json()
    assert page2["items"][0]["id"] != page["items"][0]["id"]

    guardduty = client.get("/api/detections", params={"rule_id": "RULE-008"}).json()
    assert guardduty["total"] == 3
    assert all(item["rule_id"] == "RULE-008" for item in guardduty["items"])

    critical = client.get("/api/detections", params={"severity": "Critical"}).json()
    assert critical["total"] > 0
    assert all(item["severity"] == "Critical" for item in critical["items"])

    root = client.get("/api/detections", params={"q": "Root account"}).json()
    assert root["total"] == 2

    status_filter = client.get("/api/detections", params={"status": "New"}).json()
    assert status_filter["total"] == 26
    assert client.get("/api/detections", params={"status": "Resolved"}).json()["total"] == 0

    assert client.get("/api/detections", params={"limit": 0}).status_code == 422
    assert client.get("/api/detections", params={"limit": 500}).status_code == 422


def test_detection_response_has_required_fields_and_scoring_factors(client: TestClient) -> None:
    ingest_demo(client)
    client.post("/api/detections/run")
    items = client.get("/api/detections", params={"rule_id": "RULE-006"}).json()["items"]
    assert len(items) == 2
    alert = items[0]
    assert all(item["risk_score"] == 58.0 for item in items)
    assert all(item["severity"] == "Medium" for item in items)
    for field in (
        "rule_id",
        "title",
        "description",
        "detection_reason",
        "severity",
        "risk_score",
        "confidence",
        "scoring_factors",
        "status",
        "affected_resource",
        "investigation_steps",
        "created_at",
        "is_demo",
    ):
        assert field in alert and alert[field] is not None, field
    factors = alert["scoring_factors"]
    assert factors["severity_base"] == {"label": "Medium", "points": 50}
    assert factors["resource_sensitivity"] == {"level": "medium", "points": 3}
    assert factors["exposure"] == {"level": "authenticated", "points": 4}
    assert factors["confidence"]["adjustment"] == 1
    assert factors["clamped_score"] == 58
    assert "does not prove malicious activity" in alert["description"]
    assert alert["is_demo"] is True

    root = client.get("/api/detections", params={"rule_id": "RULE-001"}).json()["items"][0]
    for field in ("rule_id", "title", "severity", "risk_score", "affected_resource", "detection_reason", "investigation_steps"):
        assert root[field], field
    assert root["severity"] == "Critical"
