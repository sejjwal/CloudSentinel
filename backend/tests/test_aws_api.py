from fastapi.testclient import TestClient


def ingest_demo(client: TestClient) -> None:
    ct = client.post("/api/aws/cloudtrail/ingest")
    assert ct.status_code == 200, ct.text
    gd = client.post("/api/aws/guardduty/ingest")
    assert gd.status_code == 200, gd.text


def test_status_empty(db_engine, client: TestClient) -> None:
    response = client.get("/api/aws/status")
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] == "demo"
    assert body["counts"] == {"accounts": 0, "cloudtrail_events": 0, "guardduty_findings": 0}
    assert body["aws_account_id"] is None
    assert body["last_cloudtrail_sync_at"] is None
    assert isinstance(body["aws_configured"], bool)


def test_ingest_demo_cloudtrail_endpoint_and_dedup(client: TestClient) -> None:
    first = client.post("/api/aws/cloudtrail/ingest")
    assert first.status_code == 200
    body = first.json()
    assert body["data_source"] == "demo"
    assert body["ingested"] == 23
    assert body["duplicates"] == 0
    assert body["skipped"] == 0
    assert body["errors"] == []

    second = client.post("/api/aws/cloudtrail/ingest")
    assert second.status_code == 200
    assert second.json()["ingested"] == 0
    assert second.json()["duplicates"] == 23

    events = client.get("/api/aws/cloudtrail", params={"limit": 200}).json()
    assert events["total"] == 23
    assert all(item["is_demo"] is True for item in events["items"])
    assert "raw_event" not in events["items"][0]


def test_ingest_endpoint_accepts_optional_body(client: TestClient) -> None:
    response = client.post("/api/aws/cloudtrail/ingest", json={"days": 14})
    assert response.status_code == 200
    assert response.json()["ingested"] == 23

    invalid = client.post("/api/aws/cloudtrail/ingest", json={"days": 0})
    assert invalid.status_code == 422
    too_large = client.post("/api/aws/cloudtrail/ingest", json={"days": 500})
    assert too_large.status_code == 422


def test_cloudtrail_filters_and_pagination(client: TestClient) -> None:
    ingest_demo(client)

    page = client.get("/api/aws/cloudtrail", params={"limit": 5, "offset": 0}).json()
    assert page["total"] == 23
    assert len(page["items"]) == 5
    assert page["limit"] == 5
    times = [item["event_time"] for item in page["items"]]
    assert times == sorted(times, reverse=True)

    page2 = client.get("/api/aws/cloudtrail", params={"limit": 5, "offset": 5}).json()
    assert page2["items"][0]["event_id"] != page["items"][0]["event_id"]

    failed_logins = client.get(
        "/api/aws/cloudtrail", params={"event_name": "ConsoleLogin", "success": "false"}
    ).json()
    assert failed_logins["total"] == 5

    root_events = client.get("/api/aws/cloudtrail", params={"principal": "root"}).json()
    assert root_events["total"] == 2

    stop_logging = client.get(
        "/api/aws/cloudtrail", params={"event_name": "StopLogging", "service": "cloudtrail"}
    ).json()
    assert stop_logging["total"] == 1
    assert stop_logging["items"][0]["source_ip"] == "203.0.113.77"

    by_ip = client.get("/api/aws/cloudtrail", params={"source_ip": "198.51.100.23"}).json()
    assert by_ip["total"] == 5

    by_region = client.get("/api/aws/cloudtrail", params={"region": "us-east-1"}).json()
    assert by_region["total"] == 23


def test_cloudtrail_query_validation(client: TestClient) -> None:
    assert client.get("/api/aws/cloudtrail", params={"limit": 0}).status_code == 422
    assert client.get("/api/aws/cloudtrail", params={"limit": 500}).status_code == 422
    assert client.get("/api/aws/cloudtrail", params={"offset": -1}).status_code == 422
    assert client.get("/api/aws/cloudtrail", params={"success": "maybe"}).status_code == 422


def test_guardduty_endpoint_filters_and_ingest(client: TestClient) -> None:
    ingest_demo(client)
    all_findings = client.get("/api/aws/guardduty").json()
    assert all_findings["total"] == 6
    assert all_findings["items"][0]["severity"] == 9.0
    assert "raw_finding" not in all_findings["items"][0]

    critical = client.get("/api/aws/guardduty", params={"severity_label": "Critical"}).json()
    assert critical["total"] == 1
    assert critical["items"][0]["finding_type"] == "CredentialAccess:IAMUser/AnomalousBehavior"

    archived = client.get("/api/aws/guardduty", params={"status": "archived"}).json()
    assert archived["total"] == 1

    typed = client.get("/api/aws/guardduty", params={"finding_type": "IAMUser"}).json()
    assert typed["total"] == 2

    second = client.post("/api/aws/guardduty/ingest")
    assert second.status_code == 200
    assert second.json()["duplicates"] == 6


def test_accounts_endpoint_and_status_after_ingest(client: TestClient) -> None:
    ingest_demo(client)

    accounts = client.get("/api/aws/accounts")
    assert accounts.status_code == 200
    rows = accounts.json()
    assert len(rows) == 1
    assert rows[0]["account_id"] == "111122223333"
    assert rows[0]["is_demo"] is True
    assert rows[0]["mode"] == "demo"

    status = client.get("/api/aws/status").json()
    assert status["aws_account_id"] == "111122223333"
    assert status["counts"] == {"accounts": 1, "cloudtrail_events": 23, "guardduty_findings": 6}
    assert status["last_cloudtrail_sync_at"] is not None
    assert status["last_guardduty_sync_at"] is not None


def test_api_never_exposes_redacted_secrets(client: TestClient) -> None:
    ingest_demo(client)
    raw = client.get("/api/aws/cloudtrail", params={"limit": 200}).text
    assert "DEMO-NOT-A-REAL-SECRET" not in raw
    assert "DEMO-NOT-A-REAL-TOKEN" not in raw
    assert "[REDACTED]" in raw
