from app.aws.client import get_boto3_session
from app.core.config import Settings


def test_temporary_session(monkeypatch):
    for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(key, "synthetic")
    monkeypatch.delenv("AWS_ROLE_ARN", raising=False)
    assert get_boto3_session(Settings()).get_credentials().token == "synthetic"


def test_failed_readiness(client, monkeypatch):
    monkeypatch.setattr("app.api.health.check_database", lambda: False)
    assert client.get("/api/health").status_code == 503


def test_account_lifecycle(client):
    users = "/api/auth/users"
    me = client.get("/api/auth/me").json()
    assert client.patch(f"{users}/{me['id']}/active", json={"is_active": False}).status_code == 409
    credentials = dict(username="observer", password="Temporary-Example-42")
    data = dict(**credentials, email="observer@example.test", role="Read-only Viewer")
    bad = client.post(users, json={**data, "password": "weak-secret"})
    assert bad.status_code == 422 and "weak-secret" not in bad.text
    response = client.post(users, json=data)
    assert response.status_code == 201
    path = f"{users}/{response.json()['id']}"
    assert client.post(users, json=data).status_code == 409
    login = "/api/auth/login"
    token = client.post(login, json=credentials).json()["access_token"]
    viewer = {"Authorization": "Bearer " + token}
    assert client.post(users, headers=viewer, json=data).status_code == 403
    for action, body in [("role", {"role": "Administrator"}), ("active", {"is_active": False}),
                         ("password", {"password": credentials["password"]})]:
        assert client.patch(path + "/" + action, headers=viewer, json=body).status_code == 403
    assert client.patch(path + "/active", json={"is_active": False}).is_success
    assert client.post(login, json=credentials).status_code == 401
    assert client.patch(path + "/active", json={"is_active": True}).is_success
    assert client.get("/api/auth/me", headers=viewer).status_code == 401
    assert client.patch(path + "/password", json={"password": "Replacement-Example-42"}).is_success
    assert client.post(login, json=credentials).status_code == 401
    audit = client.get("/api/auth/audit")
    assert credentials["password"] not in audit.text
    assert audit.json()[0]["actor_id"] == me["id"]


def test_csv_leading_whitespace():
    from app.services.reports import _csv_value
    for value in ["  =1+1", "\t@sum", "\r+2", "\n-4"]:
        assert _csv_value(value) == "'" + value


def test_detector_pages():
    import boto3
    from botocore.stub import Stubber
    from app.aws.guardduty import fetch_guardduty_findings
    api = boto3.client("guardduty", region_name="us-east-1",
                       aws_access_key_id="synthetic", aws_secret_access_key="synthetic")
    with Stubber(api) as stub:
        stub.add_response("list_detectors", {"DetectorIds": [], "NextToken": "next"}, {})
        stub.add_response("list_detectors", {"DetectorIds": ["detector"]}, {"NextToken": "next"})
        stub.add_response("list_findings", {"FindingIds": []})
        assert fetch_guardduty_findings(client=api) == []
        stub.assert_no_pending_responses()
