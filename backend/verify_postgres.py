"""Run only against a disposable, migrated PostgreSQL demo database."""
from concurrent.futures import ThreadPoolExecutor
from secrets import token_hex
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from app.cli import main
from app.core.config import get_settings
from app.core.database import engine
from app.main import app

if get_settings().mode != "demo" or engine.dialect.name != "postgresql":
    raise SystemExit("Expected a disposable PostgreSQL demo database.")
assert inspect(engine).get_foreign_keys("incident_alerts")
if engine.url.username == "sentinel_runtime":
    with engine.connect() as connection:
        assert not any(connection.execute(text("""
            SELECT rolsuper, rolcreatedb, rolcreaterole,
                   has_table_privilege('audit_logs', 'UPDATE'),
                   has_table_privilege('audit_logs', 'DELETE'),
                   has_schema_privilege('public', 'CREATE')
            FROM pg_roles WHERE rolname = current_user
        """)).one())
name = "qa" + token_hex(5)
password = token_hex(16) + "Ex7!"
with patch("sys.argv", ["cli", "create-admin", name, name + "@example.test"]), patch("getpass.getpass", return_value=password):
    main()
with TestClient(app, base_url="http://testserver/api/") as c:
    def call(method, path, **kwargs):
        response = c.request(method, path, **kwargs)
        assert response.is_success, (path, response.status_code)
        return response

    credentials = dict(username=name, password=password)
    token = call("POST", "auth/login", json=credentials).json()["access_token"]
    c.headers["Authorization"] = "Bearer " + token
    for source in ("cloudtrail", "guardduty"):
        path = "aws/" + source
        call("POST", path + "/ingest")
        count = call("GET", path).json()["total"]
        call("POST", path + "/ingest")
        assert count > 0 and call("GET", path).json()["total"] == count
    call("POST", "detections/run")
    assert call("POST", "detections/run").json()["alerts_created"] == 0
    alert = call("GET", "alerts").json()["items"][0]
    if alert["status"] == "New":
        call("PATCH", f"alerts/{alert['id']}/status", json={"status": "Acknowledged"})
    incident = call("POST", "incidents", json={"alert_ids": [alert["id"]]}).json()
    path = f"incidents/{incident['id']}"
    call("PATCH", path + "/status", json={"status": "Triage"})
    call("POST", path + "/notes", json={"content": "Reviewed evidence"})
    assert alert["id"] in call("GET", path).json()["alert_ids"]
    for service in ("iam", "s3", "cloudtrail/configuration"):
        assert call("GET", "aws/" + service).json()["is_demo"]
    assessment = call("POST", "compliance/assessments").json()
    assert call("GET", f"compliance/assessments/{assessment['id']}").json()["checks"]
    for fmt in ("json", "csv"):
        assert call("GET", "reports/alerts?format=" + fmt).content
    data = dict(username=name+"v", password=password, email=name+"v@example.test", role="Read-only Viewer")
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(lambda _: c.post("auth/users", json=data).status_code, range(2))) == [201, 409]
    actions = {row["action"] for row in call("GET", "auth/audit").json() if row["actor_username"] == name}
    assert {"aws.cloudtrail_ingested", "aws.guardduty_ingested", "detections.run", "user.created"} <= actions
    for _ in range(31):
        response = c.post("auth/login", json={**credentials, "password": "wrong"})
    assert response.status_code == 429
print("PostgreSQL workflow passed")

