from fastapi.testclient import TestClient

from app.core.database import check_database
from app.main import app

client = TestClient(app)


def test_database_connection() -> None:
    assert check_database() is True


def test_health_endpoint() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["service"] == "CloudSentinel"
    assert body["mode"] in {"demo", "live"}


def test_unknown_route_returns_404() -> None:
    assert client.get("/api/does-not-exist").status_code == 404


def test_openapi_docs_available() -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert "/api/health" in response.json()["paths"]
