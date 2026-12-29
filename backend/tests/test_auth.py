from app.core.security import issue_token
from app.models.user import User
from app.models.login_throttle import LoginThrottle
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app.core.database import Base
from app.api.auth import _record_attempt


def test_registration_is_removed_and_login_logout_revoke_token(client):
    assert client.post("/api/auth/register", json={}).status_code == 404
    login = client.post("/api/auth/login", json={
        "username": "test-admin", "password": "Correct-Horse-Battery-2026!",
    })
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"}).status_code == 204
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_database_rejects_case_insensitive_duplicate_usernames(db_engine):
    import pytest
    from sqlalchemy.exc import IntegrityError
    with Session(db_engine) as db:
        db.add(User(username="CaseUser", email="case-a@example.test", hashed_password="x", role="Read-only Viewer"))
        db.commit()
        db.add(User(username="caseuser", email="case-b@example.test", hashed_password="x", role="Read-only Viewer"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        assert db.query(User).filter(User.username.ilike("caseuser")).count() == 1


def test_login_rejects_invalid_credentials(client):
    response = client.post("/api/auth/login", json={"username": "missing", "password": "wrong"})
    assert response.status_code == 401


def test_inactive_user_login_is_rejected(client, db_engine):
    from sqlalchemy.orm import Session
    from app.core.security import hash_password
    with Session(db_engine) as db:
        db.add(User(username="inactive-login", email="inactive-login@example.test", hashed_password=hash_password("Secure-Password-2026!"), role="Read-only Viewer", is_active=False))
        db.commit()
    response = client.post("/api/auth/login", json={"username": "inactive-login", "password": "Secure-Password-2026!"})
    assert response.status_code == 401


def test_viewer_cannot_manage_users(client, db_engine):
    from sqlalchemy.orm import Session
    with Session(db_engine) as db:
        viewer = User(username="viewer", email="v@example.test", hashed_password="unused", role="Read-only Viewer")
        db.add(viewer)
        db.commit()
        db.refresh(viewer)
        token, _ = issue_token(viewer)
    response = client.get("/api/auth/users", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403


def test_inactive_user_and_role_change_revoke_tokens(client, db_engine):
    from sqlalchemy.orm import Session
    with Session(db_engine) as db:
        user = User(username="role-user", email="role@example.test", hashed_password="unused", role="Read-only Viewer", is_active=True)
        db.add(user)
        db.commit()
        db.refresh(user)
        user_id = user.id
        old_token, _ = issue_token(user)
        user.is_active = False
        db.commit()
        inactive_token, _ = issue_token(user)
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {inactive_token}"}).status_code == 401
    with Session(db_engine) as db:
        user = db.query(User).filter_by(username="role-user").one()
        user.is_active = True
        db.commit()
    role_change = client.patch(f"/api/auth/users/{user_id}/role", json={"role": "Security Analyst"})
    assert role_change.status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401


def test_api_role_permissions(client, db_engine):
    from sqlalchemy.orm import Session
    with Session(db_engine) as db:
        viewer = User(username="api-viewer", email="api-viewer@example.test", hashed_password="unused", role="Read-only Viewer")
        analyst = User(username="api-analyst", email="api-analyst@example.test", hashed_password="unused", role="Security Analyst")
        db.add_all([viewer, analyst])
        db.commit()
        db.refresh(viewer)
        db.refresh(analyst)
        viewer_token, _ = issue_token(viewer)
        analyst_token, _ = issue_token(analyst)
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    assert client.patch("/api/alerts/1/status", json={"status": "Acknowledged"}, headers=viewer_headers).status_code == 403
    assert client.post("/api/incidents", json={"title": "test", "description": "test", "alert_ids": []}, headers=viewer_headers).status_code == 403
    assert client.post("/api/compliance/assessments", json={}, headers=viewer_headers).status_code == 403
    assert client.get("/api/auth/users", headers=analyst_headers).status_code == 403
    assert client.patch(f"/api/auth/users/{viewer.id}/role", json={"role": "Security Analyst"}, headers=analyst_headers).status_code == 403
    assert client.patch(f"/api/auth/users/{viewer.id}/role", json={"role": "Security Analyst"}).status_code == 200


def test_protected_route_rejects_missing_token(client):
    response = client.get("/api/auth/me", headers={"Authorization": ""})
    assert response.status_code == 401


def test_persistent_login_throttle(client):
    for _ in range(30):
        assert client.post("/api/auth/login", json={"username": "absent", "password": "incorrect"}).status_code == 401
    response = client.post("/api/auth/login", json={"username": "absent", "password": "incorrect"})
    assert response.status_code == 429


def test_successful_login_consumes_ip_throttle_budget(client):
    for _ in range(29):
        assert client.post("/api/auth/login", json={"username": "absent", "password": "incorrect"}).status_code == 401
    assert client.post("/api/auth/login", json={
        "username": "test-admin", "password": "Correct-Horse-Battery-2026!",
    }).status_code == 200
    assert client.post("/api/auth/login", json={"username": "absent", "password": "incorrect"}).status_code == 429


def test_ip_throttle_limits_username_rotation(client):
    for index in range(30):
        response = client.post("/api/auth/login", json={"username": f"rotated-{index}", "password": "incorrect"})
        assert response.status_code == 401
    assert client.post("/api/auth/login", json={"username": "rotated-final", "password": "incorrect"}).status_code == 429


def test_throttle_window_resets_and_allows_successful_login(client, db_session):
    for _ in range(30):
        assert client.post("/api/auth/login", json={"username": "test-admin", "password": "bad"}).status_code == 401
    row = db_session.query(LoginThrottle).one()
    row.window_started_at = datetime.now(timezone.utc) - timedelta(minutes=16)
    db_session.commit()
    response = client.post("/api/auth/login", json={"username": "test-admin", "password": "Correct-Horse-Battery-2026!"})
    assert response.status_code == 200


def test_concurrent_sqlite_throttle_attempts_are_atomic(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'throttle.db'}", connect_args={"timeout": 20})
    Base.metadata.create_all(engine)
    def attempt(_):
        with Session(engine) as db:
            count = _record_attempt(db, "same-key", datetime.now(timezone.utc))
            db.commit()
            return count
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    with Session(engine) as db:
        assert db.query(LoginThrottle).filter_by(key_hash="same-key").one().attempts == 8
    assert sorted(results) == list(range(1, 9))
    engine.dispose()
