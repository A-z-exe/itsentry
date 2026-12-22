"""Health and authentication endpoint tests."""

from datetime import datetime

from fastapi.testclient import TestClient

from app.core.security import create_access_token, hash_password
from app.db.session import SessionLocal
from app.models.user import User
from tests.conftest import TEST_ADMIN_PASSWORD, TEST_ADMIN_USER, TEST_AGENT_KEY


def test_health_is_public_and_reports_dependencies(client: TestClient):
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["telegram"] == "disabled"
    assert body["version"] == "1.0.0"


def test_login_returns_jwt_and_user(client: TestClient):
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USER, "password": TEST_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 3600
    assert body["user"] == {
        "id": 1,
        "username": "admin",
        "role": "admin",
        "is_active": True,
        "tenant_id": "default",
    }
    assert body["access_token"].count(".") == 2


def test_login_wrong_password_and_unknown_user_are_401(client: TestClient):
    wrong = client.post(
        "/api/v1/auth/login", json={"username": TEST_ADMIN_USER, "password": "nope"}
    )
    unknown = client.post("/api/v1/auth/login", json={"username": "ghost", "password": "x"})
    assert wrong.status_code == 401
    assert unknown.status_code == 401
    assert wrong.json()["detail"] == unknown.json()["detail"]


def test_login_inactive_user_rejected(client: TestClient):
    with SessionLocal() as db:
        db.add(
            User(
                username="disabled",
                hashed_password=hash_password("secret-pass"),
                role="analyst",
                is_active=False,
                created_at=datetime.utcnow(),
            )
        )
        db.commit()
    resp = client.post(
        "/api/v1/auth/login", json={"username": "disabled", "password": "secret-pass"}
    )
    assert resp.status_code == 401


def test_login_validation_error(client: TestClient):
    resp = client.post("/api/v1/auth/login", json={"username": "", "password": ""})
    assert resp.status_code == 422


def test_me_requires_valid_user_token(client: TestClient, admin_headers: dict):
    ok = client.get("/api/v1/auth/me", headers=admin_headers)
    assert ok.status_code == 200
    assert ok.json()["username"] == TEST_ADMIN_USER

    assert client.get("/api/v1/auth/me").status_code == 401
    bad = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert bad.status_code == 401
    wrong_scheme = client.get("/api/v1/auth/me", headers={"Authorization": "Basic abc"})
    assert wrong_scheme.status_code == 401


def test_me_rejects_agent_token_and_expired_token(client: TestClient):
    agent_token = create_access_token("PC-1", scope="agent", host_id="PC-1")
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 401

    expired = create_access_token("admin", scope="user", uid=1, role="admin", expires_minutes=-1)
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert resp.status_code == 401


def test_me_rejects_token_for_deleted_user(client: TestClient):
    token = create_access_token("ghost", scope="user", uid=999, role="admin")
    resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_agent_token_exchange_and_usage(client: TestClient):
    bad = client.post("/api/v1/agents/token", json={"host_id": "PC-1", "api_key": "wrong-key"})
    assert bad.status_code == 401

    good = client.post("/api/v1/agents/token", json={"host_id": "PC-1", "api_key": TEST_AGENT_KEY})
    assert good.status_code == 200
    token = good.json()["access_token"]
    hb = client.post(
        "/api/v1/agents/heartbeat",
        json={"host_id": "PC-1", "machine": "PC-1"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert hb.status_code == 200
    assert hb.json()["ok"] is True
