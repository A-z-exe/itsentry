"""API tests for /api/v1/audit and audit entries recorded by manager endpoints."""

from __future__ import annotations

import json
from datetime import timedelta

from fastapi.testclient import TestClient

from app.core.security import hash_password
from app.core.utils import utcnow
from app.models.user import User
from tests.conftest import SessionLocal, register_agent, send_events

AUDIT = "/api/v1/audit"
RULES = "/api/v1/rules"
HOST = "PC-AUD-01"


def _analyst_headers(client: TestClient) -> dict[str, str]:
    with SessionLocal() as db:
        db.add(
            User(
                username="aud-analyst",
                hashed_password=hash_password("analyst-pass-123"),
                role="analyst",
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()
    resp = client.post(
        "/api/v1/auth/login", json={"username": "aud-analyst", "password": "analyst-pass-123"}
    )
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _rule_payload(**overrides) -> dict:
    payload = {
        "id": "audit-rule",
        "name": "Audit Rule",
        "description": "audit test rule",
        "event_type": "test.ping",
        "category": "TEST_PING",
        "severity": "low",
        "priority": 5,
        "cooldown_sec": 0,
        "conditions": [{"field": "value", "operator": "gt", "value": 10}],
    }
    payload.update(overrides)
    return payload


def _create_alert(client: TestClient, agent_headers: dict[str, str]) -> dict:
    register_agent(client, agent_headers, HOST)
    resp = send_events(
        client,
        agent_headers,
        HOST,
        [{"type": "process.suspicious", "payload": {"pid": 5000, "name": "evil.exe"}}],
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["alerts_created"][0]


def test_audit_requires_admin(client: TestClient, admin_headers: dict[str, str]):
    assert client.get(AUDIT).status_code == 401
    analyst = _analyst_headers(client)
    denied = client.get(AUDIT, headers=analyst)
    assert denied.status_code == 403
    allowed = client.get(AUDIT, headers=admin_headers)
    assert allowed.status_code == 200


def test_alert_ack_is_audited_once_with_client_ip(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    alert = _create_alert(client, agent_headers)
    headers = {**admin_headers, "X-Forwarded-For": "203.0.113.9, 10.0.0.1"}
    first = client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=headers)
    assert first.status_code == 200, first.text
    second = client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=headers)
    assert second.status_code == 200

    resp = client.get(AUDIT, params={"action": "alert.ack"}, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 1
    entry = body["items"][0]
    assert entry["actor"] == "admin" and entry["actor_role"] == "admin"
    assert entry["resource_type"] == "alert" and entry["resource_id"] == alert["id"]
    assert entry["host_id"] == HOST
    assert entry["outcome"] == "success"
    assert entry["ip"] == "203.0.113.9"
    assert entry["detail"]["severity"] == alert["severity"]


def test_rule_changes_are_audited(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    created = client.post(RULES, json=_rule_payload(), headers=admin_headers)
    assert created.status_code == 201, created.text
    updated = client.patch(f"{RULES}/audit-rule", json={"severity": "high"}, headers=admin_headers)
    assert updated.status_code == 200
    deleted = client.delete(f"{RULES}/audit-rule", headers=admin_headers)
    assert deleted.status_code == 204

    headers = {**admin_headers, "X-Forwarded-For": "198.51.100.7"}
    imported = client.post(
        f"{RULES}/import",
        json={"content": json.dumps({"rules": [_rule_payload(id="imported-rule")]})},
        headers=headers,
    )
    assert imported.status_code == 200, imported.text
    reset = client.post(f"{RULES}/reset", headers=headers)
    assert reset.status_code == 200

    resp = client.get(AUDIT, params={"resource_type": "rule"}, headers=admin_headers)
    body = resp.json()
    actions = [item["action"] for item in body["items"]]
    assert actions.count("rule.create") == 1
    assert actions.count("rule.update") == 1
    assert actions.count("rule.delete") == 1
    assert actions.count("rule.import") == 1
    assert actions.count("rule.reset") == 1
    assert all(item["actor"] == "admin" for item in body["items"])
    reset_entry = next(item for item in body["items"] if item["action"] == "rule.reset")
    assert reset_entry["ip"] == "198.51.100.7"
    import_entry = next(item for item in body["items"] if item["action"] == "rule.import")
    assert import_entry["detail"]["ids"] == ["imported-rule"]

    filtered = client.get(
        AUDIT,
        params={"resource_type": "rule", "action": "rule.delete", "outcome": "success"},
        headers=admin_headers,
    )
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["resource_id"] == "audit-rule"
    none = client.get(AUDIT, params={"actor": "nobody"}, headers=admin_headers)
    assert none.json()["total"] == 0 and none.json()["items"] == []


def test_audit_filters_pagination_and_time_window(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    alert = _create_alert(client, agent_headers)
    client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=admin_headers)
    client.post(RULES, json=_rule_payload(), headers=admin_headers)
    client.patch(f"{RULES}/audit-rule", json={"severity": "high"}, headers=admin_headers)

    all_rows = client.get(AUDIT, headers=admin_headers).json()
    assert all_rows["total"] >= 3
    ids = [item["id"] for item in all_rows["items"]]
    assert ids == sorted(ids, reverse=True)

    page = client.get(AUDIT, params={"limit": 1, "offset": 1}, headers=admin_headers).json()
    assert len(page["items"]) == 1
    assert page["limit"] == 1 and page["offset"] == 1
    assert page["items"][0]["id"] != all_rows["items"][0]["id"]

    by_host = client.get(AUDIT, params={"host_id": HOST}, headers=admin_headers).json()
    assert by_host["total"] == 1 and by_host["items"][0]["action"] == "alert.ack"
    by_outcome = client.get(AUDIT, params={"outcome": "failure"}, headers=admin_headers).json()
    assert by_outcome["total"] == 0

    future = (utcnow() + timedelta(hours=1)).isoformat()
    past = (utcnow() - timedelta(hours=1)).isoformat()
    assert client.get(AUDIT, params={"since": future}, headers=admin_headers).json()["total"] == 0
    assert (
        client.get(AUDIT, params={"since": past, "until": future}, headers=admin_headers).json()[
            "total"
        ]
        == all_rows["total"]
    )
    assert client.get(AUDIT, params={"until": past}, headers=admin_headers).json()["total"] == 0

    assert client.get(AUDIT, params={"limit": 0}, headers=admin_headers).status_code == 422
    assert client.get(AUDIT, params={"limit": 501}, headers=admin_headers).status_code == 422
    assert client.get(AUDIT, params={"offset": -1}, headers=admin_headers).status_code == 422
