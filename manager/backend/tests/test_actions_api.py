"""API tests for /api/v1/actions, agent delivery, results and the action WebSocket."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.security import hash_password
from app.core.utils import utcnow
from app.models.response import AuditLog
from app.models.user import User
from tests.conftest import (
    SessionLocal,
    make_heartbeat,
    register_agent,
    send_events,
)

ACTIONS = "/api/v1/actions"
HOST = "PC-RESP-01"


@pytest.fixture
def agent(client: TestClient, agent_headers: dict[str, str]) -> str:
    register_agent(client, agent_headers, HOST)
    return HOST


def _analyst_headers(client: TestClient) -> dict[str, str]:
    with SessionLocal() as db:
        db.add(
            User(
                username="analyst1",
                hashed_password=hash_password("analyst-pass-123"),
                role="analyst",
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()
    resp = client.post(
        "/api/v1/auth/login", json={"username": "analyst1", "password": "analyst-pass-123"}
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _agent_token(client: TestClient, host_id: str = HOST) -> str:
    resp = client.post(
        "/api/v1/agents/token", json={"host_id": host_id, "api_key": "test-agent-key"}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _create_kill(client: TestClient, headers: dict[str, str], **overrides) -> dict:
    payload = {"host_id": HOST, "kind": "kill_process", "params": {"pid": 4321}}
    payload.update(overrides)
    resp = client.post(ACTIONS, json=payload, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_actions_require_user_auth(client: TestClient, agent_headers: dict[str, str]):
    register_agent(client, agent_headers, HOST)
    assert client.get(ACTIONS).status_code == 401
    assert (
        client.post(ACTIONS, json={"host_id": HOST, "kind": "network_restore"}).status_code == 401
    )
    assert client.get(f"{ACTIONS}/act_x").status_code == 401
    assert client.post(f"{ACTIONS}/act_x/confirm", json={"token": "12345678"}).status_code == 401
    assert client.get(f"/api/v1/agents/{HOST}/actions/pending").status_code == 401


def test_two_step_confirmation_flow(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    created = _create_kill(client, admin_headers)
    action = created["action"]
    token = created["confirmation_token"]
    assert action["status"] == "pending_confirmation"
    assert action["requested_by"] == "admin"
    assert token and token not in str(action)
    assert created["confirmation_expires_at"] is not None

    # not delivered yet
    assert register_agent(client, agent_headers, HOST)["pending_actions"] == 0
    pending = client.get(f"/api/v1/agents/{HOST}/actions/pending", headers=agent_headers)
    assert pending.status_code == 200
    assert pending.json()["actions"] == []

    listed = client.get(ACTIONS, headers=admin_headers).json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == action["id"]

    wrong = client.post(
        f"{ACTIONS}/{action['id']}/confirm",
        json={"token": "wrong-token-123"},
        headers=admin_headers,
    )
    assert wrong.status_code == 400
    fetched = client.get(f"{ACTIONS}/{action['id']}", headers=admin_headers)
    assert fetched.status_code == 200 and fetched.json()["status"] == "pending_confirmation"

    confirmed = client.post(
        f"{ACTIONS}/{action['id']}/confirm", json={"token": token}, headers=admin_headers
    )
    assert confirmed.status_code == 200, confirmed.text
    body = confirmed.json()
    assert body["status"] == "pending"
    assert body["confirmed_by"] == "admin" and body["confirmed_at"] is not None

    assert register_agent(client, agent_headers, HOST)["pending_actions"] == 1
    pending = client.get(f"/api/v1/agents/{HOST}/actions/pending", headers=agent_headers)
    items = pending.json()["actions"]
    assert len(items) == 1
    assert items[0]["id"] == action["id"]
    assert items[0]["params"] == {"pid": 4321}
    # second fetch is empty (marked delivered)
    again = client.get(f"/api/v1/agents/{HOST}/actions/pending", headers=agent_headers)
    assert again.json()["actions"] == []
    delivered = client.get(f"{ACTIONS}/{action['id']}", headers=admin_headers).json()
    assert delivered["status"] == "delivered" and delivered["delivered_at"] is not None

    result = client.post(
        f"/api/v1/agents/{HOST}/actions/{action['id']}/result",
        json={"status": "completed", "result": {"message": "terminated", "pid": 4321}},
        headers=agent_headers,
    )
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "completed"
    assert result.json()["result"]["pid"] == 4321
    assert result.json()["completed_at"] is not None

    with SessionLocal() as db:
        actions = list(db.query(AuditLog).order_by(AuditLog.id))
    recorded = [row.action for row in actions]
    assert recorded.count("action.create") >= 1
    assert "action.confirm" in recorded
    assert "action.result" in recorded
    failed_confirm = [
        row for row in actions if row.action == "action.confirm" and row.outcome == "failure"
    ]
    assert failed_confirm


def test_non_sensitive_action_is_delivered_without_confirmation(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    resp = client.post(
        ACTIONS,
        json={"host_id": HOST, "kind": "network_restore", "params": {}},
        headers=admin_headers,
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["confirmation_token"] is None
    assert body["action"]["status"] == "pending"
    pending = client.get(f"/api/v1/agents/{HOST}/actions/pending", headers=agent_headers).json()
    assert [item["kind"] for item in pending["actions"]] == ["network_restore"]


def test_admin_only_endpoints_and_validation(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    analyst = _analyst_headers(client)
    created = _create_kill(client, admin_headers)
    action_id = created["action"]["id"]
    token = created["confirmation_token"]
    assert (
        client.post(
            ACTIONS, json={"host_id": HOST, "kind": "network_restore"}, headers=analyst
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{ACTIONS}/{action_id}/confirm", json={"token": token}, headers=analyst
        ).status_code
        == 403
    )
    assert client.post(f"{ACTIONS}/{action_id}/cancel", headers=analyst).status_code == 403
    assert (
        client.post(f"{ACTIONS}/{action_id}/confirmation-token", headers=analyst).status_code == 403
    )
    # read access is allowed for analysts
    assert client.get(ACTIONS, headers=analyst).status_code == 200
    assert client.get(f"{ACTIONS}/{action_id}", headers=analyst).status_code == 200

    missing = client.post(
        ACTIONS, json={"host_id": "PC-NOPE", "kind": "network_restore"}, headers=admin_headers
    )
    assert missing.status_code == 404
    bad_params = client.post(
        ACTIONS,
        json={"host_id": HOST, "kind": "kill_process", "params": {"pid": 2}},
        headers=admin_headers,
    )
    assert bad_params.status_code == 400
    assert client.get(f"{ACTIONS}/act_missing", headers=admin_headers).status_code == 404
    assert (
        client.post(
            f"{ACTIONS}/act_missing/confirm", json={"token": "12345678"}, headers=admin_headers
        ).status_code
        == 404
    )
    assert client.post(f"{ACTIONS}/act_missing/cancel", headers=admin_headers).status_code == 404
    assert (
        client.post(f"{ACTIONS}/act_missing/confirmation-token", headers=admin_headers).status_code
        == 404
    )
    assert (
        client.post(
            ACTIONS, json={"host_id": HOST, "kind": "format_disk"}, headers=admin_headers
        ).status_code
        == 422
    )


def test_alert_link_validation(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    register_agent(client, agent_headers, "PC-OTHER")
    resp = send_events(
        client,
        agent_headers,
        "PC-OTHER",
        [
            {
                "type": "process.suspicious",
                "payload": {"pid": 1234, "name": "x.exe", "risk_score": 3},
            }
        ],
    )
    alert_id = resp.json()["alerts_created"][0]["id"]

    unknown = client.post(
        ACTIONS,
        json={
            "host_id": HOST,
            "kind": "kill_process",
            "params": {"pid": 10},
            "alert_id": "ALT-NOPE",
        },
        headers=admin_headers,
    )
    assert unknown.status_code == 404
    mismatch = client.post(
        ACTIONS,
        json={"host_id": HOST, "kind": "kill_process", "params": {"pid": 10}, "alert_id": alert_id},
        headers=admin_headers,
    )
    assert mismatch.status_code == 400
    ok = client.post(
        ACTIONS,
        json={
            "host_id": "PC-OTHER",
            "kind": "kill_process",
            "params": {"pid": 10},
            "alert_id": alert_id,
        },
        headers=admin_headers,
    )
    assert ok.status_code == 201
    assert ok.json()["action"]["alert_id"] == alert_id


def test_cancel_reissue_and_list_filters(
    client: TestClient, admin_headers: dict[str, str], agent: str
):
    created = _create_kill(client, admin_headers)
    action_id = created["action"]["id"]
    old_token = created["confirmation_token"]
    reissued = client.post(f"{ACTIONS}/{action_id}/confirmation-token", headers=admin_headers)
    assert reissued.status_code == 200, reissued.text
    new_token = reissued.json()["confirmation_token"]
    assert new_token != old_token
    stale = client.post(
        f"{ACTIONS}/{action_id}/confirm", json={"token": old_token}, headers=admin_headers
    )
    assert stale.status_code == 400
    cancelled = client.post(f"{ACTIONS}/{action_id}/cancel", headers=admin_headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled" and cancelled.json()["error"] == (
        "cancelled by admin"
    )
    assert client.post(f"{ACTIONS}/{action_id}/cancel", headers=admin_headers).status_code == 409
    assert (
        client.post(
            f"{ACTIONS}/{action_id}/confirm", json={"token": new_token}, headers=admin_headers
        ).status_code
        == 409
    )
    assert (
        client.post(f"{ACTIONS}/{action_id}/confirmation-token", headers=admin_headers).status_code
        == 409
    )

    other = client.post(
        ACTIONS,
        json={"host_id": HOST, "kind": "screen_capture", "params": {"format": "png"}},
        headers=admin_headers,
    ).json()["action"]
    listed = client.get(
        ACTIONS,
        params={"kind": "screen_capture", "status": "pending_confirmation"},
        headers=admin_headers,
    ).json()
    assert listed["total"] == 1
    assert listed["items"][0]["id"] == other["id"]
    assert (
        client.get(ACTIONS, params={"host_id": "PC-OTHER"}, headers=admin_headers).json()["total"]
        == 0
    )
    assert client.get(ACTIONS, params={"limit": 1, "offset": 1}, headers=admin_headers).json()[
        "items"
    ]


def test_agent_delivery_endpoints_enforce_host_binding(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    register_agent(client, agent_headers, "PC-OTHER")
    created = _create_kill(client, admin_headers)
    action_id = created["action"]["id"]
    client.post(
        f"{ACTIONS}/{action_id}/confirm",
        json={"token": created["confirmation_token"]},
        headers=admin_headers,
    )
    other_token = _agent_token(client, "PC-OTHER")
    other_headers = {"Authorization": f"Bearer {other_token}"}
    assert (
        client.get(f"/api/v1/agents/{HOST}/actions/pending", headers=other_headers).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/agents/PC-OTHER/actions/{action_id}/result",
            json={"status": "completed", "result": {}},
            headers=other_headers,
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/v1/agents/{HOST}/actions/{action_id}/result",
            json={"status": "completed", "result": {}},
            headers=agent_headers,
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/agents/{HOST}/actions/act_missing/result",
            json={"status": "completed", "result": {}},
            headers=agent_headers,
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/agents/{HOST}/actions/{action_id}/result",
            json={"status": "queued", "result": {}},
            headers=agent_headers,
        ).status_code
        == 422
    )
    # api-key principal can query any existing host; unknown host is a 404
    assert (
        client.get("/api/v1/agents/PC-GHOST/actions/pending", headers=agent_headers).status_code
        == 404
    )
    # heartbeat reports the count of queued actions without consuming them
    second = _create_kill(client, admin_headers)
    client.post(
        f"{ACTIONS}/{second['action']['id']}/confirm",
        json={"token": second["confirmation_token"]},
        headers=admin_headers,
    )
    beat = client.post("/api/v1/agents/heartbeat", json=make_heartbeat(HOST), headers=agent_headers)
    assert beat.status_code == 200 and beat.json()["pending_actions"] == 1
    pending = client.get(
        f"/api/v1/agents/{HOST}/actions/pending",
        headers={"Authorization": f"Bearer {_agent_token(client)}"},
    )
    assert [item["id"] for item in pending.json()["actions"]] == [second["action"]["id"]]


def test_websocket_auth_and_messaging(
    client: TestClient, admin_headers: dict[str, str], agent: str, agent_headers: dict[str, str]
):
    token = _agent_token(client)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/v1/ws/agents/{HOST}"):
            pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/v1/ws/agents/{HOST}?token=bad-token"):
            pass
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(f"/api/v1/ws/agents/PC-OTHER?token={token}"):
            pass
    with client.websocket_connect(
        f"/api/v1/ws/agents/{HOST}", headers={"Authorization": f"Bearer {token}"}
    ) as ws:
        hello = ws.receive_json()
        assert hello == {"type": "connected", "host_id": HOST, "pending_actions": 0}
        ws.send_json({"type": "ping"})
        assert ws.receive_json() == {"type": "pong"}
        ws.send_text("not json")
        assert ws.receive_json()["type"] == "error"
        ws.send_text("[1, 2]")
        assert ws.receive_json()["type"] == "error"
        ws.send_json({"type": "unknown"})
        assert ws.receive_json()["detail"] == "unsupported message type"

        created = _create_kill(client, admin_headers)
        action_id = created["action"]["id"]
        # pending_confirmation is not pushed before confirmation
        confirmed = client.post(
            f"{ACTIONS}/{action_id}/confirm",
            json={"token": created["confirmation_token"]},
            headers=admin_headers,
        )
        assert confirmed.status_code == 200
        pushed = ws.receive_json()
        assert pushed["type"] == "action"
        assert pushed["action"]["id"] == action_id
        assert pushed["action"]["kind"] == "kill_process"

        ws.send_json({"type": "result", "action_id": action_id, "status": "pending"})
        assert ws.receive_json()["type"] == "error"
        ws.send_json({"type": "result", "action_id": "act_missing", "status": "completed"})
        ack = ws.receive_json()
        assert ack["type"] == "result_ack" and ack["ok"] is False
        ws.send_json(
            {
                "type": "result",
                "action_id": action_id,
                "status": "completed",
                "result": {"pid": 4321},
            }
        )
        ack = ws.receive_json()
        assert ack["type"] == "result_ack" and ack["ok"] is True
        assert ack["status"] == "completed"
        ws.send_json({"type": "result", "action_id": action_id, "status": "completed"})
        duplicate = ws.receive_json()
        assert duplicate["ok"] is True
        stored = client.get(f"{ACTIONS}/{action_id}", headers=admin_headers).json()
        assert stored["status"] == "completed" and stored["result"] == {"pid": 4321}
    assert client.app.state.action_hub.connection_count() == 0


def test_websocket_unknown_host_is_closed(client: TestClient):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            "/api/v1/ws/agents/PC-NOPE", headers={"Authorization": "Bearer garbage"}
        ):
            pass
