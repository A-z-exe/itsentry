"""Agent heartbeat, presence and listing tests."""

from datetime import timedelta

from fastapi.testclient import TestClient

from app.core.utils import utcnow
from app.db.session import SessionLocal
from app.models.agent import Agent
from app.services.agent_service import sweep_offline_agents
from tests.conftest import make_heartbeat, register_agent, send_events


def test_heartbeat_with_api_key_creates_agent(client: TestClient, agent_headers, admin_headers):
    body = register_agent(client, agent_headers, "PC-ENG-07", machine="ENG-WS-07")
    assert body["ok"] is True
    assert body["host_id"] == "PC-ENG-07"
    assert body["next_heartbeat_sec"] == 30
    assert "server_time" in body

    listed = client.get("/api/v1/agents", headers=admin_headers)
    assert listed.status_code == 200
    data = listed.json()
    assert data["total"] == 1
    item = data["items"][0]
    assert item["id"] == "PC-ENG-07"
    assert item["machine"] == "ENG-WS-07"
    assert item["os"] == "windows"
    assert item["ip"] == "10.0.0.42"
    assert item["user"] == "ali"
    assert item["agent_version"] == "0.1.0"
    assert item["online"] is True
    assert item["seconds_since_seen"] <= 5
    assert item["events_24h"] == 0
    assert item["open_alerts"] == 0


def test_heartbeat_updates_existing_agent(client: TestClient, agent_headers, admin_headers):
    register_agent(client, agent_headers, "PC-1", machine="OLD", os="linux", ip="10.0.0.1")
    register_agent(client, agent_headers, "PC-1", machine="NEW", os="", ip="", user=None)
    resp = client.get("/api/v1/agents/PC-1", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["machine"] == "NEW"
    assert data["os"] == "linux"  # empty heartbeat fields keep previous values
    assert data["ip"] == "10.0.0.1"
    assert data["user"] == "ali"
    assert data["recent_events"] == []
    assert data["active_alerts"] == []


def test_heartbeat_requires_credentials(client: TestClient):
    assert client.post("/api/v1/agents/heartbeat", json=make_heartbeat()).status_code == 401
    wrong = client.post(
        "/api/v1/agents/heartbeat",
        json=make_heartbeat(),
        headers={"X-Agent-Key": "wrong"},
    )
    assert wrong.status_code == 401
    bad_bearer = client.post(
        "/api/v1/agents/heartbeat",
        json=make_heartbeat(),
        headers={"Authorization": "Bearer nope"},
    )
    assert bad_bearer.status_code == 401


def test_agent_token_is_bound_to_host(client: TestClient, admin_headers):
    token = client.post(
        "/api/v1/agents/token", json={"host_id": "PC-A", "api_key": "test-agent-key"}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    ok = client.post("/api/v1/agents/heartbeat", json=make_heartbeat("PC-A"), headers=headers)
    assert ok.status_code == 200
    other = client.post("/api/v1/agents/heartbeat", json=make_heartbeat("PC-B"), headers=headers)
    assert other.status_code == 403

    # A user-scoped token is not accepted as agent credentials.
    admin_token = admin_headers["Authorization"]
    user_as_agent = client.post(
        "/api/v1/agents/heartbeat",
        json=make_heartbeat("PC-A"),
        headers={"Authorization": admin_token},
    )
    assert user_as_agent.status_code == 401


def test_heartbeat_validation(client: TestClient, agent_headers):
    bad_host = client.post(
        "/api/v1/agents/heartbeat",
        json=make_heartbeat("bad host!"),
        headers=agent_headers,
    )
    assert bad_host.status_code == 422
    missing = client.post("/api/v1/agents/heartbeat", json={"machine": "x"}, headers=agent_headers)
    assert missing.status_code == 422


def test_agent_token_events_require_registered_agent(client: TestClient):
    token = client.post(
        "/api/v1/agents/token", json={"host_id": "PC-GHOST", "api_key": "test-agent-key"}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    resp = send_events(client, headers, "PC-GHOST", [{"type": "network.sample", "payload": {}}])
    assert resp.status_code == 404


def test_agent_token_events_host_mismatch_is_403(client: TestClient, agent_headers):
    register_agent(client, agent_headers, "PC-A")
    register_agent(client, agent_headers, "PC-B")
    token = client.post(
        "/api/v1/agents/token", json={"host_id": "PC-A", "api_key": "test-agent-key"}
    ).json()["access_token"]
    resp = send_events(
        client,
        {"Authorization": f"Bearer {token}"},
        "PC-B",
        [{"type": "network.sample", "payload": {}}],
    )
    assert resp.status_code == 403


def test_list_agents_filters_status_search_and_pagination(
    client: TestClient, agent_headers, admin_headers
):
    register_agent(client, agent_headers, "PC-ONLINE", machine="Reception Desk")
    register_agent(client, agent_headers, "PC-OFFLINE", machine="Accounting")
    with SessionLocal() as db:
        stale = db.get(Agent, "PC-OFFLINE")
        stale.last_seen = utcnow() - timedelta(minutes=10)
        stale.is_online = False
        # An alert + event to verify activity counts
        from app.models.alert import Alert
        from app.models.event import Event

        db.add(Event(ts=utcnow(), host_id="PC-ONLINE", type="network.sample", payload={}))
        db.add(
            Alert(
                id="ALT-TEST-1",
                ts=utcnow(),
                severity="warning",
                category="TRAFFIC_SPIKE",
                host_id="PC-ONLINE",
                detail={},
                acknowledged=False,
                notification_status="skipped",
            )
        )
        db.commit()

    online = client.get("/api/v1/agents?status=online", headers=admin_headers).json()
    assert [a["id"] for a in online["items"]] == ["PC-ONLINE"]
    assert online["total"] == 1
    assert online["items"][0]["events_24h"] == 1
    assert online["items"][0]["open_alerts"] == 1

    offline = client.get("/api/v1/agents?status=offline", headers=admin_headers).json()
    assert [a["id"] for a in offline["items"]] == ["PC-OFFLINE"]
    assert offline["items"][0]["online"] is False

    by_search = client.get("/api/v1/agents?search=account", headers=admin_headers).json()
    assert [a["id"] for a in by_search["items"]] == ["PC-OFFLINE"]

    limited = client.get("/api/v1/agents?limit=1&offset=1", headers=admin_headers).json()
    assert limited["total"] == 2
    assert len(limited["items"]) == 1


def test_agents_endpoints_require_user_auth(client: TestClient):
    assert client.get("/api/v1/agents").status_code == 401
    assert client.get("/api/v1/agents/PC-1").status_code == 401


def test_get_agent_detail_and_404(client: TestClient, agent_headers, admin_headers):
    register_agent(client, agent_headers, "PC-DETAIL")
    for i in range(12):
        send_events(
            client,
            agent_headers,
            "PC-DETAIL",
            [{"type": "network.sample", "payload": {"seq": i, "bytes_sent_delta": 0}}],
        )
    send_events(
        client,
        agent_headers,
        "PC-DETAIL",
        [{"type": "process.suspicious", "payload": {"pid": 1, "name": "nc.exe"}}],
    )
    resp = client.get("/api/v1/agents/PC-DETAIL", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["recent_events"]) == 10
    assert len(data["active_alerts"]) == 1
    assert data["active_alerts"][0]["category"] == "SUSPICIOUS_PROC"
    assert data["events_24h"] == 13

    assert client.get("/api/v1/agents/DOES-NOT-EXIST", headers=admin_headers).status_code == 404


def test_sweep_offline_agents(client: TestClient, agent_headers, admin_headers, settings):
    register_agent(client, agent_headers, "PC-STALE")
    register_agent(client, agent_headers, "PC-FRESH")
    with SessionLocal() as db:
        stale = db.get(Agent, "PC-STALE")
        stale.last_seen = utcnow() - timedelta(seconds=settings.heartbeat_timeout_sec + 5)
        db.commit()
        assert sweep_offline_agents(db, settings.heartbeat_timeout_sec) == 1
        assert sweep_offline_agents(db, settings.heartbeat_timeout_sec) == 0
        assert db.get(Agent, "PC-STALE").is_online is False
        assert db.get(Agent, "PC-FRESH").is_online is True
