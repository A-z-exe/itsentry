"""Dashboard overview statistics tests."""

from datetime import timedelta

from fastapi.testclient import TestClient

from app.core.utils import utcnow
from app.db.session import SessionLocal
from app.models.agent import Agent
from tests.conftest import register_agent, send_events


def test_overview_counts_and_timeline(client: TestClient, agent_headers, admin_headers):
    register_agent(client, agent_headers, "PC-S1")
    register_agent(client, agent_headers, "PC-S2")
    with SessionLocal() as db:
        stale = db.get(Agent, "PC-S2")
        stale.last_seen = utcnow() - timedelta(hours=2)
        db.commit()

    send_events(
        client,
        agent_headers,
        "PC-S1",
        [
            {"type": "network.sample", "payload": {"bytes_sent_delta": 11 * 1024 * 1024}},
            {"type": "process.suspicious", "payload": {"name": "nc.exe"}},
            {"type": "fim.event", "payload": {"path": "/etc/hosts"}},
            {"type": "honeypot.touch", "payload": {"port": 23}},
            {"type": "policy.violation", "payload": {"target": "panel"}},
        ],
    )
    # Old event outside the 24h window should count in total but not last_24h.
    send_events(
        client,
        agent_headers,
        "PC-S1",
        [
            {
                "type": "network.sample",
                "ts": (utcnow() - timedelta(days=3)).isoformat() + "Z",
                "payload": {"bytes_sent_delta": 0},
            }
        ],
    )

    resp = client.get("/api/v1/stats/overview", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["agents"] == {"total": 2, "online": 1, "offline": 1}
    assert data["events"] == {"last_24h": 5, "total": 6}
    assert data["alerts"] == {"open": 5, "critical": 2, "high": 1, "medium": 1, "warning": 1}
    timeline = data["timeline"]
    assert len(timeline) == 24
    assert sum(point["events"] for point in timeline) == 5
    assert sum(point["alerts"] for point in timeline) == 5
    assert timeline == sorted(timeline, key=lambda p: p["ts"])


def test_overview_empty_database(client: TestClient, admin_headers):
    data = client.get("/api/v1/stats/overview", headers=admin_headers).json()
    assert data["agents"] == {"total": 0, "online": 0, "offline": 0}
    assert data["events"] == {"last_24h": 0, "total": 0}
    assert data["alerts"] == {"open": 0, "critical": 0, "high": 0, "medium": 0, "warning": 0}
    assert len(data["timeline"]) == 24
    assert all(point["events"] == 0 and point["alerts"] == 0 for point in data["timeline"])
