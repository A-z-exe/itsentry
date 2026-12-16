"""Event ingestion tests: storage, alert rules, cooldown, validation, listing."""

from datetime import timedelta

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.utils import utcnow
from app.services.telegram import TelegramNotifier
from tests.conftest import app, register_agent, send_events


def _setup(client: TestClient, agent_headers: dict, host_id: str = "PC-EVT-01") -> None:
    register_agent(client, agent_headers, host_id)


def test_ingest_benign_events_persists_and_lists(client: TestClient, agent_headers, admin_headers):
    _setup(client, agent_headers)
    resp = send_events(
        client,
        agent_headers,
        "PC-EVT-01",
        [
            {
                "type": "network.sample",
                "ts": "2026-12-16T09:41:22Z",
                "payload": {"total_conns": 3, "bytes_sent_delta": 1024},
            },
            {"type": "process.snapshot", "payload": {"total": 40, "suspicious_count": 0}},
        ],
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body == {"accepted": 2, "alerts_created": []}

    listed = client.get("/api/v1/events", headers=admin_headers)
    assert listed.status_code == 200
    data = listed.json()
    assert data["total"] == 2
    assert data["limit"] == 100 and data["offset"] == 0
    types = {item["type"] for item in data["items"]}
    assert types == {"network.sample", "process.snapshot"}
    sample = next(i for i in data["items"] if i["type"] == "network.sample")
    assert sample["host_id"] == "PC-EVT-01"
    assert sample["payload"]["total_conns"] == 3
    assert sample["ts"].startswith("2026-12-16T09:41:22")


def test_ingest_requires_agent_auth_and_known_agent(client: TestClient, agent_headers):
    no_auth = send_events(client, {}, "PC-X", [{"type": "network.sample", "payload": {}}])
    assert no_auth.status_code == 401
    unknown = send_events(
        client, agent_headers, "PC-UNKNOWN", [{"type": "network.sample", "payload": {}}]
    )
    assert unknown.status_code == 404


def test_ingest_validation(client: TestClient, agent_headers):
    _setup(client, agent_headers)
    empty = send_events(client, agent_headers, "PC-EVT-01", [])
    assert empty.status_code == 422
    too_many = send_events(
        client,
        agent_headers,
        "PC-EVT-01",
        [{"type": "network.sample", "payload": {}}] * 101,
    )
    assert too_many.status_code == 422
    bad_type = send_events(
        client, agent_headers, "PC-EVT-01", [{"type": "Bad Type", "payload": {}}]
    )
    assert bad_type.status_code == 422
    single_segment = send_events(
        client, agent_headers, "PC-EVT-01", [{"type": "heartbeat", "payload": {}}]
    )
    assert single_segment.status_code == 422
    huge = send_events(
        client,
        agent_headers,
        "PC-EVT-01",
        [{"type": "network.sample", "payload": {"blob": "x" * 20_000}}],
    )
    assert huge.status_code == 422


def test_suspicious_process_creates_medium_alert_with_skipped_notification(
    client: TestClient, agent_headers, admin_headers
):
    _setup(client, agent_headers)
    resp = send_events(
        client,
        agent_headers,
        "PC-EVT-01",
        [
            {
                "type": "process.suspicious",
                "payload": {
                    "pid": 4321,
                    "name": "powershell.exe",
                    "cmdline": "powershell -enc ABC",
                    "username": "CORP\\ali",
                    "risk_score": 3,
                },
            }
        ],
    )
    assert resp.status_code == 200
    created = resp.json()["alerts_created"]
    assert len(created) == 1
    assert created[0]["category"] == "SUSPICIOUS_PROC"
    assert created[0]["severity"] == "medium"
    assert created[0]["id"].startswith("ALT-")

    alerts = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    alert = alerts[0]
    assert alert["id"] == created[0]["id"]
    assert alert["host_id"] == "PC-EVT-01"
    assert alert["user"] == "CORP\\ali"
    assert alert["detail"]["name"] == "powershell.exe"
    assert alert["notification_status"] == "skipped"  # telegram not configured
    assert alert["acknowledged"] is False
    assert alert["acknowledged_at"] is None
    assert alert["ai_summary"] is None


def test_dry_run_notification_status_when_telegram_configured(
    client: TestClient, agent_headers, settings: Settings
):
    _setup(client, agent_headers)
    dry_settings = settings.model_copy(
        update={
            "telegram_bot_token": "123:TEST-TOKEN",
            "telegram_chat_id": "-100123",
            "telegram_dry_run": True,
        }
    )
    app.state.notifier = TelegramNotifier(dry_settings)
    resp = send_events(
        client,
        agent_headers,
        "PC-EVT-01",
        [{"type": "honeypot.touch", "payload": {"canary": "c1", "path": "/tmp/x"}}],
    )
    assert resp.status_code == 200
    alert_id = resp.json()["alerts_created"][0]["id"]
    from app.db.session import SessionLocal
    from app.models.alert import Alert

    with SessionLocal() as db:
        alert = db.get(Alert, alert_id)
        assert alert.notification_status == "dry_run"
        assert alert.severity == "critical"
        assert alert.category == "HONEYPOT_TOUCHED"


def test_immediate_rules_and_cooldown(client: TestClient, agent_headers, admin_headers):
    _setup(client, agent_headers)
    cases = [
        ("fim.event", {"path": "/etc/passwd", "action": "modified"}, "FIM_VIOLATION", "high"),
        ("policy.violation", {"target": "panel", "pid": 9}, "PANEL_ACCESS_ATTEMPT", "critical"),
        ("honeypot.touch", {"port": 22, "canary": "ssh"}, "HONEYPOT_TOUCHED", "critical"),
    ]
    for event_type, payload, category, severity in cases:
        first = send_events(
            client, agent_headers, "PC-EVT-01", [{"type": event_type, "payload": payload}]
        ).json()["alerts_created"]
        assert len(first) == 1
        assert first[0]["category"] == category
        assert first[0]["severity"] == severity

        # Same host + category within cooldown -> suppressed
        second = send_events(
            client, agent_headers, "PC-EVT-01", [{"type": event_type, "payload": payload}]
        ).json()["alerts_created"]
        assert second == []

    assert client.get("/api/v1/alerts", headers=admin_headers).json()["total"] == 3


def test_traffic_spike_sliding_window(client: TestClient, agent_headers, admin_headers, settings):
    _setup(client, agent_headers)
    # Threshold is 10 MB in test settings; split into 3 samples (5 + 3 + 3 MB)
    payloads = [5 * 1024 * 1024, 3 * 1024 * 1024, 3 * 1024 * 1024]
    now = utcnow()
    results = []
    for i, sent in enumerate(payloads):
        ts = (now + timedelta(seconds=i)).isoformat() + "Z"
        resp = send_events(
            client,
            agent_headers,
            "PC-EVT-01",
            [
                {
                    "type": "network.sample",
                    "ts": ts,
                    "payload": {"bytes_sent_delta": sent, "total_conns": 5},
                }
            ],
        )
        results.append(resp.json()["alerts_created"])

    assert results[0] == [] and results[1] == []
    assert len(results[2]) == 1
    alert_id = results[2][0]["id"]
    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]
    assert alert["id"] == alert_id
    assert alert["category"] == "TRAFFIC_SPIKE"
    assert alert["severity"] == "warning"
    assert alert["detail"]["total_bytes"] == 11 * 1024 * 1024
    assert alert["detail"]["threshold_mb"] == settings.traffic_spike_mb_min
    assert alert["detail"]["window_sec"] == settings.traffic_window_sec
    assert alert["detail"]["samples"] == 3


def test_traffic_window_expires_old_samples(client: TestClient, agent_headers):
    _setup(client, agent_headers)
    base = utcnow() - timedelta(minutes=5)
    for sent, offset in [(8 * 1024 * 1024, 0), (8 * 1024 * 1024, 120)]:
        ts = (base + timedelta(seconds=offset)).isoformat() + "Z"
        resp = send_events(
            client,
            agent_headers,
            "PC-EVT-01",
            [{"type": "network.sample", "ts": ts, "payload": {"bytes_sent_delta": sent}}],
        )
        assert resp.json()["alerts_created"] == []


def test_events_listing_filters_and_ordering(client: TestClient, agent_headers, admin_headers):
    _setup(client, agent_headers, "PC-1")
    _setup(client, agent_headers, "PC-2")
    send_events(
        client,
        agent_headers,
        "PC-1",
        [
            {"type": "network.sample", "ts": "2026-12-16T08:00:00Z", "payload": {"n": 1}},
            {"type": "process.snapshot", "ts": "2026-12-16T09:00:00Z", "payload": {"n": 2}},
        ],
    )
    send_events(
        client,
        agent_headers,
        "PC-2",
        [{"type": "network.sample", "ts": "2026-12-16T10:00:00Z", "payload": {"n": 3}}],
    )

    by_host = client.get("/api/v1/events?host_id=PC-1", headers=admin_headers).json()
    assert by_host["total"] == 2
    by_type = client.get("/api/v1/events?type=network.sample", headers=admin_headers).json()
    assert by_type["total"] == 2
    desc = client.get("/api/v1/events?order=desc", headers=admin_headers).json()["items"]
    assert [i["payload"]["n"] for i in desc] == [3, 2, 1]
    asc = client.get("/api/v1/events?order=asc", headers=admin_headers).json()["items"]
    assert [i["payload"]["n"] for i in asc] == [1, 2, 3]
    windowed = client.get(
        "/api/v1/events?since=2026-12-16T08:30:00Z&until=2026-12-16T09:30:00Z",
        headers=admin_headers,
    ).json()
    assert [i["payload"]["n"] for i in windowed["items"]] == [2]
    page = client.get("/api/v1/events?limit=1&offset=1&order=asc", headers=admin_headers).json()
    assert page["total"] == 3 and len(page["items"]) == 1 and page["items"][0]["payload"]["n"] == 2


def test_events_endpoint_requires_auth(client: TestClient):
    assert client.get("/api/v1/events").status_code == 401
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/stats/overview").status_code == 401
