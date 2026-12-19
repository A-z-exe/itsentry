"""Alert listing and acknowledgement tests."""

from fastapi.testclient import TestClient

from tests.conftest import register_agent, send_events


def _seed_alerts(client: TestClient, agent_headers: dict) -> None:
    register_agent(client, agent_headers, "PC-AL-01")
    send_events(
        client,
        agent_headers,
        "PC-AL-01",
        [
            {"type": "process.suspicious", "payload": {"name": "certutil.exe"}},
            {"type": "fim.event", "payload": {"path": "/etc/hosts"}},
            {
                "type": "honeypot.touch",
                "payload": {"port": 445},
                "ts": "2026-12-15T00:00:00Z",
            },
        ],
    )


def test_list_filters_and_total(client: TestClient, agent_headers, admin_headers):
    _seed_alerts(client, agent_headers)

    all_alerts = client.get("/api/v1/alerts", headers=admin_headers).json()
    assert all_alerts["total"] == 3
    assert len(all_alerts["items"]) == 3

    by_sev = client.get("/api/v1/alerts?severity=critical", headers=admin_headers).json()
    assert by_sev["total"] == 1
    assert by_sev["items"][0]["category"] == "HONEYPOT_TOUCHED"

    by_cat = client.get("/api/v1/alerts?category=FIM_VIOLATION", headers=admin_headers).json()
    assert by_cat["total"] == 1

    by_host = client.get("/api/v1/alerts?host_id=PC-AL-01", headers=admin_headers).json()
    assert by_host["total"] == 3
    other_host = client.get("/api/v1/alerts?host_id=PC-OTHER", headers=admin_headers).json()
    assert other_host["total"] == 0

    recent = client.get("/api/v1/alerts?since=2026-12-16T00:00:00Z", headers=admin_headers).json()
    assert recent["total"] == 2

    paged = client.get("/api/v1/alerts?limit=1&offset=1", headers=admin_headers).json()
    assert paged["total"] == 3 and len(paged["items"]) == 1

    bad_sev = client.get("/api/v1/alerts?severity=extreme", headers=admin_headers)
    assert bad_sev.status_code == 422


def test_ack_alert_is_idempotent(client: TestClient, agent_headers, admin_headers):
    _seed_alerts(client, agent_headers)
    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]

    resp = client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=admin_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["alert"]["acknowledged"] is True
    first_ack_at = body["alert"]["acknowledged_at"]
    assert first_ack_at is not None

    again = client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=admin_headers)
    assert again.status_code == 200
    assert again.json()["alert"]["acknowledged_at"] == first_ack_at

    open_only = client.get("/api/v1/alerts?acknowledged=false", headers=admin_headers).json()
    assert open_only["total"] == 2
    acked_only = client.get("/api/v1/alerts?acknowledged=true", headers=admin_headers).json()
    assert acked_only["total"] == 1


def test_ack_requires_admin(client: TestClient, agent_headers, admin_headers, analyst_headers):
    _seed_alerts(client, agent_headers)
    alert = client.get("/api/v1/alerts", headers=admin_headers).json()["items"][0]

    denied = client.post(f"/api/v1/alerts/{alert['id']}/ack", headers=analyst_headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "این عملیات فقط برای مدیران مجاز است"
    unchanged = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    assert all(item["acknowledged"] is False for item in unchanged)

    # analysts can still list alerts
    assert client.get("/api/v1/alerts", headers=analyst_headers).status_code == 200


def test_ack_unknown_alert_404_and_auth_required(client: TestClient, admin_headers):
    assert client.post("/api/v1/alerts/ALT-NOPE/ack", headers=admin_headers).status_code == 404
    assert client.post("/api/v1/alerts/ALT-NOPE/ack").status_code == 401
