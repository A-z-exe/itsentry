"""AI API tests: status, incident summary cache, daily report, chat, anomalies."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from tests.conftest import app, register_agent, send_events


class FakeLLM:
    def __init__(
        self,
        reply: str = "پاسخ آزمایشی مدل",
        *,
        enabled: bool = True,
        provider: str = "openai",
        model: str = "fake-model",
        error: Exception | None = None,
        api_key_configured: bool = True,
    ) -> None:
        self.reply = reply
        self.enabled = enabled
        self.provider = provider
        self.model = model
        self.error = error
        self.api_key_configured = api_key_configured
        self.calls: list[dict] = []

    def chat(self, messages, *, max_tokens=None, temperature=None) -> str:
        self.calls.append(
            {"messages": messages, "max_tokens": max_tokens, "temperature": temperature}
        )
        if self.error is not None:
            raise self.error
        return self.reply

    def status(self) -> dict:
        return {
            "provider": self.provider if self.enabled else "disabled",
            "enabled": self.enabled,
            "model": self.model if self.enabled else None,
            "base_url": "https://llm.example/v1" if self.enabled else None,
            "api_key_configured": self.api_key_configured,
        }


def _first_alert(client: TestClient, admin_headers: dict, agent_headers: dict) -> dict:
    register_agent(client, agent_headers, "PC-AI-01")
    send_events(
        client,
        agent_headers,
        "PC-AI-01",
        [{"type": "process.suspicious", "payload": {"name": "certutil.exe"}}],
    )
    items = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    assert items, "expected at least one alert"
    return items[0]


# --------------------------------------------------------------------------- auth
def test_ai_endpoints_require_jwt(client: TestClient):
    calls = [
        ("get", "/api/v1/ai/status", None),
        ("post", "/api/v1/ai/incidents/ALT-1/summary", None),
        ("get", "/api/v1/ai/reports/daily", None),
        ("post", "/api/v1/ai/chat", {"message": "سلام"}),
        ("get", "/api/v1/ai/anomalies", None),
        ("post", "/api/v1/ai/anomalies/scan", None),
    ]
    for method, url, body in calls:
        resp = (
            getattr(client, method)(url, json=body)
            if body is not None
            else getattr(client, method)(url)
        )
        assert resp.status_code == 401, (url, resp.text)
    agent = client.get("/api/v1/ai/status", headers={"X-Agent-Key": "test-agent-key"})
    assert agent.status_code == 401


# --------------------------------------------------------------------------- status
def test_ai_status_reports_provider_and_settings(client: TestClient, admin_headers):
    app.state.llm = FakeLLM(provider="openai", model="gpt-test", api_key_configured=True)
    resp = client.get("/api/v1/ai/status", headers=admin_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["provider"] == "openai"
    assert body["enabled"] is True
    assert body["model"] == "gpt-test"
    assert body["base_url"] == "https://llm.example/v1"
    assert body["api_key_configured"] is True
    assert body["anomaly"]["enabled"] is True
    assert body["anomaly"]["method"] == "hybrid"
    assert body["anomaly"]["interval_sec"] == 3600
    assert body["anomaly"]["min_samples"] == 10
    assert body["anomaly"]["threshold"] == 3.5
    assert body["daily_report"] == {"enabled": False, "hour_utc": 7}
    assert "key" not in resp.text.replace("api_key_configured", "")


def test_ai_status_disabled_default(client: TestClient, admin_headers):
    body = client.get("/api/v1/ai/status", headers=admin_headers).json()
    assert body["provider"] == "disabled"
    assert body["enabled"] is False
    assert body["model"] is None
    assert body["api_key_configured"] is False


# --------------------------------------------------------------------------- summary
def test_incident_summary_404(client: TestClient, admin_headers):
    resp = client.post("/api/v1/ai/incidents/ALT-NOPE/summary", headers=admin_headers)
    assert resp.status_code == 404
    assert resp.json()["detail"] == "هشدار پیدا نشد"


def test_incident_summary_fallback_cache_and_force(
    client: TestClient, admin_headers, agent_headers
):
    alert = _first_alert(client, admin_headers, agent_headers)
    # Default provider is disabled -> deterministic fallback, cached on the alert.
    resp = client.post(f"/api/v1/ai/incidents/{alert['id']}/summary", headers=admin_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == alert["id"]
    assert body["provider"] == "fallback"
    assert body["model"] == ""
    assert body["cached"] is False
    assert body["events_considered"] == 1
    assert "خلاصه خودکار" in body["summary"]
    assert alert["category"] in body["summary"]
    assert "PC-AI-01" in body["summary"]
    assert body["generated_at"]

    # Cached response: no LLM call, flagged as cached.
    llm = FakeLLM("خلاصه مدل")
    app.state.llm = llm
    cached = client.post(f"/api/v1/ai/incidents/{alert['id']}/summary", headers=admin_headers)
    assert cached.status_code == 200
    cached_body = cached.json()
    assert cached_body["cached"] is True
    assert cached_body["summary"] == body["summary"]
    assert llm.calls == []

    # Force regenerates using the LLM and updates the stored summary.
    forced = client.post(
        f"/api/v1/ai/incidents/{alert['id']}/summary",
        json={"force": True},
        headers=admin_headers,
    )
    assert forced.status_code == 200
    forced_body = forced.json()
    assert forced_body["cached"] is False
    assert forced_body["summary"] == "خلاصه مدل"
    assert forced_body["provider"] == "openai"
    assert forced_body["model"] == "fake-model"
    assert forced_body["events_considered"] == 1
    assert len(llm.calls) == 1

    listed = client.get("/api/v1/alerts", headers=admin_headers).json()["items"]
    matched = next(item for item in listed if item["id"] == alert["id"])
    assert matched["ai_summary"] == "خلاصه مدل"


def test_incident_summary_accepts_empty_body_and_rejects_extra(
    client: TestClient, admin_headers, agent_headers
):
    alert = _first_alert(client, admin_headers, agent_headers)
    empty = client.post(f"/api/v1/ai/incidents/{alert['id']}/summary", headers=admin_headers)
    assert empty.status_code == 200
    extra = client.post(
        f"/api/v1/ai/incidents/{alert['id']}/summary",
        json={"force": True, "unexpected": 1},
        headers=admin_headers,
    )
    assert extra.status_code == 422


# --------------------------------------------------------------------------- daily report
def test_daily_report_endpoint_returns_stats_and_narrative(
    client: TestClient, admin_headers, agent_headers
):
    register_agent(client, agent_headers, "PC-AI-02")
    send_events(
        client,
        agent_headers,
        "PC-AI-02",
        [
            {"type": "process.suspicious", "payload": {"name": "certutil.exe"}},
            {"type": "fim.event", "payload": {"path": "/etc/hosts"}},
        ],
    )
    today = datetime.utcnow().date().isoformat()
    # Default (yesterday) has no events, only the deterministic fallback narrative.
    default_resp = client.get("/api/v1/ai/reports/daily", headers=admin_headers)
    assert default_resp.status_code == 200
    default_body = default_resp.json()
    assert default_body["provider"] == "fallback"
    assert default_body["model"] == ""
    assert default_body["date"] != today
    assert "رویدادی ثبت نشد" in default_body["narrative"]
    assert default_body["stats"]["events"]["total"] == 0
    assert default_body["stats"]["agents"]["total"] == 1
    assert len(default_body["stats"]["events"]["timeline"]) == 24

    # Explicit date (today UTC) includes the seeded events.
    app.state.llm = FakeLLM("روایت گزارش")
    with_llm = client.get(f"/api/v1/ai/reports/daily?date={today}", headers=admin_headers)
    assert with_llm.status_code == 200
    body = with_llm.json()
    assert body["date"] == today
    assert body["provider"] == "openai"
    assert body["model"] == "fake-model"
    assert body["narrative"] == "روایت گزارش"
    assert "روایت گزارش" not in default_body["narrative"]
    stats = body["stats"]
    assert set(stats) == {"date", "events", "alerts", "anomalies", "agents"}
    assert stats["agents"]["total"] == 1
    assert stats["events"]["total"] >= 2
    assert stats["events"]["active_hosts"] == 1
    assert stats["events"]["by_type"]["fim.event"] == 1
    assert stats["alerts"]["total"] >= 1
    assert stats["anomalies"]["total"] == 0

    bad = client.get("/api/v1/ai/reports/daily?date=not-a-date", headers=admin_headers)
    assert bad.status_code == 422


# --------------------------------------------------------------------------- chat
def test_chat_disabled_returns_503(client: TestClient, admin_headers):
    resp = client.post("/api/v1/ai/chat", json={"message": "وضعیت چیست؟"}, headers=admin_headers)
    assert resp.status_code == 503
    assert "فعال نیست" in resp.json()["detail"]


def test_chat_success_with_context_and_history(client: TestClient, admin_headers, agent_headers):
    _first_alert(client, admin_headers, agent_headers)
    llm = FakeLLM("دو هشدار باز وجود دارد.")
    app.state.llm = llm
    resp = client.post(
        "/api/v1/ai/chat",
        json={
            "message": "وضعیت هشدارها چطور است؟",
            "history": [
                {"role": "user", "content": "سلام"},
                {"role": "assistant", "content": "سلام! چطور کمک کنم؟"},
            ],
        },
        headers=admin_headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body == {
        "reply": "دو هشدار باز وجود دارد.",
        "provider": "openai",
        "model": "fake-model",
        "used_context": True,
    }
    messages = llm.calls[0]["messages"]
    assert messages[0]["role"] == "system"
    assert "PC-AI-01" in messages[0]["content"]
    assert "<untrusted_events>" in messages[0]["content"]
    assert messages[1] == {"role": "user", "content": "سلام"}
    assert messages[2] == {"role": "assistant", "content": "سلام! چطور کمک کنم؟"}
    assert messages[3] == {"role": "user", "content": "وضعیت هشدارها چطور است؟"}


def test_chat_without_context(client: TestClient, admin_headers):
    llm = FakeLLM("پاسخ")
    app.state.llm = llm
    resp = client.post(
        "/api/v1/ai/chat",
        json={"message": "سلام", "use_context": False},
        headers=admin_headers,
    )
    assert resp.status_code == 200
    assert resp.json()["used_context"] is False
    system = llm.calls[0]["messages"][0]["content"]
    assert "<untrusted_events>" not in system


def test_chat_llm_error_returns_502(client: TestClient, admin_headers):
    from app.services.llm import LLMError

    app.state.llm = FakeLLM(error=LLMError("openai returned HTTP 500"))
    resp = client.post("/api/v1/ai/chat", json={"message": "سلام"}, headers=admin_headers)
    assert resp.status_code == 502
    assert "ناموفق" in resp.json()["detail"]
    assert "HTTP 500" in resp.json()["detail"]


def test_chat_validates_payload(client: TestClient, admin_headers):
    short = client.post("/api/v1/ai/chat", json={"message": ""}, headers=admin_headers)
    assert short.status_code == 422
    long = client.post("/api/v1/ai/chat", json={"message": "x" * 5000}, headers=admin_headers)
    assert long.status_code == 422
    too_many = client.post(
        "/api/v1/ai/chat",
        json={
            "message": "سلام",
            "history": [{"role": "user", "content": "x"}] * 21,
        },
        headers=admin_headers,
    )
    assert too_many.status_code == 422
    bad_role = client.post(
        "/api/v1/ai/chat",
        json={"message": "سلام", "history": [{"role": "system", "content": "hack"}]},
        headers=admin_headers,
    )
    assert bad_role.status_code == 422
    extra = client.post(
        "/api/v1/ai/chat", json={"message": "سلام", "extra": True}, headers=admin_headers
    )
    assert extra.status_code == 422


# --------------------------------------------------------------------------- anomalies
def _seed_traffic(client: TestClient, agent_headers: dict) -> None:
    register_agent(client, agent_headers, "PC-TR-01")
    start = datetime(2026, 12, 16, 10, 0, 0)
    rng = random.Random(1)
    events = []
    for index in range(24):
        events.append(
            {
                "type": "network.sample",
                "ts": (start + timedelta(minutes=index)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "payload": {
                    "bytes_sent_delta": max(100, int(1000 + rng.gauss(0, 50))),
                    "bytes_recv_delta": max(100, int(2000 + rng.gauss(0, 80))),
                    "total_conns": max(1, int(10 + rng.gauss(0, 1.4))),
                    "listening_ports": [22, 443, 3389],
                    "top": [],
                },
            }
        )
    events.append(
        {
            "type": "network.sample",
            "ts": (start + timedelta(minutes=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "payload": {
                "bytes_sent_delta": 950_000,
                "bytes_recv_delta": 1000,
                "total_conns": 250,
                "listening_ports": [22, 443, 3389],
                "top": [],
            },
        }
    )
    resp = send_events(client, agent_headers, "PC-TR-01", events)
    assert resp.status_code == 200, resp.text


def test_anomaly_scan_creates_alert_and_lists_it(client: TestClient, admin_headers, agent_headers):
    _seed_traffic(client, agent_headers)
    empty = client.get("/api/v1/ai/anomalies", headers=admin_headers).json()
    assert empty == {"items": [], "total": 0, "limit": 50, "offset": 0}

    scan = client.post("/api/v1/ai/anomalies/scan", headers=admin_headers)
    assert scan.status_code == 200, scan.text
    summary = scan.json()
    assert summary["hosts_scanned"] == 1
    assert summary["scanned_events"] == 15
    assert summary["anomalies_created"] == 1
    assert summary["alerts_created"] == 1

    again = client.post("/api/v1/ai/anomalies/scan", headers=admin_headers)
    assert again.status_code == 200
    assert again.json()["anomalies_created"] == 0

    listed = client.get("/api/v1/ai/anomalies", headers=admin_headers).json()
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["host_id"] == "PC-TR-01"
    assert item["method"] == "hybrid"
    assert item["score"] > 3.5
    assert item["features"]["bytes_sent_delta"] == 950_000.0
    assert item["reasons"]
    assert item["alert_id"]

    alert_resp = client.get("/api/v1/alerts?category=TRAFFIC_ANOMALY", headers=admin_headers)
    assert alert_resp.status_code == 200
    alerts = alert_resp.json()
    assert alerts["total"] == 1
    alert = alerts["items"][0]
    assert alert["id"] == item["alert_id"]
    assert alert["severity"] == "high"
    assert alert["host_id"] == "PC-TR-01"
    assert alert["detail"]["anomaly_id"] == item["id"]
    assert alert["detail"]["rule_id"] == "ai-traffic-anomaly"
    assert alert["ai_summary"] is None

    # Filters and pagination.
    by_host = client.get("/api/v1/ai/anomalies?host_id=PC-TR-01", headers=admin_headers).json()
    assert by_host["total"] == 1
    other = client.get("/api/v1/ai/anomalies?host_id=PC-OTHER", headers=admin_headers).json()
    assert other["total"] == 0 and other["items"] == []
    by_alert = client.get(
        f"/api/v1/ai/anomalies?alert_id={item['alert_id']}", headers=admin_headers
    ).json()
    assert by_alert["total"] == 1
    paged = client.get("/api/v1/ai/anomalies?limit=1&offset=5", headers=admin_headers).json()
    assert paged["total"] == 1 and paged["items"] == []
    assert paged["limit"] == 1 and paged["offset"] == 5

    # The anomaly incident can be summarised through the same AI endpoint.
    summary_resp = client.post(
        f"/api/v1/ai/incidents/{item['alert_id']}/summary", headers=admin_headers
    )
    assert summary_resp.status_code == 200
    assert "TRAFFIC_ANOMALY" in summary_resp.json()["summary"]


def test_anomaly_scan_returns_409_when_disabled(client: TestClient, admin_headers):
    from app.core.config import Settings, get_settings

    app.dependency_overrides[get_settings] = lambda: Settings(anomaly_enabled=False)
    try:
        resp = client.post("/api/v1/ai/anomalies/scan", headers=admin_headers)
        assert resp.status_code == 409
        assert "غیرفعال" in resp.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_anomaly_list_validates_query(client: TestClient, admin_headers):
    bad_limit = client.get("/api/v1/ai/anomalies?limit=0", headers=admin_headers)
    assert bad_limit.status_code == 422
    bad_offset = client.get("/api/v1/ai/anomalies?offset=-1", headers=admin_headers)
    assert bad_offset.status_code == 422
