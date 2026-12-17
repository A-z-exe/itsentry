#!/usr/bin/env python3
"""Sentinel Phase 3 end-to-end AI test (real backend + fake OpenAI-compatible LLM).

The backend runs over real HTTP with a temporary SQLite database, ``dry_run``
Telegram and ``SENTINEL_AI_PROVIDER=openai`` pointed at a local stdlib fake
OpenAI-compatible server (no internet / no API key needed). Verified flow:

1. ``GET /api/v1/ai/status`` reports OpenAI enabled and never leaks the API key.
2. An agent registers, sends 24 normal + 1 anomalous ``network.sample`` events.
3. ``POST /api/v1/ai/anomalies/scan`` creates one anomaly + ``TRAFFIC_ANOMALY``
   alert; a second scan is idempotent (no duplicates).
4. ``POST /api/v1/ai/incidents/{alert_id}/summary`` calls the fake LLM (Bearer
   key, delimited untrusted events), caches, and regenerates with ``force``.
5. ``GET /api/v1/ai/reports/daily?date=`` returns LLM narrative + real stats.
6. ``POST /api/v1/ai/chat`` forwards history and optional platform context.

Run with the backend virtualenv (needs ``httpx`` + ``uvicorn``)::

    manager/backend/.venv/Scripts/python.exe scripts/e2e_ai.py
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_mvp  # noqa: E402

ROOT = e2e_mvp.ROOT
BACKEND_DIR = e2e_mvp.BACKEND_DIR

ADMIN_USERNAME = "e2e-admin"
ADMIN_PASSWORD = "e2e-admin-password-2026"
AGENT_API_KEY = "e2e-agent-key-2026"
HOST_ID = "E2E-AI-PC"
OPENAI_MODEL = "gpt-4o-mini"
OPENAI_KEY = "e2e-dummy-openai-key-not-real"
SUMMARY_REPLY = "E2E incident summary: anomalous outbound traffic from the host."
REPORT_REPLY = "E2E daily narrative: one traffic anomaly was detected."
CHAT_REPLY = "E2E chat reply."


class FakeLLM:
    """Tiny OpenAI-compatible ``/v1/chat/completions`` server on a daemon thread."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.port = e2e_mvp._free_port()
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                body = json.loads(raw.decode("utf-8") or "{}")
                messages = body.get("messages") or []
                system = str(messages[0].get("content", "")) if messages else ""
                if "دستیار تحلیل امنیت" in system:
                    reply = SUMMARY_REPLY
                elif "تحلیلگر امنیت" in system:
                    reply = REPORT_REPLY
                elif "زمینه فعلی پلتفرم" in system:
                    reply = CHAT_REPLY + " (with context)"
                else:
                    reply = CHAT_REPLY + " (no context)"
                with owner._lock:
                    owner.requests.append(
                        {"path": self.path, "headers": dict(self.headers), "body": body}
                    )
                payload = json.dumps(
                    {"choices": [{"message": {"role": "assistant", "content": reply}}]}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, fmt: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def last_request(self) -> dict[str, Any]:
        with self._lock:
            return self.requests[-1]


def _expect(response: httpx.Response, expected: int, label: str) -> Any:
    if response.status_code != expected:
        raise e2e_mvp.E2EFailure(
            f"{label} failed ({response.status_code} != {expected}): {response.text}"
        )
    return response.json()


def _login(client: httpx.Client, base_url: str) -> dict[str, str]:
    body = _expect(
        client.post(
            f"{base_url}/api/v1/auth/login",
            json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
        ),
        200,
        "Login",
    )
    return {"Authorization": f"Bearer {body['access_token']}"}


def _agent_headers(client: httpx.Client, base_url: str) -> dict[str, str]:
    body = _expect(
        client.post(
            f"{base_url}/api/v1/agents/token",
            json={"host_id": HOST_ID, "api_key": AGENT_API_KEY},
        ),
        200,
        "Agent token",
    )
    return {"Authorization": f"Bearer {body['access_token']}"}


def _register_agent(client: httpx.Client, base_url: str, agent_headers: dict[str, str]) -> None:
    _expect(
        client.post(
            f"{base_url}/api/v1/agents/heartbeat",
            headers=agent_headers,
            json={
                "host_id": HOST_ID,
                "machine": HOST_ID,
                "os": "windows",
                "os_ver": "10.0.22631",
                "ip": "10.99.1.5",
                "uptime_sec": 1200,
                "agent_version": "0.2.0",
                "user": "e2e",
            },
        ),
        200,
        "Heartbeat",
    )


def _traffic_events(start: datetime) -> list[dict[str, Any]]:
    """24 noisy-gaussian normal samples plus one obvious exfiltration sample."""
    rng = random.Random(1)
    events: list[dict[str, Any]] = []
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
    return events


def _fail(message: str) -> None:
    raise e2e_mvp.E2EFailure(message)


def _run_scenario(tmp_dir: Path) -> None:
    fake = FakeLLM()
    backend_port = e2e_mvp._free_port()
    base_url = f"http://127.0.0.1:{backend_port}"
    server_log = tmp_dir / "backend.log"

    report_day = (datetime.now(timezone.utc) - timedelta(days=1)).date()
    start = datetime(report_day.year, report_day.month, report_day.day, 10, 0, 0)
    events = _traffic_events(start)

    server_env = os.environ.copy()
    server_env.update(
        {
            "SENTINEL_ENV": "test",
            "SENTINEL_DATABASE_URL": f"sqlite:///{(tmp_dir / 'e2e.db').as_posix()}",
            "SENTINEL_JWT_SECRET": "e2e-only-jwt-secret-0123456789abcdef0123456789abcdef",
            "SENTINEL_ADMIN_USERNAME": ADMIN_USERNAME,
            "SENTINEL_ADMIN_PASSWORD": ADMIN_PASSWORD,
            "SENTINEL_AGENT_API_KEY": AGENT_API_KEY,
            "SENTINEL_TELEGRAM_BOT_TOKEN": "123456:e2e-dummy-token-not-real",
            "SENTINEL_TELEGRAM_CHAT_ID": "123456789",
            "SENTINEL_TELEGRAM_DRY_RUN": "true",
            "SENTINEL_SWEEPER_INTERVAL_SEC": "3600",
            "SENTINEL_HEARTBEAT_TIMEOUT_SEC": "600",
            "SENTINEL_ALERT_COOLDOWN_SEC": "0",
            "SENTINEL_AI_PROVIDER": "openai",
            "SENTINEL_OPENAI_BASE_URL": fake.base_url,
            "SENTINEL_OPENAI_API_KEY": OPENAI_KEY,
            "SENTINEL_OPENAI_MODEL": OPENAI_MODEL,
            "SENTINEL_ANOMALY_ENABLED": "true",
            "SENTINEL_ANOMALY_METHOD": "hybrid",
            "SENTINEL_ANOMALY_INTERVAL_SEC": "3600",
            "SENTINEL_DAILY_REPORT_ENABLED": "false",
            "SENTINEL_DAILY_REPORT_CHECK_SEC": "3600",
            "SENTINEL_LOG_LEVEL": "INFO",
        }
    )

    server: subprocess.Popen[Any] | None = None
    server_handle = server_log.open("w", encoding="utf-8")
    fake.start()
    try:
        print(f"[1/7] Starting fake OpenAI server ({fake.base_url}) and backend ({base_url}) ...")
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(backend_port),
                "--log-level",
                "warning",
            ],
            cwd=BACKEND_DIR,
            env=server_env,
            stdout=server_handle,
            stderr=subprocess.STDOUT,
        )
        health = e2e_mvp._wait_health(base_url, server, timeout_sec=30.0)
        if health.get("version") != "0.3.0":
            _fail(f"Unexpected backend version: {health}")
        print(f"      health: version={health['version']} telegram={health['telegram']}")

        with httpx.Client(timeout=15.0) as client:
            user_headers = _login(client, base_url)
            agent_headers = _agent_headers(client, base_url)

            print("[2/7] Checking /api/v1/ai/status (no key leak) ...")
            status_resp = client.get(f"{base_url}/api/v1/ai/status", headers=user_headers)
            status = _expect(status_resp, 200, "AI status")
            if OPENAI_KEY in status_resp.text:
                _fail("AI status response leaked the OpenAI API key")
            if status["provider"] != "openai" or status["enabled"] is not True:
                _fail(f"Expected enabled openai provider: {status}")
            if status["model"] != OPENAI_MODEL or status["base_url"] != fake.base_url:
                _fail(f"Unexpected model/base_url: {status}")
            if status["api_key_configured"] is not True:
                _fail(f"api_key_configured should be true: {status}")
            anomaly_cfg = status["anomaly"]
            if anomaly_cfg["enabled"] is not True or anomaly_cfg["method"] != "hybrid":
                _fail(f"Unexpected anomaly status: {anomaly_cfg}")
            print(
                "      ai status: provider=openai model="
                f"{status['model']} anomaly_method={anomaly_cfg['method']}"
            )

            print(
                "[3/7] Registering agent and ingesting 24 normal + 1 anomalous traffic samples ..."
            )
            _register_agent(client, base_url, agent_headers)
            ingest = _expect(
                client.post(
                    f"{base_url}/api/v1/agents/events",
                    headers=agent_headers,
                    json={"host_id": HOST_ID, "events": events},
                ),
                200,
                "Event ingest",
            )
            if ingest.get("accepted") != len(events):
                _fail(f"Unexpected accepted count: {ingest}")
            print(
                f"      accepted={ingest['accepted']} "
                f"alerts_from_rules={ingest.get('alerts_created')}"
            )

            print("[4/7] Running anomaly scan and verifying idempotency + alert ...")
            scan = _expect(
                client.post(f"{base_url}/api/v1/ai/anomalies/scan", headers=user_headers),
                200,
                "Anomaly scan",
            )
            if (
                scan["hosts_scanned"] != 1
                or scan["scanned_events"] != 13
                or scan["anomalies_created"] != 1
                or scan["alerts_created"] != 1
            ):
                _fail(f"Unexpected scan summary: {scan}")
            again = _expect(
                client.post(f"{base_url}/api/v1/ai/anomalies/scan", headers=user_headers),
                200,
                "Second anomaly scan",
            )
            if again["anomalies_created"] != 0 or again["alerts_created"] != 0:
                _fail(f"Second scan was not idempotent: {again}")

            listed = _expect(
                client.get(f"{base_url}/api/v1/ai/anomalies", headers=user_headers),
                200,
                "Anomalies list",
            )
            if listed["total"] != 1 or len(listed["items"]) != 1:
                _fail(f"Expected exactly one anomaly: {listed}")
            anomaly = listed["items"][0]
            if anomaly["host_id"] != HOST_ID or anomaly["method"] != "hybrid":
                _fail(f"Unexpected anomaly row: {anomaly}")
            if anomaly["score"] <= 3.5 or anomaly["features"]["bytes_sent_delta"] != 950000.0:
                _fail(f"Unexpected anomaly score/features: {anomaly}")
            if not anomaly["reasons"] or not anomaly["alert_id"]:
                _fail(f"Anomaly missing reasons/alert_id: {anomaly}")

            alerts = _expect(
                client.get(
                    f"{base_url}/api/v1/alerts",
                    params={"category": "TRAFFIC_ANOMALY", "host_id": HOST_ID},
                    headers=user_headers,
                ),
                200,
                "Alerts query",
            )
            if alerts["total"] != 1:
                _fail(f"Expected one TRAFFIC_ANOMALY alert: {alerts}")
            alert = alerts["items"][0]
            if (
                alert["id"] != anomaly["alert_id"]
                or alert["severity"] != "high"
                or alert["notification_status"] != "dry_run"
            ):
                _fail(f"Unexpected alert fields: {alert}")
            if alert["detail"].get("rule_id") != "ai-traffic-anomaly":
                _fail(f"Alert detail missing rule_id: {alert['detail']}")
            if alert["detail"].get("anomaly_id") != anomaly["id"] or alert["ai_summary"]:
                _fail(f"Alert detail/anomaly_id mismatch: {alert}")
            print(
                f"      anomaly id={anomaly['id']} score={anomaly['score']:.2f} "
                f"alert={alert['id']} severity={alert['severity']}"
            )

            print("[5/7] Requesting incident summary (LLM, cache, force) ...")
            alert_id = alert["id"]
            summary_url = f"{base_url}/api/v1/ai/incidents/{alert_id}/summary"
            summary = _expect(
                client.post(summary_url, headers=user_headers, json={}),
                200,
                "Incident summary",
            )
            if (
                summary["summary"] != SUMMARY_REPLY
                or summary["provider"] != "openai"
                or summary["model"] != OPENAI_MODEL
                or summary["cached"] is not False
            ):
                _fail(f"Unexpected incident summary: {summary}")
            if not 1 <= summary["events_considered"] <= 30:
                _fail(f"Unexpected events_considered: {summary}")
            first_request = fake.last_request()
            if first_request["headers"].get("Authorization") != f"Bearer {OPENAI_KEY}":
                _fail("LLM request did not carry the Bearer API key")
            if first_request["path"] != "/v1/chat/completions":
                _fail(f"Unexpected LLM path: {first_request['path']}")
            if first_request["body"].get("model") != OPENAI_MODEL:
                _fail(f"Unexpected LLM model: {first_request['body'].get('model')}")
            prompt_text = str(first_request["body"]["messages"][-1]["content"])
            if "<untrusted_events>" not in prompt_text:
                _fail("Incident prompt is missing untrusted-data delimiters")
            if len(fake.requests) != 1:
                _fail(f"Expected one LLM call, got {len(fake.requests)}")

            cached = _expect(
                client.post(summary_url, headers=user_headers, json={}),
                200,
                "Cached incident summary",
            )
            if (
                cached["cached"] is not True
                or cached["provider"] != "cached"
                or cached["summary"] != SUMMARY_REPLY
            ):
                _fail(f"Expected cached summary: {cached}")
            if len(fake.requests) != 1:
                _fail("Cached summary unexpectedly called the LLM")
            forced = _expect(
                client.post(summary_url, headers=user_headers, json={"force": True}),
                200,
                "Forced incident summary",
            )
            if forced["cached"] is not False or forced["provider"] != "openai":
                _fail(f"Force did not regenerate: {forced}")
            if len(fake.requests) != 2:
                _fail(f"Force should call the LLM again, got {len(fake.requests)} calls")
            print(
                f"      summary events_considered={summary['events_considered']} "
                f"provider={summary['provider']} cached_second={cached['cached']}"
            )

            print("[6/7] Fetching daily report ...")
            report = _expect(
                client.get(
                    f"{base_url}/api/v1/ai/reports/daily",
                    params={"date": report_day.isoformat()},
                    headers=user_headers,
                ),
                200,
                "Daily report",
            )
            stats = report["stats"]
            if (
                report["date"] != report_day.isoformat()
                or report["provider"] != "openai"
                or report["model"] != OPENAI_MODEL
                or report["narrative"] != REPORT_REPLY
            ):
                _fail(f"Unexpected daily report: {report}")
            if (
                stats["events"]["total"] != 25
                or stats["events"]["active_hosts"] != 1
                or stats["events"]["by_type"].get("network.sample") != 25
                or stats["alerts"]["total"] != 1
                or stats["alerts"]["open"] != 1
                or stats["alerts"]["by_category"].get("TRAFFIC_ANOMALY") != 1
                or stats["anomalies"]["total"] != 1
                or stats["agents"]["total"] != 1
                or len(stats["events"]["timeline"]) != 24
            ):
                _fail(f"Unexpected daily report stats: {stats}")
            print(
                f"      report date={report['date']} events={stats['events']['total']} "
                f"alerts={stats['alerts']['total']} anomalies={stats['anomalies']['total']}"
            )

            print("[7/7] Chatting with the assistant (context + history) ...")
            message = "What is the security status right now?"
            history = [
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": "hi, how can I help?"},
            ]
            chat = _expect(
                client.post(
                    f"{base_url}/api/v1/ai/chat",
                    headers=user_headers,
                    json={"message": message, "history": history, "use_context": True},
                ),
                200,
                "Assistant chat",
            )
            if (
                chat["reply"] != CHAT_REPLY + " (with context)"
                or chat["provider"] != "openai"
                or chat["model"] != OPENAI_MODEL
                or chat["used_context"] is not True
            ):
                _fail(f"Unexpected chat response: {chat}")
            chat_request = fake.last_request()
            messages = chat_request["body"]["messages"]
            if len(messages) != 4:
                _fail(f"Expected system + 2 history + user messages, got {len(messages)}")
            if messages[1:] != [*history, {"role": "user", "content": message}]:
                _fail(f"History/message not forwarded correctly: {messages[1:]}")
            system_prompt = str(messages[0]["content"])
            if "<untrusted_events>" not in system_prompt or HOST_ID not in system_prompt:
                _fail("Chat system prompt missing platform context")
            if alert_id not in system_prompt:
                _fail("Chat context missing the latest open alert")

            plain = _expect(
                client.post(
                    f"{base_url}/api/v1/ai/chat",
                    headers=user_headers,
                    json={"message": "ping", "use_context": False},
                ),
                200,
                "Assistant chat without context",
            )
            if plain["reply"] != CHAT_REPLY + " (no context)" or plain["used_context"] is not False:
                _fail(f"Unexpected plain chat response: {plain}")
            if len(fake.last_request()["body"]["messages"]) != 2:
                _fail("use_context=false should not include history or context")
            print(f"      chat reply={chat['reply']!r}")
    except Exception:
        print("\n--- backend.log (tail) ---")
        print(e2e_mvp._tail(server_log))
        raise
    finally:
        e2e_mvp._stop(server)
        server_handle.close()
        fake.stop()


def main() -> int:
    try:
        import uvicorn  # noqa: F401
    except ImportError:
        print(
            "uvicorn/httpx not importable — run this script with the backend virtualenv "
            "(manager/backend/.venv).",
            file=sys.stderr,
        )
        return 2

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_e2e_p3_"))
    try:
        _run_scenario(tmp_dir)
    except e2e_mvp.E2EFailure as exc:
        print(f"E2E FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(
        "E2E PASSED (Phase 3): fake OpenAI status -> traffic anomaly scan -> "
        "TRAFFIC_ANOMALY alert -> cached incident summary -> daily report -> grounded chat"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
