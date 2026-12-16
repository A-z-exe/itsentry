#!/usr/bin/env python3
"""Sentinel Phase 1 end-to-end smoke test (no Docker / no real Telegram needed).

Flow verified against a real HTTP server and a real agent process:

1. Start the FastAPI backend with ``uvicorn`` on a free localhost port using a
   temporary SQLite database (PostgreSQL is exercised separately by Alembic and
   the backend test-suite).
2. Start the real ``sentinel_agent`` process with a temporary JSON config and
   wait until it registers via heartbeat and delivers its own events.
3. Send a ``process.suspicious`` event through the Agent REST API (agent JWT).
4. Verify the Alert Engine created ``SUSPICIOUS_PROC`` (medium) with Telegram
   ``dry_run`` status and that the dashboard endpoints expose the data.

Run with the backend virtualenv (needs ``httpx`` + ``uvicorn``)::

    manager/backend/.venv/Scripts/python.exe scripts/e2e_mvp.py
    # Linux/macOS: manager/backend/.venv/bin/python scripts/e2e_mvp.py
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "manager" / "backend"
AGENT_DIR = ROOT / "agent"

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "e2e-admin-password-2026"
AGENT_API_KEY = "e2e-agent-key-2026"
HOST_ID = "E2E-PC"


class E2EFailure(RuntimeError):
    """Raised when a step of the end-to-end scenario fails."""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _agent_python() -> str:
    override = os.environ.get("SENTINEL_AGENT_PYTHON")
    if override:
        return override
    candidate = (
        AGENT_DIR / ".venv" / "Scripts" / "python.exe"
        if os.name == "nt"
        else AGENT_DIR / ".venv" / "bin" / "python"
    )
    if candidate.exists():
        return str(candidate)
    raise E2EFailure(
        "Agent virtualenv not found; create agent/.venv (pip install -r requirements-dev.txt) "
        "or set SENTINEL_AGENT_PYTHON."
    )


def _tail(path: Path, lines: int = 25) -> str:
    if not path.exists():
        return "(no log)"
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(content[-lines:]) or "(empty log)"


def _stop(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _wait_health(base_url: str, server: subprocess.Popen[Any], timeout_sec: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_error = ""
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise E2EFailure(f"Backend exited early with code {server.returncode}")
        try:
            response = httpx.get(f"{base_url}/health", timeout=1.0)
            if response.status_code == 200:
                body = response.json()
                if body.get("status") == "ok":
                    return body
                last_error = f"health={body}"
        except httpx.HTTPError as exc:
            last_error = str(exc)
        time.sleep(0.4)
    raise E2EFailure(f"Backend did not become healthy: {last_error}")


def _login(client: httpx.Client, base_url: str) -> dict[str, str]:
    response = client.post(
        f"{base_url}/api/v1/auth/login",
        json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    if response.status_code != 200:
        raise E2EFailure(f"Login failed ({response.status_code}): {response.text}")
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _wait_agent_online(
    client: httpx.Client, base_url: str, headers: dict[str, str], timeout_sec: float
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        response = client.get(
            f"{base_url}/api/v1/agents", params={"search": HOST_ID}, headers=headers
        )
        if response.status_code == 200:
            items = response.json().get("items", [])
            match = next((item for item in items if item.get("id") == HOST_ID), None)
            if match is not None:
                last = match
                if match.get("events_24h", 0) >= 1:
                    return match
        time.sleep(0.5)
    raise E2EFailure(f"Agent did not register/send events in time; last={last}")


def _run_scenario(tmp_dir: Path) -> None:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    server_log = tmp_dir / "backend.log"
    agent_log = tmp_dir / "agent.log"
    config_path = tmp_dir / "agent.config.json"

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
            "SENTINEL_SWEEPER_INTERVAL_SEC": "5",
            "SENTINEL_HEARTBEAT_TIMEOUT_SEC": "60",
            "SENTINEL_ALERT_COOLDOWN_SEC": "0",
            "SENTINEL_LOG_LEVEL": "INFO",
        }
    )
    agent_config = {
        "manager_url": base_url,
        "api_key": AGENT_API_KEY,
        "host_id": HOST_ID,
        "heartbeat_interval_sec": 2,
        "network_interval_sec": 2,
        "process_interval_sec": 2,
        "batch_size": 5,
        "flush_interval_sec": 1,
        "request_timeout_sec": 5,
        "suspicious_processes": ["powershell.exe", "mimikatz.exe"],
        "verify_tls": False,
        "log_level": "INFO",
    }
    config_path.write_text(json.dumps(agent_config), encoding="utf-8")

    agent_env = {
        key: value for key, value in os.environ.items() if not key.startswith("SENTINEL_")
    }
    agent_env["PYTHONIOENCODING"] = "utf-8"

    server: subprocess.Popen[Any] | None = None
    agent: subprocess.Popen[Any] | None = None
    server_handle = server_log.open("w", encoding="utf-8")
    agent_handle = agent_log.open("w", encoding="utf-8")
    try:
        print(f"[1/5] Starting backend on {base_url} ...")
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=BACKEND_DIR,
            env=server_env,
            stdout=server_handle,
            stderr=subprocess.STDOUT,
        )
        health = _wait_health(base_url, server, timeout_sec=30.0)
        print(f"      health: status={health['status']} telegram={health['telegram']}")
        if health.get("telegram") != "dry_run":
            raise E2EFailure(f"Expected telegram mode 'dry_run', got {health.get('telegram')!r}")

        with httpx.Client(timeout=10.0) as client:
            user_headers = _login(client, base_url)
            print("[2/5] Starting real Agent process (sentinel_agent) ...")
            agent = subprocess.Popen(
                [
                    _agent_python(),
                    "-m",
                    "sentinel_agent.main",
                    "-c",
                    str(config_path),
                ],
                cwd=AGENT_DIR,
                env=agent_env,
                stdout=agent_handle,
                stderr=subprocess.STDOUT,
            )
            match = _wait_agent_online(client, base_url, user_headers, timeout_sec=40.0)
            print(
                f"      agent registered: id={match['id']} online={match['online']} "
                f"events_24h={match['events_24h']} os={match.get('os')!r}"
            )
            _stop(agent)

            print("[3/5] Sending process.suspicious through Agent token API ...")
            token_response = client.post(
                f"{base_url}/api/v1/agents/token",
                json={"host_id": HOST_ID, "api_key": AGENT_API_KEY},
            )
            if token_response.status_code != 200:
                raise E2EFailure(
                    f"Agent token failed ({token_response.status_code}): {token_response.text}"
                )
            agent_headers = {"Authorization": f"Bearer {token_response.json()['access_token']}"}
            ingest = client.post(
                f"{base_url}/api/v1/agents/events",
                headers=agent_headers,
                json={
                    "host_id": HOST_ID,
                    "events": [
                        {
                            "type": "process.suspicious",
                            "payload": {
                                "pid": 9999,
                                "name": "powershell.exe",
                                "cmdline": "powershell -enc e2e",
                                "username": "e2e\\tester",
                                "risk_score": 2,
                            },
                        }
                    ],
                },
            )
            if ingest.status_code != 200:
                raise E2EFailure(f"Event ingest failed ({ingest.status_code}): {ingest.text}")
            ingest_body = ingest.json()
            created = ingest_body.get("alerts_created", [])
            if ingest_body.get("accepted") != 1 or not created:
                raise E2EFailure(f"Alert was not created by ingest: {ingest_body}")
            print(f"      ingest accepted={ingest_body['accepted']} alerts_created={created}")

            print("[4/5] Checking alerts + dashboard data as a logged-in user ...")
            alerts_response = client.get(
                f"{base_url}/api/v1/alerts",
                params={"host_id": HOST_ID, "category": "SUSPICIOUS_PROC"},
                headers=user_headers,
            )
            if alerts_response.status_code != 200:
                raise E2EFailure(f"Alerts query failed: {alerts_response.text}")
            alerts = alerts_response.json()["items"]
            target = next(
                (a for a in alerts if a.get("category") == "SUSPICIOUS_PROC"), None
            )
            if target is None:
                raise E2EFailure(f"SUSPICIOUS_PROC alert missing: {alerts}")
            print(
                f"      alert: id={target['id']} severity={target['severity']} "
                f"notification_status={target['notification_status']} "
                f"acknowledged={target['acknowledged']}"
            )
            if target["severity"] != "medium":
                raise E2EFailure(f"Unexpected severity: {target['severity']}")
            if target["notification_status"] != "dry_run":
                raise E2EFailure(
                    f"Unexpected notification_status: {target['notification_status']}"
                )

            stats_response = client.get(f"{base_url}/api/v1/stats/overview", headers=user_headers)
            if stats_response.status_code != 200:
                raise E2EFailure(f"Stats query failed: {stats_response.text}")
            stats = stats_response.json()
            print(
                "      stats: agents={agents} events={events} alerts={alerts}".format(
                    agents=stats["agents"], events=stats["events"], alerts=stats["alerts"]
                )
            )
            if stats["events"]["last_24h"] < 1 or stats["alerts"]["open"] < 1:
                raise E2EFailure(f"Unexpected overview stats: {stats}")

            ack = client.post(f"{base_url}/api/v1/alerts/{target['id']}/ack", headers=user_headers)
            if ack.status_code != 200 or not ack.json().get("alert", {}).get("acknowledged"):
                raise E2EFailure(f"Alert acknowledgement failed: {ack.status_code} {ack.text}")
            print("[5/5] Alert acknowledged successfully.")
    except Exception:
        print("\n--- backend.log (tail) ---")
        print(_tail(server_log))
        print("\n--- agent.log (tail) ---")
        print(_tail(agent_log))
        raise
    finally:
        _stop(agent)
        _stop(server)
        server_handle.close()
        agent_handle.close()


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

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_e2e_"))
    try:
        _run_scenario(tmp_dir)
    except E2EFailure as exc:
        print(f"E2E FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("E2E PASSED: Agent -> Manager -> Alert Engine -> dry-run Telegram -> Dashboard APIs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
