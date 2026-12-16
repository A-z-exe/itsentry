#!/usr/bin/env python3
"""Sentinel Phase 2 end-to-end detection test (real backend + real agent process).

Scenario verified over real HTTP against a temporary SQLite database and a
``dry_run`` Telegram notifier:

1. Backend starts with the built-in rules seeded and synced into the engine.
2. The real ``sentinel_agent`` process starts with a temporary FIM directory
   pair (one flagged sensitive) and two free high honeypot ports.
3. Creating a file under the sensitive directory emits ``fim.event`` with
   ``sensitive=true`` -> ``SENSITIVE_FILE_CHANGE`` (critical) alert.
4. Creating a file under the normal directory emits ``fim.event`` with
   ``sensitive=false`` -> ``FIM_VIOLATION`` (high) alert.
5. Connecting to a honeypot port and sending credentials emits
   ``honeypot.touch`` -> ``HONEYPOT_TOUCHED`` (critical) alert.
6. Twelve ``network.connection`` events with distinct ports from one source IP
   trip the threshold rule -> ``PORT_SCAN`` (high) alert.
7. Rule CRUD through the API: create (disabled) -> no alert; PATCH enabled ->
   custom alert; duplicate id -> 409; import/export; delete -> 404; reset.

Run with the backend virtualenv (needs ``httpx`` + ``uvicorn``)::

    manager/backend/.venv/Scripts/python.exe scripts/e2e_detection.py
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_mvp  # noqa: E402  (generic helpers shared with the Phase 1 script)

ROOT = e2e_mvp.ROOT
BACKEND_DIR = e2e_mvp.BACKEND_DIR
AGENT_DIR = e2e_mvp.AGENT_DIR

ADMIN_USERNAME = "e2e-admin"
ADMIN_PASSWORD = "e2e-admin-password-2026"
AGENT_API_KEY = "e2e-agent-key-2026"
HOST_ID = "E2E-DETECT-PC"
SCAN_SOURCE = "10.99.0.5"
CUSTOM_PORT = 4444


def _alerts(
    client: httpx.Client, base_url: str, headers: dict[str, str], **params: Any
) -> list[dict[str, Any]]:
    response = client.get(f"{base_url}/api/v1/alerts", params=params, headers=headers)
    if response.status_code != 200:
        raise e2e_mvp.E2EFailure(
            f"Alerts query failed ({response.status_code}): {response.text}"
        )
    return list(response.json().get("items", []))


def _wait_alert(
    client: httpx.Client,
    base_url: str,
    headers: dict[str, str],
    category: str,
    *,
    timeout_sec: float = 30.0,
    predicate: Any = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_items: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        last_items = _alerts(
            client, base_url, headers, host_id=HOST_ID, category=category, limit=50
        )
        for item in last_items:
            if predicate is None or predicate(item):
                return item
        time.sleep(0.4)
    raise e2e_mvp.E2EFailure(
        f"Alert {category} did not appear in {timeout_sec}s; seen={last_items[-3:]}"
    )


def _login(client: httpx.Client, base_url: str) -> dict[str, str]:
    response = client.post(
        f"{base_url}/api/v1/auth/login",
        json={"username": ADMIN_USERNAME, "password": ADMIN_PASSWORD},
    )
    if response.status_code != 200:
        raise e2e_mvp.E2EFailure(
            f"Login failed ({response.status_code}): {response.text}"
        )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _agent_token(client: httpx.Client, base_url: str) -> dict[str, str]:
    response = client.post(
        f"{base_url}/api/v1/agents/token",
        json={"host_id": HOST_ID, "api_key": AGENT_API_KEY},
    )
    if response.status_code != 200:
        raise e2e_mvp.E2EFailure(
            f"Agent token failed ({response.status_code}): {response.text}"
        )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _send_events(
    client: httpx.Client,
    base_url: str,
    agent_headers: dict[str, str],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    response = client.post(
        f"{base_url}/api/v1/agents/events",
        headers=agent_headers,
        json={"host_id": HOST_ID, "events": events},
    )
    if response.status_code != 200:
        raise e2e_mvp.E2EFailure(
            f"Event ingest failed ({response.status_code}): {response.text}"
        )
    body = response.json()
    if body.get("accepted") != len(events):
        raise e2e_mvp.E2EFailure(f"Unexpected accepted count: {body}")
    return list(body.get("alerts_created", []))


def _wait_agent_registered(
    client: httpx.Client,
    base_url: str,
    headers: dict[str, str],
    timeout_sec: float = 40.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: Any = None
    while time.monotonic() < deadline:
        response = client.get(
            f"{base_url}/api/v1/agents", params={"search": HOST_ID}, headers=headers
        )
        if response.status_code == 200:
            match = next(
                (
                    item
                    for item in response.json().get("items", [])
                    if item.get("id") == HOST_ID
                ),
                None,
            )
            if match is not None:
                last = match
                if match.get("online"):
                    return match
        time.sleep(0.5)
    raise e2e_mvp.E2EFailure(f"Agent did not register in time; last={last}")


def _touch_honeypot(port: int, payload: bytes, timeout_sec: float = 20.0) -> None:
    """Connect to the honeypot (retrying until bound) and send attacker input."""
    deadline = time.monotonic() + timeout_sec
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
                sock.settimeout(1.0)
                try:
                    sock.recv(256)  # optional service banner
                except OSError:
                    pass
                sock.sendall(payload)
                time.sleep(0.2)
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.3)
    raise e2e_mvp.E2EFailure(f"Honeypot port {port} was not reachable: {last_error}")


def _pick_free_ports(count: int, exclude: set[int]) -> list[int]:
    ports: list[int] = []
    while len(ports) < count:
        candidate = e2e_mvp._free_port()
        if candidate not in exclude and candidate not in ports:
            ports.append(candidate)
    return ports


IMPORT_YAML = """rules:
  - id: e2e-imported
    name: E2E Imported
    description: Rule loaded through the import API
    event_type: fim.event
    category: E2E_IMPORTED
    severity: low
    kind: match
    conditions:
      - field: action
        operator: equals
        value: deleted
"""


def _start_agent(
    tmp_dir: Path,
    base_url: str,
    config_path: Path,
    agent_log: Path,
    agent_env: dict[str, str],
) -> tuple[subprocess.Popen[Any], Any]:
    handle = agent_log.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [e2e_mvp._agent_python(), "-m", "sentinel_agent.main", "-c", str(config_path)],
        cwd=AGENT_DIR,
        env=agent_env,
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    return proc, handle


def _check_rule_list(
    client: httpx.Client, base_url: str, headers: dict[str, str]
) -> set[str]:
    response = client.get(f"{base_url}/api/v1/rules", headers=headers)
    if response.status_code != 200:
        raise e2e_mvp.E2EFailure(
            f"Rules list failed ({response.status_code}): {response.text}"
        )
    return {item["id"] for item in response.json().get("items", [])}


def _run_scenario(tmp_dir: Path) -> None:
    reserved = {e2e_mvp._free_port()}
    backend_port = reserved.pop()
    hp1, hp2 = _pick_free_ports(2, reserved | {backend_port})
    base_url = f"http://127.0.0.1:{backend_port}"
    server_log = tmp_dir / "backend.log"
    agent_log = tmp_dir / "agent.log"
    config_path = tmp_dir / "agent.config.json"

    sensitive_dir = tmp_dir / "sensitive"
    normal_dir = tmp_dir / "normal"
    sensitive_dir.mkdir()
    normal_dir.mkdir()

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
            "SENTINEL_TRAFFIC_SPIKE_MB_MIN": "1000000",
            "SENTINEL_LOG_LEVEL": "INFO",
        }
    )
    agent_config = {
        "manager_url": base_url,
        "api_key": AGENT_API_KEY,
        "host_id": HOST_ID,
        "heartbeat_interval_sec": 1,
        "network_interval_sec": 60,
        "process_interval_sec": 60,
        "batch_size": 5,
        "flush_interval_sec": 1,
        "request_timeout_sec": 5,
        "suspicious_processes": [],
        "fim_enabled": True,
        "fim_paths": [sensitive_dir.as_posix(), normal_dir.as_posix()],
        "fim_sensitive_patterns": [sensitive_dir.as_posix()],
        "fim_baseline_file": str(tmp_dir / "fim_baseline.json"),
        "fim_interval_sec": 1,
        "fim_debounce_sec": 0.1,
        "honeypot_enabled": True,
        "honeypot_host": "127.0.0.1",
        "honeypot_ports": [hp1, hp2],
        "port_scan_enabled": False,
        "verify_tls": False,
        "log_level": "INFO",
    }
    config_path.write_text(json.dumps(agent_config), encoding="utf-8")

    agent_env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("SENTINEL_")
    }
    agent_env["PYTHONIOENCODING"] = "utf-8"

    server: subprocess.Popen[Any] | None = None
    agent: subprocess.Popen[Any] | None = None
    agent_handle: Any = None
    server_handle = server_log.open("w", encoding="utf-8")
    try:
        print(f"[1/8] Starting backend on {base_url} ...")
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
        print(f"      health: status={health['status']} telegram={health['telegram']}")
        if health.get("telegram") != "dry_run":
            raise e2e_mvp.E2EFailure(f"Expected telegram mode 'dry_run', got {health}")

        with httpx.Client(timeout=10.0) as client:
            user_headers = _login(client, base_url)
            rule_ids = _check_rule_list(client, base_url, user_headers)
            builtin_ids = {
                "sensitive-file-change",
                "file-integrity-change",
                "suspicious-process",
                "honeypot-touch",
                "panel-access-attempt",
                "port-scan",
                "traffic-spike",
            }
            if not builtin_ids.issubset(rule_ids):
                raise e2e_mvp.E2EFailure(
                    f"Built-in rules missing: {builtin_ids - rule_ids}"
                )
            print(f"      seeded built-in rules: {sorted(rule_ids)}")

            print("[2/8] Starting real Agent process (FIM + honeypot enabled) ...")
            agent, agent_handle = _start_agent(
                tmp_dir, base_url, config_path, agent_log, agent_env
            )
            match = _wait_agent_registered(client, base_url, user_headers)
            print(f"      agent registered: id={match['id']} online={match['online']}")
            time.sleep(
                2.5
            )  # let the FIM baseline/observer and honeypot listeners settle

            print("[3/8] Creating a sensitive file change -> SENSITIVE_FILE_CHANGE ...")
            (sensitive_dir / "passwd").write_text("root:x:0:0:e2e\n", encoding="utf-8")
            sensitive_alert = _wait_alert(
                client, base_url, user_headers, "SENSITIVE_FILE_CHANGE"
            )
            detail = sensitive_alert.get("detail", {})
            print(
                f"      alert: id={sensitive_alert['id']} severity={sensitive_alert['severity']} "
                f"rule={detail.get('rule_id')} action={detail.get('action')} "
                f"sensitive={detail.get('sensitive')}"
            )
            if sensitive_alert["severity"] != "critical":
                raise e2e_mvp.E2EFailure(f"Unexpected severity: {sensitive_alert}")
            if (
                detail.get("rule_id") != "sensitive-file-change"
                or detail.get("sensitive") is not True
            ):
                raise e2e_mvp.E2EFailure(f"Unexpected sensitive alert detail: {detail}")

            print("[4/8] Creating a regular file change -> FIM_VIOLATION ...")
            (normal_dir / "notes.txt").write_text("hello sentinel\n", encoding="utf-8")
            fim_alert = _wait_alert(client, base_url, user_headers, "FIM_VIOLATION")
            fim_detail = fim_alert.get("detail", {})
            print(
                f"      alert: id={fim_alert['id']} severity={fim_alert['severity']} "
                f"rule={fim_detail.get('rule_id')} sensitive={fim_detail.get('sensitive')}"
            )
            if (
                fim_alert["severity"] != "high"
                or fim_detail.get("rule_id") != "file-integrity-change"
            ):
                raise e2e_mvp.E2EFailure(f"Unexpected FIM alert: {fim_alert}")

            print("[5/8] Touching honeypot listener -> HONEYPOT_TOUCHED ...")
            _touch_honeypot(hp1, b"root:toor\n")
            honey_alert = _wait_alert(
                client,
                base_url,
                user_headers,
                "HONEYPOT_TOUCHED",
                predicate=lambda item: item.get("detail", {}).get("port") == hp1,
            )
            honey_detail = honey_alert.get("detail", {})
            print(
                f"      alert: id={honey_alert['id']} severity={honey_alert['severity']} "
                f"port={honey_detail.get('port')} service={honey_detail.get('service')} "
                f"username={honey_detail.get('username')}"
            )
            if (
                honey_alert["severity"] != "critical"
                or honey_detail.get("rule_id") != "honeypot-touch"
            ):
                raise e2e_mvp.E2EFailure(f"Unexpected honeypot alert: {honey_alert}")
            e2e_mvp._stop(agent)
            if agent_handle is not None:
                agent_handle.close()
                agent_handle = None

            print("[6/8] Sending 12 distinct ports -> PORT_SCAN threshold alert ...")
            agent_headers = _agent_token(client, base_url)
            scan_events = [
                {
                    "type": "network.connection",
                    "payload": {
                        "source_ip": SCAN_SOURCE,
                        "port": 1001 + offset,
                        "local_port": 443,
                        "protocol": "tcp",
                        "scan_detected": False,
                    },
                }
                for offset in range(12)
            ]
            scan_created = _send_events(client, base_url, agent_headers, scan_events)
            scan_categories = [item["category"] for item in scan_created]
            print(f"      ingest alerts_created={scan_categories}")
            if "PORT_SCAN" not in scan_categories:
                raise e2e_mvp.E2EFailure(
                    f"PORT_SCAN was not created during ingest: {scan_created}"
                )
            scan_alert = _wait_alert(
                client,
                base_url,
                user_headers,
                "PORT_SCAN",
                predicate=lambda item: item.get("detail", {}).get("rule_id")
                == "port-scan",
            )
            scan_detail = scan_alert.get("detail", {})
            print(
                f"      alert: id={scan_alert['id']} severity={scan_alert['severity']} "
                f"distinct_count={scan_detail.get('distinct_count')} "
                f"window_sec={scan_detail.get('window_sec')} group={scan_detail.get('group')}"
            )
            if scan_alert["severity"] != "high":
                raise e2e_mvp.E2EFailure(f"Unexpected severity: {scan_alert}")
            if (
                scan_detail.get("group") != SCAN_SOURCE
                or scan_detail.get("distinct_count", 0) < 11
            ):
                raise e2e_mvp.E2EFailure(f"Unexpected port-scan detail: {scan_detail}")
            if scan_detail.get("window_sec") != 5:
                raise e2e_mvp.E2EFailure(f"Expected a 5s window: {scan_detail}")

            print("[7/8] Rule CRUD + hot reload through /api/v1/rules ...")
            custom_rule = {
                "id": "e2e-custom-port",
                "name": "E2E custom port",
                "description": "Alert on connections to port 4444",
                "enabled": False,
                "event_type": "network.connection",
                "category": "E2E_CUSTOM",
                "severity": "critical",
                "kind": "match",
                "priority": 50,
                "conditions": [
                    {"field": "port", "operator": "equals", "value": CUSTOM_PORT}
                ],
                "cooldown_sec": 0,
            }
            created_rule = client.post(
                f"{base_url}/api/v1/rules", headers=user_headers, json=custom_rule
            )
            if (
                created_rule.status_code != 201
                or created_rule.json().get("enabled") is not False
            ):
                raise e2e_mvp.E2EFailure(
                    f"Rule create failed ({created_rule.status_code}): {created_rule.text}"
                )
            duplicate = client.post(
                f"{base_url}/api/v1/rules", headers=user_headers, json=custom_rule
            )
            if duplicate.status_code != 409:
                raise e2e_mvp.E2EFailure(
                    f"Duplicate rule should be 409, got {duplicate.status_code}"
                )

            custom_event = {
                "type": "network.connection",
                "payload": {
                    "source_ip": "10.99.0.6",
                    "port": CUSTOM_PORT,
                    "local_port": CUSTOM_PORT,
                    "protocol": "tcp",
                },
            }
            disabled_created = _send_events(
                client, base_url, agent_headers, [custom_event]
            )
            if any(item["category"] == "E2E_CUSTOM" for item in disabled_created):
                raise e2e_mvp.E2EFailure(
                    f"Disabled rule still fired: {disabled_created}"
                )
            time.sleep(1.0)
            if _alerts(
                client, base_url, user_headers, host_id=HOST_ID, category="E2E_CUSTOM"
            ):
                raise e2e_mvp.E2EFailure("Disabled rule produced an E2E_CUSTOM alert")

            patched = client.patch(
                f"{base_url}/api/v1/rules/e2e-custom-port",
                headers=user_headers,
                json={"enabled": True, "severity": "high"},
            )
            if patched.status_code != 200:
                raise e2e_mvp.E2EFailure(
                    f"Rule patch failed ({patched.status_code}): {patched.text}"
                )
            patched_body = patched.json()
            if (
                patched_body.get("enabled") is not True
                or patched_body.get("severity") != "high"
            ):
                raise e2e_mvp.E2EFailure(f"Unexpected patched rule: {patched_body}")

            enabled_created = _send_events(
                client, base_url, agent_headers, [custom_event]
            )
            if not any(item["category"] == "E2E_CUSTOM" for item in enabled_created):
                raise e2e_mvp.E2EFailure(
                    f"Enabled custom rule did not fire: {enabled_created}"
                )
            custom_alert = _wait_alert(
                client,
                base_url,
                user_headers,
                "E2E_CUSTOM",
                predicate=lambda item: item.get("detail", {}).get("rule_id")
                == "e2e-custom-port",
            )
            if custom_alert["severity"] != "high":
                raise e2e_mvp.E2EFailure(
                    f"Expected patched severity 'high': {custom_alert}"
                )
            print(
                f"      custom rule alert: id={custom_alert['id']} "
                f"severity={custom_alert['severity']} rule={custom_alert['detail'].get('rule_id')}"
            )

            exported = client.get(
                f"{base_url}/api/v1/rules/export",
                params={"format": "yaml"},
                headers=user_headers,
            )
            if exported.status_code != 200:
                raise e2e_mvp.E2EFailure(
                    f"Export failed ({exported.status_code}): {exported.text}"
                )
            export_body = exported.json()
            if export_body.get(
                "format"
            ) != "yaml" or "e2e-custom-port" not in export_body.get("content", ""):
                raise e2e_mvp.E2EFailure(f"Unexpected export content: {export_body}")

            imported = client.post(
                f"{base_url}/api/v1/rules/import",
                headers=user_headers,
                json={"content": IMPORT_YAML, "format": "auto", "replace": False},
            )
            if imported.status_code != 200 or imported.json().get("imported") != 1:
                raise e2e_mvp.E2EFailure(
                    f"Import failed ({imported.status_code}): {imported.text}"
                )
            ids_after_import = _check_rule_list(client, base_url, user_headers)
            if not {"e2e-custom-port", "e2e-imported"}.issubset(ids_after_import):
                raise e2e_mvp.E2EFailure(
                    f"Imported rule missing: {sorted(ids_after_import)}"
                )

            bad_import = client.post(
                f"{base_url}/api/v1/rules/import",
                headers=user_headers,
                json={
                    "content": "rules: [not-valid",
                    "format": "auto",
                    "replace": False,
                },
            )
            if bad_import.status_code != 422:
                raise e2e_mvp.E2EFailure(
                    f"Invalid import should be 422, got {bad_import.status_code}"
                )

            deleted = client.delete(
                f"{base_url}/api/v1/rules/e2e-custom-port", headers=user_headers
            )
            if deleted.status_code != 204:
                raise e2e_mvp.E2EFailure(
                    f"Delete failed ({deleted.status_code}): {deleted.text}"
                )
            missing = client.get(
                f"{base_url}/api/v1/rules/e2e-custom-port", headers=user_headers
            )
            if missing.status_code != 404:
                raise e2e_mvp.E2EFailure(
                    f"Deleted rule should be 404, got {missing.status_code}"
                )

            reset = client.post(f"{base_url}/api/v1/rules/reset", headers=user_headers)
            if reset.status_code != 200 or reset.json().get("ok") is not True:
                raise e2e_mvp.E2EFailure(
                    f"Reset failed ({reset.status_code}): {reset.text}"
                )
            ids_after_reset = _check_rule_list(client, base_url, user_headers)
            if ids_after_reset != builtin_ids:
                raise e2e_mvp.E2EFailure(
                    f"Reset did not restore built-ins: {sorted(ids_after_reset)}"
                )
            after_reset_created = _send_events(
                client, base_url, agent_headers, [custom_event]
            )
            if any(item["category"] == "E2E_CUSTOM" for item in after_reset_created):
                raise e2e_mvp.E2EFailure(
                    f"Removed rule still fired after reset: {after_reset_created}"
                )
            print(f"      rules after reset: {sorted(ids_after_reset)}")

            print(
                "[8/8] Verifying alerts endpoint exposes all severities for the dashboard ..."
            )
            dashboard_alerts = _alerts(
                client, base_url, user_headers, host_id=HOST_ID, limit=100
            )
            by_category: dict[str, dict[str, Any]] = {}
            for item in dashboard_alerts:
                by_category.setdefault(item["category"], item)
            for category, expected_severity in (
                ("SENSITIVE_FILE_CHANGE", "critical"),
                ("FIM_VIOLATION", "high"),
                ("HONEYPOT_TOUCHED", "critical"),
                ("PORT_SCAN", "high"),
                ("E2E_CUSTOM", "high"),
            ):
                item = by_category.get(category)
                if item is None:
                    raise e2e_mvp.E2EFailure(
                        f"Dashboard alerts missing {category}: {list(by_category)}"
                    )
                if item["severity"] != expected_severity:
                    raise e2e_mvp.E2EFailure(
                        f"{category} severity {item['severity']} != {expected_severity}"
                    )
                if item.get("notification_status") != "dry_run":
                    raise e2e_mvp.E2EFailure(
                        f"Expected dry_run notification for {category}: {item}"
                    )
            stats = client.get(
                f"{base_url}/api/v1/stats/overview", headers=user_headers
            )
            if stats.status_code != 200:
                raise e2e_mvp.E2EFailure(f"Stats query failed: {stats.text}")
            alerts_stats = stats.json()["alerts"]
            print(
                "      dashboard alerts: "
                f"open={alerts_stats['open']} critical={alerts_stats['critical']} "
                f"high={alerts_stats['high']}"
            )
            if (
                alerts_stats["open"] < 5
                or alerts_stats["critical"] < 2
                or alerts_stats["high"] < 3
            ):
                raise e2e_mvp.E2EFailure(
                    f"Unexpected overview alert stats: {alerts_stats}"
                )
    except Exception:
        print("\n--- backend.log (tail) ---")
        print(e2e_mvp._tail(server_log))
        print("\n--- agent.log (tail) ---")
        print(e2e_mvp._tail(agent_log))
        raise
    finally:
        e2e_mvp._stop(agent)
        e2e_mvp._stop(server)
        if agent_handle is not None:
            agent_handle.close()
        server_handle.close()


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

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_e2e_p2_"))
    try:
        _run_scenario(tmp_dir)
    except e2e_mvp.E2EFailure as exc:
        print(f"E2E FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(
        "E2E PASSED (Phase 2): sensitive FIM -> FIM violation -> honeypot -> port scan "
        "-> rule CRUD/hot-reload -> dashboard alerts"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
