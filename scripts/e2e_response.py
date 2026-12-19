#!/usr/bin/env python3
"""Sentinel Phase 4 end-to-end response test (real backend + real agent process).

The backend runs over real HTTP with a temporary SQLite database, ``dry_run``
Telegram and the real ``sentinel_agent`` subprocess (remote actions enabled,
network isolation disabled on purpose as a safety gate). Verified flow:

1. Health reports version 0.4.0 and the agent registers online.
2. Sensitive ``kill_process`` requires a two-step confirmation token; wrong
   tokens and stale tokens after reissue are rejected; the agent really
   terminates a spawned dummy process and reports the result.
3. ``quarantine_file`` really moves a temp file into quarantine metadata and
   non-sensitive ``restore_file`` restores the exact bytes without a token.
4. ``screen_capture`` confirmation flow completes with image data or fails
   gracefully when Pillow is unavailable; ``network_isolate`` is blocked by
   the agent safety gate; cancel rejects late confirmation with 409.
5. Playbooks: defaults ordered and disabled, YAML/JSON export, YAML import
   (conflict + overwrite), an enabled built-in playbook auto-runs from a
   critical alert (templates rendered, auto-approved, real kill), manual run
   of an imported playbook, and reset restores disabled defaults.
6. Agent WebSocket: invalid token rejected, connected/ping-pong/error/result
   acknowledgements and persistence of a WS-delivered result.
7. RBAC: an inserted analyst can read but gets 403 on admin-only endpoints.
8. Audit log contains every admin action with success/failure outcomes, and
   ``response.action_result`` events were recorded for executed actions.

Run with the backend virtualenv (needs httpx, uvicorn, websockets, bcrypt)::

    manager/backend/.venv/Scripts/python.exe scripts/e2e_response.py
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NoReturn

import bcrypt
import httpx
from websockets.exceptions import InvalidStatus, WebSocketException
from websockets.sync.client import connect as ws_connect

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_mvp  # noqa: E402

ROOT = e2e_mvp.ROOT
BACKEND_DIR = e2e_mvp.BACKEND_DIR
AGENT_DIR = e2e_mvp.AGENT_DIR
ADMIN_USERNAME = "e2e-admin"
ADMIN_PASSWORD = "e2e-admin-password-2026"
AGENT_API_KEY = "e2e-agent-key-2026"
HOST_ID = "E2E-RESP-PC"
ANALYST_USERNAME = "e2e-analyst"
ANALYST_PASSWORD = "e2e-analyst-pass-2026"
EXPECTED_VERSION = "0.4.0"
ACTIONS = "/api/v1/actions"
PLAYBOOKS = "/api/v1/playbooks"
AUDIT = "/api/v1/audit"
E2E = e2e_mvp.E2EFailure


def _fail(message: str) -> NoReturn:
    raise E2E(message)


def _expect(response: httpx.Response, expected: int, label: str) -> Any:
    if response.status_code != expected:
        _fail(f"{label} failed ({response.status_code} != {expected}): {response.text}")
    return response.json() if response.content else None


def _login(client: httpx.Client, base_url: str, username: str, password: str) -> dict[str, str]:
    body = _expect(
        client.post(
            f"{base_url}/api/v1/auth/login",
            json={"username": username, "password": password},
        ),
        200,
        f"Login {username}",
    )
    return {"Authorization": f"Bearer {body['access_token']}"}


def _wait_agent_online(
    client: httpx.Client, base_url: str, headers: dict[str, str], timeout_sec: float = 40.0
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
                if match.get("online"):
                    return match
        time.sleep(0.4)
    _fail(f"Agent did not register online in time; last={last}")


def _get_action(
    client: httpx.Client, base_url: str, headers: dict[str, str], action_id: str
) -> dict[str, Any]:
    return _expect(
        client.get(f"{base_url}{ACTIONS}/{action_id}", headers=headers),
        200,
        f"GET action {action_id}",
    )


def _wait_action(
    client: httpx.Client,
    base_url: str,
    headers: dict[str, str],
    action_id: str,
    statuses: tuple[str, ...] = ("completed", "failed", "expired", "cancelled"),
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last = _get_action(client, base_url, headers, action_id)
        if last.get("status") in statuses:
            return last
        time.sleep(0.25)
    _fail(f"Action {action_id} did not reach {statuses} in time; last={last}")


def _create_action(
    client: httpx.Client,
    base_url: str,
    headers: dict[str, str],
    kind: str,
    params: dict[str, Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"host_id": HOST_ID, "kind": kind, "params": params or {}}
    payload.update(extra)
    body = _expect(
        client.post(f"{base_url}{ACTIONS}", json=payload, headers=headers),
        201,
        f"Create action {kind}",
    )
    return body


def _confirm(
    client: httpx.Client,
    base_url: str,
    headers: dict[str, str],
    action_id: str,
    token: str,
) -> httpx.Response:
    return client.post(
        f"{base_url}{ACTIONS}/{action_id}/confirm", json={"token": token}, headers=headers
    )


def _spawn_sleeper() -> subprocess.Popen[Any]:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(180)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)
    if proc.poll() is not None:
        _fail("Could not spawn a dummy process for the kill action")
    return proc


def _wait_process_dead(proc: subprocess.Popen[Any], label: str, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    _fail(f"{label}: process {proc.pid} is still running after the action completed")


def _agent_token(client: httpx.Client, base_url: str) -> tuple[str, dict[str, str]]:
    body = _expect(
        client.post(
            f"{base_url}/api/v1/agents/token",
            json={"host_id": HOST_ID, "api_key": AGENT_API_KEY},
        ),
        200,
        "Agent token",
    )
    token = body["access_token"]
    return token, {"Authorization": f"Bearer {token}"}


def _insert_analyst(db_path: Path, username: str, password: str) -> None:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
    conn = sqlite3.connect(str(db_path), timeout=15)
    try:
        conn.execute(
            "INSERT INTO users (username, hashed_password, role, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (username, hashed, "analyst", 1, created_at),
        )
        conn.commit()
    finally:
        conn.close()


def _ws_json(ws: Any, timeout: float = 8.0) -> dict[str, Any]:
    raw = ws.recv(timeout=timeout)
    if not isinstance(raw, str):
        _fail(f"Expected a text WebSocket frame, got {type(raw).__name__}")
    data = json.loads(raw)
    if not isinstance(data, dict):
        _fail(f"Expected a JSON object WebSocket frame, got {data!r}")
    return data


def _ws_send(ws: Any, payload: dict[str, Any] | str) -> None:
    ws.send(payload if isinstance(payload, str) else json.dumps(payload))


def _expect_ws_denied(url: str, expected_status: int = 403) -> None:
    try:
        ws = ws_connect(url, open_timeout=8)
    except InvalidStatus as exc:
        status_code = getattr(exc.response, "status_code", None)
        if status_code != expected_status:
            _fail(f"WebSocket rejection returned HTTP {status_code}, expected {expected_status}")
        return
    except WebSocketException as exc:
        _fail(f"WebSocket rejection raised an unexpected error: {exc!r}")
    ws.close()
    _fail("WebSocket handshake unexpectedly succeeded with an invalid token")


def _run_scenario(tmp_dir: Path) -> None:
    port = e2e_mvp._free_port()
    base_url = f"http://127.0.0.1:{port}"
    db_path = tmp_dir / "e2e.db"
    server_log = tmp_dir / "backend.log"
    agent_log = tmp_dir / "agent.log"
    config_path = tmp_dir / "agent.config.json"
    quarantine_dir = tmp_dir / "quarantine"

    server_env = os.environ.copy()
    server_env.update(
        {
            "SENTINEL_ENV": "test",
            "SENTINEL_DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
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
            "SENTINEL_LOG_LEVEL": "INFO",
        }
    )
    agent_config = {
        "manager_url": base_url,
        "api_key": AGENT_API_KEY,
        "host_id": HOST_ID,
        "heartbeat_interval_sec": 1,
        "network_interval_sec": 2,
        "process_interval_sec": 30,
        "flush_interval_sec": 1,
        "batch_size": 20,
        "request_timeout_sec": 5,
        "verify_tls": False,
        "log_level": "INFO",
        "remote_actions_enabled": True,
        "command_poll_interval_sec": 0.25,
        "quarantine_dir": str(quarantine_dir),
        "allow_network_isolation": False,
        "dry_run_actions": False,
        "isolation_max_sec": 60,
        "fim_enabled": False,
        "honeypot_enabled": False,
        "port_scan_enabled": False,
    }
    config_path.write_text(json.dumps(agent_config), encoding="utf-8")
    agent_env = {key: value for key, value in os.environ.items() if not key.startswith("SENTINEL_")}
    agent_env["PYTHONIOENCODING"] = "utf-8"

    server: subprocess.Popen[Any] | None = None
    agent: subprocess.Popen[Any] | None = None
    procs: list[subprocess.Popen[Any]] = []
    server_handle = server_log.open("w", encoding="utf-8")
    agent_handle = agent_log.open("w", encoding="utf-8")
    try:
        print(f"[1/12] Starting backend on {base_url} ...")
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
        health = e2e_mvp._wait_health(base_url, server, timeout_sec=30.0)
        if health.get("version") != EXPECTED_VERSION:
            _fail(f"Unexpected backend version: {health}")
        if health.get("telegram") != "dry_run":
            _fail(f"Expected telegram dry_run, got {health.get('telegram')!r}")
        print(
            f"      health: version={health['version']} database={health.get('database')} "
            f"telegram={health['telegram']}"
        )

        with httpx.Client(timeout=15.0) as client:
            admin_headers = _login(client, base_url, ADMIN_USERNAME, ADMIN_PASSWORD)

            print("[2/12] Starting real Agent process with remote actions enabled ...")
            agent = subprocess.Popen(
                [e2e_mvp._agent_python(), "-m", "sentinel_agent.main", "-c", str(config_path)],
                cwd=AGENT_DIR,
                env=agent_env,
                stdout=agent_handle,
                stderr=subprocess.STDOUT,
            )
            match = _wait_agent_online(client, base_url, admin_headers, timeout_sec=40.0)
            print(
                f"      agent registered: id={match['id']} online={match['online']} "
                f"events_24h={match['events_24h']} agent_version={match.get('agent_version')!r}"
            )

            print("[3/12] Safe kill_process: two-step confirmation + real termination ...")
            dummy = _spawn_sleeper()
            procs.append(dummy)
            created = _create_action(
                client, base_url, admin_headers, "kill_process", {"pid": dummy.pid}
            )
            action = created["action"]
            token = created.get("confirmation_token")
            if action["status"] != "pending_confirmation" or not token:
                _fail(f"kill_process should await confirmation with a token: {created}")
            if action.get("confirmed_by") is not None:
                _fail(f"Unconfirmed action must not be confirmed yet: {action}")
            bad = _confirm(client, base_url, admin_headers, action["id"], "wrong-token-0000")
            if bad.status_code != 400:
                _fail(
                    f"Wrong confirmation token should return 400, got {bad.status_code}: {bad.text}"
                )
            reissued = _expect(
                client.post(
                    f"{base_url}{ACTIONS}/{action['id']}/confirmation-token",
                    headers=admin_headers,
                ),
                200,
                "Reissue confirmation token",
            )
            new_token = reissued.get("confirmation_token")
            if not new_token or new_token == token:
                _fail(f"Reissued token must be fresh: {reissued}")
            stale = _confirm(client, base_url, admin_headers, action["id"], token)
            if stale.status_code != 400:
                _fail(
                    f"Old confirmation token should return 400, got {stale.status_code}: "
                    f"{stale.text}"
                )
            confirmed = _expect(
                _confirm(client, base_url, admin_headers, action["id"], new_token),
                200,
                "Confirm kill_process",
            )
            if confirmed["status"] not in ("pending", "delivered", "completed"):
                _fail(f"Confirmed action should be queued for delivery: {confirmed}")
            if confirmed.get("confirmed_by") != ADMIN_USERNAME:
                _fail(f"confirmed_by should be the admin user: {confirmed}")
            finished = _wait_action(client, base_url, admin_headers, action["id"])
            result = finished.get("result") or {}
            if finished["status"] != "completed" or result.get("terminated") is not True:
                _fail(f"kill_process did not complete with terminated=true: {finished}")
            _wait_process_dead(dummy, "kill_process")
            procs.remove(dummy)
            print(
                f"      action id={action['id']} status={finished['status']} "
                f"result={result} dead_pid={dummy.pid}"
            )

            print("[4/12] Quarantine + restore round-trip ...")
            target = tmp_dir / "e2e_payload.bin"
            original_bytes = b"Sentinel E2E quarantine payload \x00\x01\x02\xff" * 8
            target.write_bytes(original_bytes)
            q_created = _create_action(
                client,
                base_url,
                admin_headers,
                "quarantine_file",
                {"path": str(target), "reason": "e2e quarantine"},
            )
            q_action = q_created["action"]
            q_token = q_created.get("confirmation_token")
            if q_action["status"] != "pending_confirmation" or not q_token:
                _fail(f"quarantine_file should await confirmation: {q_created}")
            q_confirmed = _expect(
                _confirm(client, base_url, admin_headers, q_action["id"], q_token),
                200,
                "Confirm quarantine_file",
            )
            if q_confirmed["status"] not in ("pending", "delivered", "completed"):
                _fail(f"Unexpected quarantine status after confirm: {q_confirmed}")
            q_done = _wait_action(client, base_url, admin_headers, q_action["id"])
            q_result = q_done.get("result") or {}
            if q_done["status"] != "completed" or q_result.get("quarantined") is not True:
                _fail(f"quarantine_file did not complete: {q_done}")
            qid = q_result.get("quarantine_id")
            if not isinstance(qid, str) or not qid or not q_result.get("sha256"):
                _fail(f"quarantine_file result is missing metadata: {q_done}")
            if target.exists():
                _fail("quarantine_file left the original file in place")
            if not (quarantine_dir / f"{qid}.bin").is_file():
                _fail(f"Quarantined payload missing for id {qid}")
            if not (quarantine_dir / f"{qid}.json").is_file():
                _fail(f"Quarantine metadata missing for id {qid}")
            print(
                f"      quarantined id={qid} sha256={q_result['sha256'][:12]}... "
                "original_moved=True"
            )

            r_created = _create_action(
                client, base_url, admin_headers, "restore_file", {"quarantine_id": qid}
            )
            r_action = r_created["action"]
            if r_created.get("confirmation_token") is not None or r_action["status"] not in (
                "pending",
                "delivered",
                "completed",
            ):
                _fail(f"restore_file must be non-sensitive and queued directly: {r_created}")
            r_done = _wait_action(client, base_url, admin_headers, r_action["id"])
            r_result = r_done.get("result") or {}
            if r_done["status"] != "completed" or r_result.get("restored") is not True:
                _fail(f"restore_file did not complete: {r_done}")
            if not target.is_file() or target.read_bytes() != original_bytes:
                _fail("restore_file did not restore the exact original bytes")
            if (quarantine_dir / f"{qid}.json").exists():
                _fail("restore_file did not remove the quarantine metadata")
            print(
                f"      restored id={qid} bytes={len(original_bytes)} intact=True "
                f"action={r_action['id']}"
            )

            print("[5/12] Screen capture: confirmation flow + graceful Pillow capability gate ...")
            shot_created = _create_action(
                client, base_url, admin_headers, "screen_capture", {"format": "png"}
            )
            shot_action = shot_created["action"]
            shot_token = shot_created.get("confirmation_token")
            if shot_action["status"] != "pending_confirmation" or not shot_token:
                _fail(f"screen_capture should await confirmation with a token: {shot_created}")
            if shot_created.get("confirmation_expires_at") is None:
                _fail(f"screen_capture confirmation_expires_at missing: {shot_created}")
            _expect(
                _confirm(client, base_url, admin_headers, shot_action["id"], shot_token),
                200,
                "Confirm screen_capture",
            )
            shot_done = _wait_action(client, base_url, admin_headers, shot_action["id"])
            if shot_done["status"] == "completed":
                image_b64 = (shot_done.get("result") or {}).get("image_base64")
                if not isinstance(image_b64, str) or not image_b64:
                    _fail(f"Completed screen_capture must return image_base64: {shot_done}")
                print(f"      screen_capture completed base64_chars={len(image_b64)}")
            elif shot_done["status"] == "failed":
                shot_error = shot_done.get("error") or ""
                if "screen capture" not in shot_error:
                    _fail(f"screen_capture failure should explain the gate: {shot_done}")
                print(f"      screen_capture failed gracefully: {shot_error[:80]}")
            else:
                _fail(f"screen_capture reached an unexpected state: {shot_done}")

            print("[6/12] Network isolate: confirmation flow + agent safety gate blocks it ...")
            iso_created = _create_action(
                client,
                base_url,
                admin_headers,
                "network_isolate",
                {"allow_manager": True, "reason": "e2e isolate"},
            )
            iso_action = iso_created["action"]
            iso_token = iso_created.get("confirmation_token")
            if iso_action["status"] != "pending_confirmation" or not iso_token:
                _fail(f"network_isolate should await confirmation with a token: {iso_created}")
            _expect(
                _confirm(client, base_url, admin_headers, iso_action["id"], iso_token),
                200,
                "Confirm network_isolate",
            )
            iso_done = _wait_action(client, base_url, admin_headers, iso_action["id"])
            iso_error = iso_done.get("error") or ""
            if iso_done["status"] != "failed" or "network isolation is disabled" not in iso_error:
                _fail(f"network_isolate should fail on the safety gate: {iso_done}")
            print(f"      network_isolate blocked by safety gate: {iso_error[:80]}")

            print("[7/12] Cancel flow: pending_confirmation action cannot be confirmed later ...")
            cancel_created = _create_action(
                client, base_url, admin_headers, "screen_capture", {"format": "jpeg"}
            )
            cancel_action_row = cancel_created["action"]
            cancel_token = cancel_created.get("confirmation_token")
            if cancel_action_row["status"] != "pending_confirmation" or not cancel_token:
                _fail(f"screen_capture should await confirmation before cancel: {cancel_created}")
            cancelled = _expect(
                client.post(
                    f"{base_url}{ACTIONS}/{cancel_action_row['id']}/cancel",
                    headers=admin_headers,
                ),
                200,
                "Cancel action",
            )
            if cancelled["status"] != "cancelled" or "cancelled by" not in (
                cancelled.get("error") or ""
            ):
                _fail(f"cancel should mark the action cancelled: {cancelled}")
            late_confirm = _confirm(
                client, base_url, admin_headers, cancel_action_row["id"], cancel_token
            )
            if late_confirm.status_code != 409:
                _fail(
                    f"Confirming a cancelled action should return 409, got "
                    f"{late_confirm.status_code}: {late_confirm.text}"
                )
            print(
                f"      cancelled id={cancel_action_row['id']} status={cancelled['status']} "
                "late_confirm=409"
            )

            print(
                "[8/12] Playbook auto-run from a critical alert (custom rule, templates, kill) ..."
            )
            listed = _expect(
                client.get(f"{base_url}{PLAYBOOKS}", headers=admin_headers),
                200,
                "List playbooks",
            )
            items = listed.get("items") or []
            by_id = {item["id"]: item for item in items}
            for builtin_id in ("auto-isolate-critical", "quarantine-suspicious-process"):
                row = by_id.get(builtin_id)
                if row is None or row.get("enabled") is not False:
                    _fail(f"Built-in playbook {builtin_id} should ship disabled: {row}")
                if row.get("is_builtin") is not True or row.get("auto_approve") is not True:
                    _fail(f"Built-in playbook {builtin_id} metadata is unexpected: {row}")
            priorities = [item["priority"] for item in items]
            if priorities != sorted(priorities, reverse=True):
                _fail(f"Playbooks are not listed in priority order: {priorities}")
            rule_body = {
                "id": "critical-susp-proc",
                "name": "E2E critical suspicious process",
                "description": "Custom high-priority rule used by the Phase 4 E2E test.",
                "enabled": True,
                "event_type": "process.suspicious",
                "category": "SUSPICIOUS_PROC",
                "severity": "critical",
                "kind": "match",
                "priority": 100,
                "conditions": [{"field": "risk_score", "operator": "gte", "value": 8}],
                "cooldown_sec": 0,
            }
            rule_out = _expect(
                client.post(f"{base_url}/api/v1/rules", json=rule_body, headers=admin_headers),
                201,
                "Create custom rule",
            )
            if rule_out.get("id") != "critical-susp-proc":
                _fail(f"Unexpected custom rule response: {rule_out}")
            patched = _expect(
                client.patch(
                    f"{base_url}{PLAYBOOKS}/quarantine-suspicious-process",
                    json={"enabled": True},
                    headers=admin_headers,
                ),
                200,
                "Enable playbook",
            )
            if patched.get("enabled") is not True:
                _fail(f"Playbook PATCH did not enable the playbook: {patched}")

            agent_token, agent_headers = _agent_token(client, base_url)
            dummy2 = _spawn_sleeper()
            procs.append(dummy2)
            ingested = _expect(
                client.post(
                    f"{base_url}/api/v1/agents/events",
                    json={
                        "host_id": HOST_ID,
                        "events": [
                            {
                                "type": "process.suspicious",
                                "payload": {
                                    "pid": dummy2.pid,
                                    "name": "powershell.exe",
                                    "username": "e2e\\tester",
                                    "risk_score": 9,
                                    "cmdline": "powershell -enc e2e",
                                },
                            }
                        ],
                    },
                    headers=agent_headers,
                ),
                200,
                "Ingest suspicious process event",
            )
            created_alerts = ingested.get("alerts_created") or []
            alert_brief = next(
                (
                    item
                    for item in created_alerts
                    if item.get("category") == "SUSPICIOUS_PROC"
                    and item.get("severity") == "critical"
                ),
                None,
            )
            if alert_brief is None:
                _fail(
                    f"Expected one critical SUSPICIOUS_PROC alert from the custom rule: {ingested}"
                )

            pb_actions: list[dict[str, Any]] = []
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                action_listing = _expect(
                    client.get(
                        f"{base_url}{ACTIONS}",
                        params={"host_id": HOST_ID, "limit": 100},
                        headers=admin_headers,
                    ),
                    200,
                    "List actions for playbook",
                )
                pb_actions = [
                    item
                    for item in action_listing.get("items") or []
                    if item.get("source") == "playbook"
                    and item.get("playbook_id") == "quarantine-suspicious-process"
                ]
                if len(pb_actions) >= 2:
                    break
                time.sleep(0.25)
            if len(pb_actions) != 2:
                _fail(f"Expected 2 playbook actions, got {pb_actions}")
            for item in pb_actions:
                if item.get("alert_id") != alert_brief["id"]:
                    _fail(f"Playbook action should reference the triggering alert: {item}")
                if item.get("confirmed_by") != "playbook:auto_approve":
                    _fail(f"Auto-approved action should be confirmed by the playbook: {item}")
            kinds = sorted(item["kind"] for item in pb_actions)
            if kinds != ["kill_process", "network_isolate"]:
                _fail(f"Unexpected playbook action kinds: {kinds}")
            pb_kill = next(item for item in pb_actions if item["kind"] == "kill_process")
            pb_iso = next(item for item in pb_actions if item["kind"] == "network_isolate")
            if pb_kill.get("params") != {"pid": dummy2.pid}:
                _fail(f"kill_process template should render detail.pid={dummy2.pid}: {pb_kill}")
            if (
                pb_kill.get("requested_by") != "system"
                or pb_kill.get("requested_role") != "playbook"
            ):
                _fail(f"Unexpected playbook action provenance: {pb_kill}")
            kill_done = _wait_action(
                client, base_url, admin_headers, pb_kill["id"], statuses=("completed", "failed")
            )
            if (
                kill_done["status"] != "completed"
                or (kill_done.get("result") or {}).get("terminated") is not True
            ):
                _fail(f"Playbook kill_process did not complete: {kill_done}")
            _wait_process_dead(dummy2, "playbook kill_process")
            procs.remove(dummy2)
            pb_iso_done = _wait_action(
                client, base_url, admin_headers, pb_iso["id"], statuses=("completed", "failed")
            )
            if pb_iso_done["status"] != "failed" or "network isolation is disabled" not in (
                pb_iso_done.get("error") or ""
            ):
                _fail(
                    f"Playbook network_isolate should be blocked by the safety gate: {pb_iso_done}"
                )

            runs_body = _expect(
                client.get(
                    f"{base_url}{PLAYBOOKS}/runs",
                    params={"playbook_id": "quarantine-suspicious-process"},
                    headers=admin_headers,
                ),
                200,
                "List playbook runs",
            )
            pb_run = next(
                (run for run in runs_body.get("items") or [] if run.get("trigger") == "alert"),
                None,
            )
            if runs_body.get("total", 0) < 1 or pb_run is None:
                _fail(f"No alert-triggered playbook run recorded: {runs_body}")
            if (
                pb_run.get("status") != "completed"
                or pb_run.get("actions_created") != 2
                or pb_run.get("alert_id") != alert_brief["id"]
                or pb_run.get("host_id") != HOST_ID
            ):
                _fail(f"Unexpected playbook run summary: {pb_run}")
            run_detail = _expect(
                client.get(f"{base_url}{PLAYBOOKS}/runs/{pb_run['id']}", headers=admin_headers),
                200,
                "Get playbook run",
            )
            if run_detail.get("status") != "completed" or len(run_detail.get("steps") or []) != 2:
                _fail(f"Playbook run detail is incomplete: {run_detail}")
            print(
                f"      run id={pb_run['id']} status={pb_run['status']} actions=2 "
                f"rendered_pid={dummy2.pid} dead=True isolate_blocked=True"
            )

            print("[9/12] Playbooks: export YAML/JSON, import/overwrite/422, manual run, reset ...")
            yaml_export = _expect(
                client.get(
                    f"{base_url}{PLAYBOOKS}/export",
                    params={"format": "yaml"},
                    headers=admin_headers,
                ),
                200,
                "Export playbooks YAML",
            )
            if (
                yaml_export.get("format") != "yaml"
                or yaml_export.get("count", 0) < 2
                or "quarantine-suspicious-process" not in (yaml_export.get("content") or "")
            ):
                _fail(f"Unexpected YAML playbook export: {yaml_export}")
            json_export = _expect(
                client.get(
                    f"{base_url}{PLAYBOOKS}/export",
                    params={"format": "json"},
                    headers=admin_headers,
                ),
                200,
                "Export playbooks JSON",
            )
            parsed_export = json.loads(json_export.get("content") or "")
            exported_rows = parsed_export.get("playbooks")
            if (
                json_export.get("format") != "json"
                or not isinstance(exported_rows, list)
                or len(exported_rows) != json_export.get("count")
            ):
                _fail(f"Unexpected JSON playbook export: {json_export}")

            custom_playbook_yaml = (
                "version: 1\n"
                "playbooks:\n"
                "  - id: e2e-custom-pb\n"
                "    name: E2E custom restore playbook\n"
                "    description: Imported by the Phase 4 E2E script.\n"
                "    enabled: true\n"
                "    priority: 10\n"
                "    auto_approve: true\n"
                "    trigger:\n"
                "      categories: [SUSPICIOUS_PROC]\n"
                "      severities: [critical]\n"
                "    actions:\n"
                "      - kind: restore_file\n"
                "        params:\n"
                "          quarantine_id: q_1700000000000_e2e0000000\n"
            )
            imported = _expect(
                client.post(
                    f"{base_url}{PLAYBOOKS}/import",
                    json={"content": custom_playbook_yaml, "format": "auto", "overwrite": False},
                    headers=admin_headers,
                ),
                200,
                "Import playbook YAML",
            )
            if imported.get("imported") != 1 or imported.get("ids") != ["e2e-custom-pb"]:
                _fail(f"Unexpected playbook import response: {imported}")
            duplicate = client.post(
                f"{base_url}{PLAYBOOKS}/import",
                json={"content": custom_playbook_yaml, "format": "auto", "overwrite": False},
                headers=admin_headers,
            )
            if duplicate.status_code != 409:
                _fail(
                    f"Duplicate playbook import without overwrite should be 409, got "
                    f"{duplicate.status_code}: {duplicate.text}"
                )
            invalid_import = client.post(
                f"{base_url}{PLAYBOOKS}/import",
                json={"content": "playbooks: [not-valid", "format": "auto"},
                headers=admin_headers,
            )
            if invalid_import.status_code != 422:
                _fail(
                    f"Invalid playbook import should be 422, got "
                    f"{invalid_import.status_code}: {invalid_import.text}"
                )
            updated_yaml = custom_playbook_yaml.replace("priority: 10", "priority: 15")
            overwritten = _expect(
                client.post(
                    f"{base_url}{PLAYBOOKS}/import",
                    json={"content": updated_yaml, "format": "auto", "overwrite": True},
                    headers=admin_headers,
                ),
                200,
                "Overwrite playbook import",
            )
            if overwritten.get("imported") != 1 or overwritten.get("ids") != ["e2e-custom-pb"]:
                _fail(f"Unexpected overwrite import response: {overwritten}")

            manual = _expect(
                client.post(
                    f"{base_url}{PLAYBOOKS}/e2e-custom-pb/run",
                    json={"host_id": HOST_ID},
                    headers=admin_headers,
                ),
                200,
                "Manual playbook run",
            )
            manual_run = manual.get("run") or {}
            manual_actions = manual.get("actions") or []
            if (
                manual_run.get("status") != "completed"
                or manual_run.get("trigger") != "manual"
                or manual_run.get("actions_created") != 1
                or manual_run.get("alert_id") is not None
            ):
                _fail(f"Unexpected manual playbook run: {manual}")
            if len(manual_actions) != 1 or manual_actions[0].get("kind") != "restore_file":
                _fail(f"Unexpected manual playbook actions: {manual}")
            manual_action = manual_actions[0]
            if (
                manual_action.get("status") != "pending"
                or manual_action.get("confirmed_by") is not None
                or manual_action.get("alert_id") is not None
                or manual_action.get("playbook_id") != "e2e-custom-pb"
            ):
                _fail(f"Playbook restore_file should be queued unconfirmed: {manual_action}")
            manual_done = _wait_action(client, base_url, admin_headers, manual_action["id"])
            if manual_done["status"] != "failed" or "quarantine entry not found" not in (
                manual_done.get("error") or ""
            ):
                _fail(f"Manual restore_file should fail for a missing entry: {manual_done}")

            reset = _expect(
                client.post(f"{base_url}{PLAYBOOKS}/reset", headers=admin_headers),
                200,
                "Reset playbooks",
            )
            if reset.get("restored") != 2:
                _fail(f"Playbook reset should restore 2 built-ins: {reset}")
            after_reset = _expect(
                client.get(f"{base_url}{PLAYBOOKS}", headers=admin_headers),
                200,
                "List playbooks after reset",
            )
            reset_by_id = {item["id"]: item for item in after_reset.get("items") or []}
            for builtin_id in ("auto-isolate-critical", "quarantine-suspicious-process"):
                if reset_by_id.get(builtin_id, {}).get("enabled") is not False:
                    _fail(
                        f"Playbook reset should disable {builtin_id}: {reset_by_id.get(builtin_id)}"
                    )
            if "e2e-custom-pb" not in reset_by_id:
                _fail("Playbook reset must keep custom playbooks")
            print(
                "      yaml+json export ok; import=1 duplicate=409 invalid=422 overwrite=1; "
                f"manual_run status={manual_run['status']} action={manual_done['status']}; "
                "reset restored=2 builtins_disabled=True"
            )

            print("[10/12] Agent WebSocket: rejected handshakes, ping/pong, errors, result ack ...")
            e2e_mvp._stop(agent)
            agent = None
            ws_path = f"ws://127.0.0.1:{port}/api/v1/ws/agents/{HOST_ID}"
            _expect_ws_denied(f"{ws_path}?token=invalid-token")
            admin_jwt = admin_headers["Authorization"].split(" ", 1)[1]
            _expect_ws_denied(f"{ws_path}?token={admin_jwt}")
            with ws_connect(f"{ws_path}?token={agent_token}", open_timeout=8) as ws:
                hello = _ws_json(ws)
                if (
                    hello.get("type") != "connected"
                    or hello.get("host_id") != HOST_ID
                    or not isinstance(hello.get("pending_actions"), int)
                ):
                    _fail(f"Unexpected WebSocket hello frame: {hello}")
                _ws_send(ws, {"type": "ping"})
                pong = _ws_json(ws)
                if pong.get("type") != "pong":
                    _fail(f"Expected pong, got {pong}")
                _ws_send(ws, "not-json{")
                invalid_json = _ws_json(ws)
                if invalid_json.get("type") != "error":
                    _fail(f"Invalid JSON should yield an error frame: {invalid_json}")
                _ws_send(ws, {"type": "nope"})
                unsupported = _ws_json(ws)
                if unsupported.get("type") != "error":
                    _fail(f"Unsupported message should yield an error frame: {unsupported}")
                _ws_send(ws, {"type": "result", "action_id": "act-missing", "status": "failed"})
                missing_ack = _ws_json(ws)
                if (
                    missing_ack.get("type") != "result_ack"
                    or missing_ack.get("ok") is not False
                    or missing_ack.get("action_id") != "act-missing"
                ):
                    _fail(f"Unknown action result should be negatively acknowledged: {missing_ack}")

                ws_created = _create_action(
                    client,
                    base_url,
                    admin_headers,
                    "restore_file",
                    {"quarantine_id": "q_1700000000000_ws0000000"},
                )
                ws_action = ws_created["action"]
                if ws_created.get("confirmation_token") is not None or ws_action["status"] != (
                    "pending"
                ):
                    _fail(f"Non-sensitive action should be queued directly: {ws_created}")
                pushed = _ws_json(ws)
                pushed_action = pushed.get("action") or {}
                if (
                    pushed.get("type") != "action"
                    or pushed_action.get("id") != ws_action["id"]
                    or pushed_action.get("kind") != "restore_file"
                ):
                    _fail(f"Expected a real-time action push over the WebSocket: {pushed}")
                if "confirmation_token" in json.dumps(pushed):
                    _fail("WebSocket action push must never contain confirmation token material")
                _ws_send(
                    ws,
                    {
                        "type": "result",
                        "action_id": ws_action["id"],
                        "status": "failed",
                        "result": {},
                        "error": "ws e2e failure",
                    },
                )
                result_ack = _ws_json(ws)
                if (
                    result_ack.get("type") != "result_ack"
                    or result_ack.get("ok") is not True
                    or result_ack.get("action_id") != ws_action["id"]
                    or result_ack.get("status") != "failed"
                ):
                    _fail(f"Unexpected WebSocket result acknowledgement: {result_ack}")
                ws_final = _get_action(client, base_url, admin_headers, ws_action["id"])
                if ws_final["status"] != "failed" or ws_final.get("error") != "ws e2e failure":
                    _fail(f"WebSocket result was not persisted: {ws_final}")
            print(
                f"      connected pending={hello['pending_actions']} pong=ok errors=ok "
                "invalid_token=403 user_token=403 push=ok ack=ok persisted=True"
            )

            print("[11/12] RBAC: analyst can read responses but gets 403 on admin-only APIs ...")
            _insert_analyst(db_path, ANALYST_USERNAME, ANALYST_PASSWORD)
            analyst_headers = _login(client, base_url, ANALYST_USERNAME, ANALYST_PASSWORD)
            analyst_actions = _expect(
                client.get(f"{base_url}{ACTIONS}", headers=analyst_headers),
                200,
                "Analyst list actions",
            )
            analyst_playbooks = _expect(
                client.get(f"{base_url}{PLAYBOOKS}", headers=analyst_headers),
                200,
                "Analyst list playbooks",
            )
            denied_create = client.post(
                f"{base_url}{ACTIONS}",
                json={
                    "host_id": HOST_ID,
                    "kind": "restore_file",
                    "params": {"quarantine_id": "q_1700000000000_rbac000000"},
                },
                headers=analyst_headers,
            )
            if denied_create.status_code != 403:
                _fail(
                    f"Analyst action creation should be 403, got "
                    f"{denied_create.status_code}: {denied_create.text}"
                )
            denied_audit = client.get(f"{base_url}{AUDIT}", headers=analyst_headers)
            if denied_audit.status_code != 403:
                _fail(
                    f"Analyst audit log access should be 403, got "
                    f"{denied_audit.status_code}: {denied_audit.text}"
                )
            denied_patch = client.patch(
                f"{base_url}{PLAYBOOKS}/e2e-custom-pb",
                json={"enabled": False},
                headers=analyst_headers,
            )
            if denied_patch.status_code != 403:
                _fail(
                    f"Analyst playbook PATCH should be 403, got "
                    f"{denied_patch.status_code}: {denied_patch.text}"
                )
            if analyst_playbooks.get("total", 0) < 2:
                _fail(f"Analyst should be able to list playbooks: {analyst_playbooks}")
            print(
                f"      analyst read actions={analyst_actions.get('total')} "
                f"playbooks={analyst_playbooks.get('total')}; create=403 audit=403 patch=403"
            )

            print("[12/12] Audit log + response.action_result events verify every action ...")
            audit_body = _expect(
                client.get(f"{base_url}{AUDIT}", params={"limit": 500}, headers=admin_headers),
                200,
                "List audit log",
            )
            audit_items = audit_body.get("items") or []
            seen_actions = {item.get("action") for item in audit_items}
            required_actions = {
                "action.create",
                "action.confirm",
                "action.cancel",
                "action.confirmation_token",
                "action.result",
                "playbook.run",
                "playbook.update",
                "playbook.import",
                "playbook.reset",
                "rule.create",
            }
            missing_actions = sorted(required_actions - seen_actions)
            if missing_actions:
                _fail(f"Audit log is missing expected admin actions: {missing_actions}")
            failed_confirms = _expect(
                client.get(
                    f"{base_url}{AUDIT}",
                    params={"action": "action.confirm", "outcome": "failure"},
                    headers=admin_headers,
                ),
                200,
                "Audit failed confirmations",
            )
            failed_items = failed_confirms.get("items") or []
            if failed_confirms.get("total", 0) < 1 or not failed_items:
                _fail(f"Audit log should include failed confirmation attempts: {failed_confirms}")
            if any(item.get("outcome") != "failure" for item in failed_items):
                _fail("Audit outcome filter returned non-failure rows")
            result_events = _expect(
                client.get(
                    f"{base_url}/api/v1/events",
                    params={"type": "response.action_result", "limit": 500},
                    headers=admin_headers,
                ),
                200,
                "List response.action_result events",
            )
            if result_events.get("total", 0) < 6:
                _fail(
                    "Expected response.action_result events for executed actions, got "
                    f"{result_events.get('total')}: {result_events}"
                )
            print(
                f"      audit total={audit_body.get('total')} actions_seen={len(seen_actions)} "
                f"failed_confirmations={failed_confirms.get('total')} "
                f"result_events={result_events.get('total')}"
            )
    except Exception:
        print("\n--- backend.log (tail) ---")
        print(e2e_mvp._tail(server_log, lines=40))
        print("\n--- agent.log (tail) ---")
        print(e2e_mvp._tail(agent_log, lines=40))
        raise
    finally:
        for proc in procs:
            e2e_mvp._stop(proc)
        e2e_mvp._stop(agent)
        e2e_mvp._stop(server)
        server_handle.close()
        agent_handle.close()


def main() -> int:
    try:
        import uvicorn  # noqa: F401
        import websockets  # noqa: F401
    except ImportError:
        print(
            "uvicorn/httpx/websockets not importable — run this script with the backend "
            "virtualenv (manager/backend/.venv).",
            file=sys.stderr,
        )
        return 2

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_e2e_p4_"))
    try:
        _run_scenario(tmp_dir)
    except e2e_mvp.E2EFailure as exc:
        print(f"E2E FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print(
        "E2E PASSED (Phase 4): real kill/quarantine/restore actions, two-step confirmation, "
        "playbook auto-run + import/export/reset, agent WebSocket, RBAC and audit log"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
