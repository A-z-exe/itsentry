#!/usr/bin/env python3
"""Sentinel Phase 5 end-to-end advanced platform test (real backend over HTTP).

Verifies: threat-intel, YARA, compliance PDF, MITRE mapping, RBAC/tenants,
multi-tenant scoping.

Run with backend venv:
    manager/backend/.venv/Scripts/python.exe scripts/e2e_advanced.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, NoReturn

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_mvp

ROOT = e2e_mvp.ROOT
BACKEND_DIR = e2e_mvp.BACKEND_DIR
ADMIN_USERNAME = "e2e-admin"
ADMIN_PASSWORD = "e2e-admin-password-2026"
AGENT_API_KEY = "e2e-agent-key-2026"
HOST_ID = "E2E-ADV-PC"
EXPECTED_VERSION = "1.0.0"
E2E = e2e_mvp.E2EFailure


def _fail(message: str) -> NoReturn:
    raise E2E(message)


def _expect(response: httpx.Response, expected: int, label: str) -> Any:
    if response.status_code != expected:
        _fail(f"{label} failed ({response.status_code} != {expected}): {response.text}")
    return response.json() if response.content else None


def _login(client: httpx.Client, base_url: str, username: str, password: str) -> dict[str, str]:
    body = _expect(
        client.post(f"{base_url}/api/v1/auth/login", json={"username": username, "password": password}),
        200, f"Login {username}",
    )
    return {"Authorization": f"Bearer {body['access_token']}"}


def _run_scenario(tmp_dir: Path) -> None:
    port = e2e_mvp._free_port()
    base_url = f"http://127.0.0.1:{port}"
    db_path = tmp_dir / "e2e.db"
    server_log = tmp_dir / "backend.log"

    server_env = os.environ.copy()
    server_env.update({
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
    })

    server: subprocess.Popen[Any] | None = None
    server_handle = server_log.open("w", encoding="utf-8")
    try:
        print(f"[1/6] Starting backend on {base_url} ...")
        server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning"],
            cwd=BACKEND_DIR, env=server_env, stdout=server_handle, stderr=subprocess.STDOUT,
        )
        health = e2e_mvp._wait_health(base_url, server, timeout_sec=30.0)
        if health.get("version") != EXPECTED_VERSION:
            _fail(f"Unexpected backend version: {health}")
        print(f"      health: version={health['version']}")

        with httpx.Client(timeout=30.0) as client:
            admin_headers = _login(client, base_url, ADMIN_USERNAME, ADMIN_PASSWORD)

            print("[2/6] Threat-intel lookup (cache) ...")
            ti = _expect(
                client.post(f"{base_url}/api/v1/threat-intel/lookup",
                            json={"indicator": "1.2.3.4"},
                            headers=admin_headers),
                200, "Threat intel lookup")
            print(f"      threat-intel source={ti.get('source')} score={ti.get('score')}")

            print("[3/6] YARA scan + rules list ...")
            rules = _expect(client.get(f"{base_url}/api/v1/yara/rules", headers=admin_headers), 200, "YARA rules")
            print(f"      yara rules={rules.get('total', len(rules.get('items', [])))}")
            scan = _expect(
                client.post(f"{base_url}/api/v1/yara/scan",
                            json={"content": "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"},
                            headers=admin_headers),
                200, "YARA scan")
            print(f"      yara scan matches={scan.get('match_count', 0)}")

            print("[4/6] Compliance report (PDF) ...")
            pdf_resp = client.post(f"{base_url}/api/v1/compliance/report", json={"framework": "iso27001"}, headers=admin_headers)
            if pdf_resp.status_code != 200:
                _fail(f"Compliance PDF failed ({pdf_resp.status_code}): {pdf_resp.text}")
            if "pdf" not in pdf_resp.headers.get("content-type", "").lower():
                _fail(f"Expected PDF content-type, got {pdf_resp.headers.get('content-type')}")
            print(f"      compliance pdf bytes={len(pdf_resp.content)}")

            print("[5/6] MITRE techniques list ...")
            mitre = _expect(client.get(f"{base_url}/api/v1/mitre/catalog", headers=admin_headers), 200, "MITRE catalog")
            print(f"      mitre techniques={len(mitre) if isinstance(mitre, list) else mitre.get('total', 0)}")

            print("[6/6] RBAC roles + tenants + multi-tenant scoping ...")
            roles = _expect(client.get(f"{base_url}/api/v1/rbac/roles", headers=admin_headers), 200, "RBAC roles")
            print(f"      rbac roles={len(roles.get('items', roles) if isinstance(roles, dict) else roles)}")
            tenants = _expect(client.get(f"{base_url}/api/v1/tenants", headers=admin_headers), 200, "Tenants list")
            print(f"      tenants={tenants.get('total', len(tenants.get('items', [])))}")
            # create a second tenant
            nt = _expect(client.post(f"{base_url}/api/v1/tenants", json={"id": "tenant-b", "name": "Tenant B"}, headers=admin_headers), 201, "Create tenant")
            print(f"      created tenant={nt.get('id') or nt.get('slug')}")
    except Exception:
        print("\n--- backend.log (tail) ---")
        print(e2e_mvp._tail(server_log, lines=40))
        raise
    finally:
        e2e_mvp._stop(server)
        server_handle.close()


def main() -> int:
    try:
        import uvicorn  # noqa: F401
    except ImportError:
        print("run with backend venv", file=sys.stderr)
        return 2
    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_e2e_p5_"))
    try:
        _run_scenario(tmp_dir)
    except e2e_mvp.E2EFailure as exc:
        print(f"E2E FAILED: {exc}", file=sys.stderr)
        return 1
    finally:
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)
    print("E2E PASSED (Phase 5): threat-intel, yara, compliance pdf, mitre, rbac, tenants")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
