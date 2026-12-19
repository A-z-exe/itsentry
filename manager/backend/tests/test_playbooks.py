"""Playbook CRUD, YAML import/export, triggers, manual runs and run history tests."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.security import hash_password
from app.core.utils import utcnow
from app.models.alert import Alert
from app.models.response import AuditLog, PlaybookRun
from app.models.user import User
from app.services import playbook_service
from tests.conftest import SessionLocal, register_agent, send_events

PLAYBOOKS = "/api/v1/playbooks"
RULES = "/api/v1/rules"
HOST = "PC-PB-01"


def playbook_payload(**overrides) -> dict:
    payload = {
        "id": "custom-pb",
        "name": "Custom Playbook",
        "description": "test playbook",
        "enabled": True,
        "priority": 50,
        "auto_approve": False,
        "trigger": {"categories": ["SUSPICIOUS_PROC"], "severities": ["critical"]},
        "actions": [{"kind": "kill_process", "params": {"pid": "{{detail.pid}}"}}],
    }
    payload.update(overrides)
    return payload


def _analyst_headers(client: TestClient) -> dict[str, str]:
    with SessionLocal() as db:
        db.add(
            User(
                username="pb-analyst",
                hashed_password=hash_password("analyst-pass-123"),
                role="analyst",
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()
    resp = client.post(
        "/api/v1/auth/login", json={"username": "pb-analyst", "password": "analyst-pass-123"}
    )
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _setup_agent(client: TestClient, agent_headers: dict[str, str], host_id: str = HOST) -> None:
    register_agent(client, agent_headers, host_id)


def _create_alert(client: TestClient, agent_headers: dict[str, str], host_id: str = HOST) -> dict:
    resp = send_events(
        client,
        agent_headers,
        host_id,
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
    assert resp.status_code == 200, resp.text
    return resp.json()["alerts_created"][0]


def test_builtin_playbooks_seeded_disabled(client: TestClient, admin_headers: dict[str, str]):
    resp = client.get(PLAYBOOKS, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    ids = {item["id"] for item in data["items"]}
    assert {"auto-isolate-critical", "quarantine-suspicious-process"} <= ids
    assert data["total"] == len(data["items"])
    for item in data["items"]:
        assert item["is_builtin"] is True
        assert item["enabled"] is False
    # priority ordering: 100 before 90
    priorities = [item["priority"] for item in data["items"]]
    assert priorities == sorted(priorities, reverse=True)
    assert (
        client.get(f"{PLAYBOOKS}/auto-isolate-critical", headers=admin_headers).status_code == 200
    )
    assert client.get(f"{PLAYBOOKS}/nope", headers=admin_headers).status_code == 404


def test_playbooks_require_auth_and_admin_for_writes(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    assert client.get(PLAYBOOKS).status_code == 401
    assert client.post(PLAYBOOKS, json=playbook_payload()).status_code == 401
    analyst = _analyst_headers(client)
    assert client.get(PLAYBOOKS, headers=analyst).status_code == 200
    assert client.post(PLAYBOOKS, json=playbook_payload(), headers=analyst).status_code == 403
    assert (
        client.patch(
            f"{PLAYBOOKS}/auto-isolate-critical", json={"enabled": True}, headers=analyst
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{PLAYBOOKS}/auto-isolate-critical/run", json={"host_id": HOST}, headers=analyst
        ).status_code
        == 403
    )
    assert (
        client.post(f"{PLAYBOOKS}/import", json={"content": "x"}, headers=analyst).status_code
        == 403
    )
    assert client.post(f"{PLAYBOOKS}/reset", headers=analyst).status_code == 403
    assert client.delete(f"{PLAYBOOKS}/auto-isolate-critical", headers=analyst).status_code == 403
    assert client.get(f"{PLAYBOOKS}/export", headers=analyst).status_code == 200
    assert client.get(f"{PLAYBOOKS}/runs", headers=analyst).status_code == 200


def test_create_replace_patch_delete_playbook(client: TestClient, admin_headers: dict[str, str]):
    created = client.post(PLAYBOOKS, json=playbook_payload(), headers=admin_headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["id"] == "custom-pb" and body["is_builtin"] is False
    assert body["trigger"]["categories"] == ["SUSPICIOUS_PROC"]
    assert body["actions"][0]["params"] == {"pid": "{{detail.pid}}"}
    assert body["definition"]["id"] == "custom-pb"
    assert client.post(PLAYBOOKS, json=playbook_payload(), headers=admin_headers).status_code == 409

    patched = client.patch(
        f"{PLAYBOOKS}/custom-pb", json={"enabled": False, "priority": 7}, headers=admin_headers
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False and patched.json()["priority"] == 7
    assert patched.json()["auto_approve"] is False

    replaced = client.put(
        f"{PLAYBOOKS}/custom-pb",
        json=playbook_payload(name="Replaced", priority=1, auto_approve=True),
        headers=admin_headers,
    )
    assert replaced.status_code == 200
    assert replaced.json()["name"] == "Replaced" and replaced.json()["auto_approve"] is True
    mismatch = client.put(
        f"{PLAYBOOKS}/custom-pb", json=playbook_payload(id="other-pb"), headers=admin_headers
    )
    assert mismatch.status_code == 400
    assert (
        client.put(
            f"{PLAYBOOKS}/missing-pb", json=playbook_payload(id="missing-pb"), headers=admin_headers
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{PLAYBOOKS}/missing-pb", json={"enabled": True}, headers=admin_headers
        ).status_code
        == 404
    )
    assert (
        client.post(
            PLAYBOOKS, json=playbook_payload(id="bad-id", actions=[]), headers=admin_headers
        ).status_code
        == 422
    )

    deleted = client.delete(f"{PLAYBOOKS}/custom-pb", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.get(f"{PLAYBOOKS}/custom-pb", headers=admin_headers).status_code == 404
    assert client.delete(f"{PLAYBOOKS}/custom-pb", headers=admin_headers).status_code == 404
    with SessionLocal() as db:
        actions = list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))
    assert "playbook.create" in actions
    assert actions.count("playbook.update") == 2
    assert "playbook.delete" in actions


def test_export_import_reset_roundtrip(client: TestClient, admin_headers: dict[str, str]):
    exported_yaml = client.get(f"{PLAYBOOKS}/export", headers=admin_headers)
    assert exported_yaml.status_code == 200
    data = exported_yaml.json()
    assert data["format"] == "yaml" and data["count"] >= 2
    assert "auto-isolate-critical" in data["content"]
    exported_json = client.get(
        f"{PLAYBOOKS}/export", params={"format": "json"}, headers=admin_headers
    ).json()
    parsed = json.loads(exported_json["content"])
    assert parsed["version"] == 1 and len(parsed["playbooks"]) == exported_json["count"]

    doc = json.dumps(
        {
            "playbooks": [
                playbook_payload(id="imported-one", name="Imported One"),
                playbook_payload(
                    id="imported-two",
                    name="Imported Two",
                    auto_approve=True,
                    actions=[{"kind": "network_isolate", "params": {"allow_manager": True}}],
                ),
            ]
        }
    )
    resp = client.post(
        f"{PLAYBOOKS}/import", json={"content": doc, "format": "json"}, headers=admin_headers
    )
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"imported": 2, "ids": ["imported-one", "imported-two"]}

    conflict = client.post(
        f"{PLAYBOOKS}/import", json={"content": doc, "format": "json"}, headers=admin_headers
    )
    assert conflict.status_code == 409
    overwrite = client.post(
        f"{PLAYBOOKS}/import",
        json={"content": doc, "format": "json", "overwrite": True},
        headers=admin_headers,
    )
    assert overwrite.status_code == 200
    fetched = client.get(f"{PLAYBOOKS}/imported-two", headers=admin_headers).json()
    assert fetched["auto_approve"] is True

    bad = client.post(
        f"{PLAYBOOKS}/import",
        json={"content": "playbooks:\n  - id: 'Bad Id'", "format": "yaml"},
        headers=admin_headers,
    )
    assert bad.status_code == 422
    assert isinstance(bad.json()["detail"], str)

    # modify a builtin then reset restores disabled defaults
    client.patch(
        f"{PLAYBOOKS}/auto-isolate-critical", json={"enabled": True}, headers=admin_headers
    )
    reset = client.post(f"{PLAYBOOKS}/reset", headers=admin_headers)
    assert reset.status_code == 200 and reset.json()["restored"] >= 2
    restored = client.get(f"{PLAYBOOKS}/auto-isolate-critical", headers=admin_headers).json()
    assert restored["enabled"] is False and restored["is_builtin"] is True
    # custom playbooks survive reset
    assert client.get(f"{PLAYBOOKS}/imported-one", headers=admin_headers).status_code == 200

    with SessionLocal() as db:
        actions = list(db.scalars(select(AuditLog.action)))
    assert "playbook.import" in actions and "playbook.reset" in actions


def test_manual_run_creates_actions_requiring_confirmation(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    _setup_agent(client, agent_headers)
    alert = _create_alert(client, agent_headers)
    client.post(PLAYBOOKS, json=playbook_payload(), headers=admin_headers)

    resp = client.post(
        f"{PLAYBOOKS}/custom-pb/run",
        json={"host_id": HOST, "alert_id": alert["id"]},
        headers=admin_headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    run = body["run"]
    assert run["status"] == "completed"
    assert run["trigger"] == "manual"
    assert run["alert_id"] == alert["id"]
    assert run["actions_created"] == 1
    assert run["steps"][0]["status"] == "queued"
    action = body["actions"][0]
    assert action["kind"] == "kill_process"
    assert action["params"] == {"pid": 4321}
    assert action["source"] == "playbook"
    assert action["playbook_id"] == "custom-pb"
    assert action["playbook_run_id"] == run["id"]
    assert action["status"] == "pending_confirmation"
    assert action["confirmed_by"] is None
    assert action["requested_by"] == "admin"

    # token can be reissued for playbook-created pending actions
    reissued = client.post(
        f"/api/v1/actions/{action['id']}/confirmation-token", headers=admin_headers
    )
    assert reissued.status_code == 200
    confirm = client.post(
        f"/api/v1/actions/{action['id']}/confirm",
        json={"token": reissued.json()["confirmation_token"]},
        headers=admin_headers,
    )
    assert confirm.status_code == 200 and confirm.json()["status"] == "pending"

    runs = client.get(
        f"{PLAYBOOKS}/runs", params={"playbook_id": "custom-pb"}, headers=admin_headers
    ).json()
    assert runs["total"] == 1
    detail = client.get(f"{PLAYBOOKS}/runs/{run['id']}", headers=admin_headers)
    assert detail.status_code == 200 and detail.json()["playbook_name"] == "Custom Playbook"
    assert client.get(f"{PLAYBOOKS}/runs/99999", headers=admin_headers).status_code == 404
    with SessionLocal() as db:
        actions = list(db.scalars(select(AuditLog.action)))
    assert "playbook.run" in actions


def test_manual_run_auto_approve_and_failures(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    _setup_agent(client, agent_headers)
    client.post(
        PLAYBOOKS,
        json=playbook_payload(
            id="safe-actions", auto_approve=True, actions=[{"kind": "network_isolate"}]
        ),
        headers=admin_headers,
    )
    auto = client.post(
        f"{PLAYBOOKS}/safe-actions/run", json={"host_id": HOST}, headers=admin_headers
    )
    assert auto.status_code == 200
    action = auto.json()["actions"][0]
    assert action["status"] == "pending"
    assert action["confirmed_by"] == "playbook:auto_approve"
    assert auto.json()["run"]["alert_id"] is None

    # kill_process template cannot be resolved without alert pid -> failed run
    client.post(
        PLAYBOOKS,
        json=playbook_payload(
            id="needs-pid",
            actions=[
                {"kind": "kill_process", "params": {"pid": "{{detail.pid}}"}},
                {"kind": "screen_capture", "params": {"format": "png"}},
            ],
        ),
        headers=admin_headers,
    )
    partial = client.post(
        f"{PLAYBOOKS}/needs-pid/run", json={"host_id": HOST}, headers=admin_headers
    )
    assert partial.status_code == 200
    run = partial.json()["run"]
    assert run["status"] == "partial"
    assert run["actions_created"] == 1
    assert run["steps"][0]["status"] == "failed"
    assert "unresolved playbook template" in run["steps"][0]["error"]
    assert run["error"] and "kill_process" in run["error"]

    client.post(
        PLAYBOOKS,
        json=playbook_payload(
            id="only-fails",
            actions=[{"kind": "kill_process", "params": {"pid": "{{detail.pid}}"}}],
        ),
        headers=admin_headers,
    )
    failed = client.post(
        f"{PLAYBOOKS}/only-fails/run", json={"host_id": HOST}, headers=admin_headers
    )
    assert failed.status_code == 200
    assert failed.json()["run"]["status"] == "failed"
    assert failed.json()["actions"] == []

    missing_agent = client.post(
        f"{PLAYBOOKS}/safe-actions/run", json={"host_id": "PC-GHOST"}, headers=admin_headers
    )
    assert missing_agent.status_code == 400
    assert (
        client.post(
            f"{PLAYBOOKS}/safe-actions/run",
            json={"host_id": HOST, "alert_id": "ALT-NOPE"},
            headers=admin_headers,
        ).status_code
        == 404
    )
    unknown_pb = client.post(f"{PLAYBOOKS}/nope/run", json={"host_id": HOST}, headers=admin_headers)
    assert unknown_pb.status_code == 404


def test_alert_triggered_playbook_runs_actions_with_templates(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    _setup_agent(client, agent_headers)
    rule = {
        "id": "critical-susp-proc",
        "name": "Critical suspicious process",
        "event_type": "process.suspicious",
        "category": "SUSPICIOUS_PROC",
        "severity": "critical",
        "priority": 100,
        "cooldown_sec": 0,
        "conditions": [{"field": "risk_score", "operator": "gte", "value": 8}],
    }
    assert client.post(RULES, json=rule, headers=admin_headers).status_code == 201
    enabled = client.patch(
        f"{PLAYBOOKS}/quarantine-suspicious-process", json={"enabled": True}, headers=admin_headers
    )
    assert enabled.status_code == 200

    resp = send_events(
        client,
        agent_headers,
        HOST,
        [
            {
                "type": "process.suspicious",
                "payload": {
                    "pid": 4321,
                    "name": "powershell.exe",
                    "username": "CORP\\ali",
                    "risk_score": 9,
                },
            }
        ],
    )
    assert resp.status_code == 200, resp.text
    created = resp.json()["alerts_created"]
    assert any(item["severity"] == "critical" for item in created)
    critical_alert = next(item for item in created if item["severity"] == "critical")

    actions_resp = client.get("/api/v1/actions", headers=admin_headers).json()
    assert actions_resp["total"] == 2
    kinds = {item["kind"]: item for item in actions_resp["items"]}
    assert set(kinds) == {"kill_process", "network_isolate"}
    kill = kinds["kill_process"]
    assert kill["params"] == {"pid": 4321}
    assert kill["source"] == "playbook"
    assert kill["playbook_id"] == "quarantine-suspicious-process"
    assert kill["alert_id"] == critical_alert["id"]
    assert kill["status"] == "pending"
    assert kill["confirmed_by"] == "playbook:auto_approve"

    runs = client.get(f"{PLAYBOOKS}/runs", headers=admin_headers).json()
    assert runs["total"] == 1
    run = runs["items"][0]
    assert run["trigger"] == "alert" and run["status"] == "completed"
    assert run["host_id"] == HOST and run["alert_id"] == critical_alert["id"]
    assert run["steps"][0]["status"] == "queued"
    filtered = client.get(
        PLAYBOOKS + "/runs", params={"status": "completed", "host_id": HOST}, headers=admin_headers
    ).json()
    assert filtered["total"] == 1
    assert (
        client.get(
            PLAYBOOKS + "/runs", params={"alert_id": "ALT-NOPE"}, headers=admin_headers
        ).json()["total"]
        == 0
    )
    assert (
        client.get(PLAYBOOKS + "/runs", params={"status": "failed"}, headers=admin_headers).json()[
            "total"
        ]
        == 0
    )

    # disabling the playbook stops automatic execution
    client.patch(
        f"{PLAYBOOKS}/quarantine-suspicious-process",
        json={"enabled": False},
        headers=admin_headers,
    )
    send_events(
        client,
        agent_headers,
        HOST,
        [
            {
                "type": "process.suspicious",
                "payload": {"pid": 5555, "name": "cmd.exe", "risk_score": 9},
            }
        ],
    )
    assert client.get(f"{PLAYBOOKS}/runs", headers=admin_headers).json()["total"] == 1
    assert client.get("/api/v1/actions", headers=admin_headers).json()["total"] == 2
    with SessionLocal() as db:
        audit_actions = list(db.scalars(select(AuditLog.action)))
    assert audit_actions.count("playbook.run") == 1


def test_manual_run_without_alert_uses_static_params_and_playbook_disabled(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    _setup_agent(client, agent_headers)
    alert = _create_alert(client, agent_headers)
    register_agent(client, agent_headers, "PC-PB-02")
    mismatch = client.post(
        f"{PLAYBOOKS}/auto-isolate-critical/run",
        json={"host_id": "PC-PB-02", "alert_id": alert["id"]},
        headers=admin_headers,
    )
    assert mismatch.status_code == 400
    # disabled playbooks can still be run manually by an admin (explicit action)
    run = client.post(
        f"{PLAYBOOKS}/auto-isolate-critical/run",
        json={"host_id": HOST},
        headers=admin_headers,
    )
    assert run.status_code == 200, run.text
    body = run.json()
    assert body["run"]["status"] == "completed"
    assert body["run"]["alert_id"] is None
    assert body["actions"][0]["kind"] == "network_isolate"
    assert body["actions"][0]["host_id"] == HOST
    assert body["actions"][0]["alert_id"] is None
    assert body["actions"][0]["status"] == "pending"


def test_matching_playbooks_respect_feature_flags(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str], settings
):
    _setup_agent(client, agent_headers)
    _create_alert(client, agent_headers)
    created = client.post(
        PLAYBOOKS,
        json=playbook_payload(
            id="match-any",
            auto_approve=True,
            trigger={"categories": ["SUSPICIOUS_PROC"]},
            actions=[{"kind": "network_restore"}],
        ),
        headers=admin_headers,
    )
    assert created.status_code == 201
    with SessionLocal() as db:
        alert = db.scalar(select(Alert).order_by(Alert.ts.desc()))
        for flag in ("playbook_enabled", "response_enabled"):
            disabled = settings.model_copy(update={flag: False})
            assert playbook_service.run_matching_playbooks(db, alert=alert, settings=disabled) == []
        enabled = settings.model_copy(update={"playbook_enabled": True, "response_enabled": True})
        runs = playbook_service.run_matching_playbooks(db, alert=alert, settings=enabled)
        db.commit()
        # the builtin quarantine playbook only matches high/critical, not this medium alert
        assert [run.playbook_id for run in runs] == ["match-any"]
        assert runs[0].trigger == "alert"
        assert runs[0].actions_created == 1


def test_service_helpers(settings):
    with SessionLocal() as db:
        assert playbook_service.seed_default_playbooks(db) == 2
        db.commit()
        assert playbook_service.seed_default_playbooks(db) == 0
        ids = playbook_service.default_playbook_ids()
        assert ids == {"auto-isolate-critical", "quarantine-suspicious-process"}
        rows = playbook_service.list_playbook_rows(db)
        assert len(rows) == 2
        definition = playbook_service.row_to_definition(rows[0])
        assert definition.id == rows[0].id
        assert playbook_service.action_snapshots([]) == []
        assert playbook_service.run_matching_playbooks  # callable
        runs, total = playbook_service.list_run_rows(db, playbook_id="none")
        assert runs == [] and total == 0
        assert isinstance(db.scalar(select(PlaybookRun)), type(None))
