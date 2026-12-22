"""YARA rule management and scanning API tests (Phase 5)."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_password
from app.core.utils import utcnow
from app.db.base import Base
from app.db.session import engine
from app.main import app, seed_admin
from app.models.advanced import YaraRule
from app.models.response import AuditLog
from app.models.user import User
from app.services import yara_service
from app.services.tenant_service import seed_default_tenant
from tests.conftest import SessionLocal

YARA = "/api/v1/yara"
RULES = f"{YARA}/rules"
SCAN = f"{YARA}/scan"
PASSWORD = "yara-test-password"

SOURCE = 'rule Custom_Test { strings: $a = "evil-marker" condition: $a }'


def _make_user(username: str, role: str) -> dict[str, str]:
    with SessionLocal() as db:
        db.add(
            User(
                username=username,
                hashed_password=hash_password(PASSWORD),
                role=role,
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()


def _login(client: TestClient, username: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _create_user_and_login(client: TestClient, username: str, role: str) -> dict[str, str]:
    _make_user(username, role)
    return _login(client, username)


def _create_rule(client: TestClient, headers: dict[str, str], **overrides: object) -> dict:
    body: dict[str, object] = {
        "id": "custom-test-rule",
        "name": "Custom Test Rule",
        "description": "Matches a test marker",
        "source": SOURCE,
        "enabled": True,
        "severity": "high",
        "tags": ["custom", "test"],
    }
    body.update(overrides)
    resp = client.post(RULES, json=body, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_seeded_builtin_yara_rules_are_listed_and_filterable(
    client: TestClient, admin_headers: dict[str, str]
):
    resp = client.get(RULES, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total"] == 3
    ids = [item["id"] for item in body["items"]]
    assert ids == ["mimikatz-credential-dump", "powershell-encoded", "ransomware-note"]
    by_id = {item["id"]: item for item in body["items"]}
    assert all(item["is_builtin"] for item in body["items"])
    powershell = by_id["powershell-encoded"]
    assert powershell["name"] == "Suspicious PowerShell"
    assert powershell["severity"] == "high"
    assert powershell["enabled"] is True
    assert powershell["tags"] == ["powershell", "execution"]
    assert powershell["rule_names"] == ["Suspicious_PowerShell_Execution"]
    assert by_id["mimikatz-credential-dump"]["severity"] == "critical"
    assert by_id["mimikatz-credential-dump"]["rule_names"] == ["Mimikatz_Credential_Dumping"]
    assert by_id["ransomware-note"]["rule_names"] == ["Ransomware_Note"]

    critical = client.get(RULES, params={"severity": "critical"}, headers=admin_headers)
    assert critical.status_code == 200
    assert [item["id"] for item in critical.json()["items"]] == ["mimikatz-credential-dump"]

    disabled = client.get(RULES, params={"enabled": "false"}, headers=admin_headers)
    assert disabled.status_code == 200
    assert disabled.json() == {"items": [], "total": 0}
    enabled = client.get(RULES, params={"enabled": "true"}, headers=admin_headers)
    assert enabled.json()["total"] == 3

    one = client.get(f"{RULES}/powershell-encoded", headers=admin_headers)
    assert one.status_code == 200
    assert one.json()["id"] == "powershell-encoded"
    missing = client.get(f"{RULES}/does-not-exist", headers=admin_headers)
    assert missing.status_code == 404
    assert missing.json()["detail"] == "قاعده YARA یافت نشد"


def test_rule_crud_create_put_patch_delete_and_audit(
    client: TestClient, admin_headers: dict[str, str]
):
    created = _create_rule(client, admin_headers)
    assert created["id"] == "custom-test-rule"
    assert created["name"] == "Custom Test Rule"
    assert created["description"] == "Matches a test marker"
    assert created["enabled"] is True
    assert created["severity"] == "high"
    assert created["tags"] == ["custom", "test"]
    assert created["is_builtin"] is False
    assert created["rule_names"] == ["Custom_Test"]

    duplicate = client.post(
        RULES,
        json={
            "id": "custom-test-rule",
            "name": "Duplicate",
            "source": SOURCE,
            "severity": "low",
        },
        headers=admin_headers,
    )
    assert duplicate.status_code == 409
    assert "custom-test-rule" in duplicate.json()["detail"]

    bad_source = client.post(
        RULES,
        json={"id": "broken-rule", "name": "Broken", "source": "not a yara rule"},
        headers=admin_headers,
    )
    assert bad_source.status_code == 422
    assert "سورس YARA نامعتبر است" in bad_source.json()["detail"]

    mismatch = client.put(
        f"{RULES}/custom-test-rule",
        json={
            "id": "other-rule",
            "name": "Mismatch",
            "source": SOURCE,
            "severity": "low",
        },
        headers=admin_headers,
    )
    assert mismatch.status_code == 422

    new_source = 'rule Replaced_Test { strings: $x = "replacement" condition: $x }'
    replaced = client.put(
        f"{RULES}/custom-test-rule",
        json={
            "id": "custom-test-rule",
            "name": "Replaced Rule",
            "description": "Replaced entirely",
            "source": new_source,
            "enabled": False,
            "severity": "critical",
            "tags": ["replaced"],
        },
        headers=admin_headers,
    )
    assert replaced.status_code == 200, replaced.text
    replaced_body = replaced.json()
    assert replaced_body["name"] == "Replaced Rule"
    assert replaced_body["source"] == new_source
    assert replaced_body["enabled"] is False
    assert replaced_body["severity"] == "critical"
    assert replaced_body["tags"] == ["replaced"]
    assert replaced_body["rule_names"] == ["Replaced_Test"]
    assert replaced_body["is_builtin"] is False

    missing_put = client.put(
        f"{RULES}/no-such-rule",
        json={"id": "no-such-rule", "name": "Missing", "source": SOURCE},
        headers=admin_headers,
    )
    assert missing_put.status_code == 404

    bad_put = client.put(
        f"{RULES}/custom-test-rule",
        json={"id": "custom-test-rule", "name": "Bad", "source": "rule Broken {"},
        headers=admin_headers,
    )
    assert bad_put.status_code == 422

    patched = client.patch(
        f"{RULES}/custom-test-rule",
        json={
            "name": "Patched Rule",
            "source": SOURCE,
            "enabled": True,
            "severity": "medium",
            "tags": ["patched", "custom"],
        },
        headers=admin_headers,
    )
    assert patched.status_code == 200, patched.text
    patched_body = patched.json()
    assert patched_body["name"] == "Patched Rule"
    assert patched_body["description"] == "Replaced entirely"
    assert patched_body["enabled"] is True
    assert patched_body["severity"] == "medium"
    assert patched_body["tags"] == ["patched", "custom"]
    assert patched_body["rule_names"] == ["Custom_Test"]

    bad_patch = client.patch(
        f"{RULES}/custom-test-rule", json={"source": "still not a rule"}, headers=admin_headers
    )
    assert bad_patch.status_code == 422
    missing_patch = client.patch(f"{RULES}/missing-rule", json={"name": "X"}, headers=admin_headers)
    assert missing_patch.status_code == 404

    disabled = client.patch(
        f"{RULES}/custom-test-rule", json={"enabled": False}, headers=admin_headers
    )
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False
    filtered = client.get(RULES, params={"enabled": "false"}, headers=admin_headers).json()
    assert [item["id"] for item in filtered["items"]] == ["custom-test-rule"]

    deleted = client.delete(f"{RULES}/custom-test-rule", headers=admin_headers)
    assert deleted.status_code == 204
    assert deleted.content == b""
    assert client.get(f"{RULES}/custom-test-rule", headers=admin_headers).status_code == 404
    missing_delete = client.delete(f"{RULES}/custom-test-rule", headers=admin_headers)
    assert missing_delete.status_code == 404

    with SessionLocal() as db:
        audit = list(db.scalars(select(AuditLog).order_by(AuditLog.id)))
    actions = [row.action for row in audit]
    assert actions.count("yara.rule_create") == 1
    assert actions.count("yara.rule_update") == 3
    assert actions.count("yara.rule_delete") == 1
    create_row = next(row for row in audit if row.action == "yara.rule_create")
    assert create_row.actor == "admin"
    assert create_row.actor_role == "admin"
    assert create_row.resource_type == "yara_rule"
    assert create_row.resource_id == "custom-test-rule"
    assert create_row.detail == {"name": "Custom Test Rule", "severity": "high"}
    replace_rows = [row for row in audit if row.action == "yara.rule_update"]
    assert replace_rows[0].detail == {"mode": "replace", "name": "Replaced Rule"}
    assert replace_rows[1].detail == {
        "mode": "patch",
        "changed": ["enabled", "name", "severity", "source", "tags"],
    }
    assert replace_rows[2].detail == {"mode": "patch", "changed": ["enabled"]}
    delete_row = next(row for row in audit if row.action == "yara.rule_delete")
    assert delete_row.detail == {"name": "Patched Rule"}


def test_role_permissions_for_yara_endpoints(client: TestClient):
    analyst_headers = _create_user_and_login(client, "yara-analyst", "analyst")
    viewer_headers = _create_user_and_login(client, "yara-viewer", "viewer")

    # Analyst can read and scan but cannot modify rules.
    assert client.get(RULES, headers=analyst_headers).status_code == 200
    denied_create = client.post(
        RULES,
        json={"id": "analyst-rule", "name": "Denied", "source": SOURCE},
        headers=analyst_headers,
    )
    assert denied_create.status_code == 403
    assert "yara.write" in denied_create.json()["detail"]
    assert client.delete(f"{RULES}/powershell-encoded", headers=analyst_headers).status_code == 403

    # Viewer lacks yara.read and yara.scan entirely.
    viewer_read = client.get(RULES, headers=viewer_headers)
    assert viewer_read.status_code == 403
    assert "yara.read" in viewer_read.json()["detail"]
    denied_scan = client.post(
        SCAN, json={"content": "mimikatz", "encoding": "utf-8"}, headers=viewer_headers
    )
    assert denied_scan.status_code == 403
    assert "yara.scan" in denied_scan.json()["detail"]

    assert client.get(RULES).status_code == 401
    assert client.post(SCAN, json={"content": "x"}).status_code == 401
    assert client.post(RULES, json={"id": "anon", "name": "x", "source": SOURCE}).status_code == 401


def test_scan_text_base64_rule_filter_and_match_details(
    client: TestClient, analyst_headers: dict[str, str]
):
    content = "powershell.exe -EncodedCommand ABC Invoke-Expression calc"
    resp = client.post(SCAN, json={"content": content}, headers=analyst_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scanned_bytes"] == len(content.encode("utf-8"))
    assert body["rules_evaluated"] == 3
    assert body["matches_count"] == 1
    match = body["matched"][0]
    assert match["rule_id"] == "powershell-encoded"
    assert match["rule"] == "Suspicious_PowerShell_Execution"
    assert match["tags"] == ["execution", "powershell"]
    assert match["severity"] == "high"
    assert match["meta"] == {"author": "Sentinel", "severity": 8}
    assert match["matched_strings"] == ["$a", "$b"]

    raw = b"sekurlsa::logonpasswords"
    encoded = base64.b64encode(raw).decode("ascii")
    b64 = client.post(
        SCAN,
        json={"content": encoded, "encoding": "base64"},
        headers=analyst_headers,
    )
    assert b64.status_code == 200, b64.text
    b64_body = b64.json()
    assert b64_body["scanned_bytes"] == len(raw)
    assert [item["rule_id"] for item in b64_body["matched"]] == ["mimikatz-credential-dump"]
    assert b64_body["matched"][0]["severity"] == "critical"
    assert b64_body["matched"][0]["meta"] == {"author": "Sentinel"}

    ransom = client.post(
        SCAN,
        json={
            "content": "Your files have been encrypted. Send bitcoin to recover.",
            "rule_ids": ["ransomware-note"],
        },
        headers=analyst_headers,
    )
    assert ransom.status_code == 200, ransom.text
    ransom_body = ransom.json()
    assert ransom_body["rules_evaluated"] == 1
    assert [item["rule_id"] for item in ransom_body["matched"]] == ["ransomware-note"]
    assert ransom_body["matched"][0]["matched_strings"] == ["$a", "$b"]

    none = client.post(
        SCAN,
        json={"content": "nothing suspicious", "rule_ids": ["does-not-exist"]},
        headers=analyst_headers,
    )
    assert none.status_code == 200
    assert none.json()["rules_evaluated"] == 0
    assert none.json()["matches_count"] == 0
    assert none.json()["matched"] == []

    invalid_b64 = client.post(
        SCAN,
        json={"content": "%%%not-base64%%%", "encoding": "base64"},
        headers=analyst_headers,
    )
    assert invalid_b64.status_code == 422
    assert invalid_b64.json()["detail"] == "Invalid base64 content"

    bad_encoding = client.post(
        SCAN, json={"content": "abc", "encoding": "utf-16"}, headers=analyst_headers
    )
    assert bad_encoding.status_code == 422
    assert (
        client.post(SCAN, json={"content": "abc", "extra": 1}, headers=analyst_headers).status_code
        == 422
    )


def test_scan_skips_disabled_rules_and_handles_multiple_inner_rules(
    client: TestClient, admin_headers: dict[str, str]
):
    disabled = client.patch(
        f"{RULES}/powershell-encoded", json={"enabled": False}, headers=admin_headers
    )
    assert disabled.status_code == 200
    skipped = client.post(SCAN, json={"content": "Invoke-Expression"}, headers=admin_headers)
    assert skipped.status_code == 200
    assert skipped.json()["rules_evaluated"] == 2
    assert skipped.json()["matches_count"] == 0

    multi_source = (
        'rule First_Inner { strings: $a = "first-marker" condition: $a }\n'
        'rule Second_Inner : secondtag { strings: $b = "second-marker" condition: $b }'
    )
    created = _create_rule(
        client,
        admin_headers,
        id="multi-rule",
        name="Multi Rule",
        source=multi_source,
        severity="low",
        tags=["multi"],
    )
    assert created["rule_names"] == ["First_Inner", "Second_Inner"]
    scanned = client.post(
        SCAN,
        json={
            "content": "first-marker and second-marker",
            "rule_ids": ["multi-rule"],
        },
        headers=admin_headers,
    )
    assert scanned.status_code == 200
    body = scanned.json()
    assert body["rules_evaluated"] == 2
    assert body["matches_count"] == 2
    assert [(item["rule_id"], item["rule"]) for item in body["matched"]] == [
        ("multi-rule", "First_Inner"),
        ("multi-rule", "Second_Inner"),
    ]
    assert body["matched"][0]["tags"] == ["multi"]
    assert body["matched"][1]["tags"] == ["multi", "secondtag"]


def test_scan_respects_byte_limit_via_settings_override(
    client: TestClient, admin_headers: dict[str, str]
):
    base = get_settings()
    app.dependency_overrides[get_settings] = lambda: base.model_copy(
        update={"yara_max_scan_bytes": 10}
    )
    try:
        too_big = client.post(SCAN, json={"content": "0123456789ABC"}, headers=admin_headers)
        assert too_big.status_code == 413
        assert "10 bytes" in too_big.json()["detail"]
        exact = client.post(SCAN, json={"content": "mimikatz"}, headers=admin_headers)
        assert exact.status_code == 200
        assert exact.json()["matches_count"] == 1
    finally:
        app.dependency_overrides.clear()


def test_yara_service_edge_cases_and_seed_idempotency():
    with SessionLocal() as db:
        assert yara_service.seed_default_yara_rules(db) == 3
        assert yara_service.seed_default_yara_rules(db) == 0
        with pytest.raises(yara_service.YaraDecodeError, match="No rule definitions found"):
            yara_service.compile_source("still invalid")
        assert yara_service.compiled_rule_names("invalid") == []
        assert yara_service.compiled_rule_names(SOURCE) == ["Custom_Test"]

        disabled = get_settings().model_copy(update={"yara_enabled": False})
        with pytest.raises(yara_service.YaraDecodeError, match="disabled"):
            yara_service.scan_content(
                db, content="mimikatz", encoding="utf-8", rule_ids=None, settings=disabled
            )

        limited = get_settings().model_copy(update={"yara_max_rules": 1})
        result = yara_service.scan_content(
            db, content="mimikatz", encoding="utf-8", rule_ids=None, settings=limited
        )
        assert result.rules_evaluated == 1
        assert result.matches_count == 1
        row = db.get(YaraRule, "powershell-encoded")
        assert row is not None
        assert row.is_builtin is True


def test_yara_endpoints_require_seeded_schema_without_lifespan_reseed():
    # Guard that missing default rules are recreated by the seeder itself.
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    seed_default_tenant(get_settings())
    seed_admin(get_settings())
    with SessionLocal() as db:
        assert yara_service.seed_default_yara_rules(db) == 3
        assert yara_service.seed_default_yara_rules(db) == 0
        rows = list(db.scalars(select(YaraRule)))
        assert {row.id for row in rows} == {
            "powershell-encoded",
            "mimikatz-credential-dump",
            "ransomware-note",
        }
