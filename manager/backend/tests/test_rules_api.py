"""API tests for /api/v1/rules CRUD, YAML/JSON import/export and hot reload."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from tests.conftest import register_agent, send_events

RULES = "/api/v1/rules"


def custom_rule_payload(**overrides) -> dict:
    payload = {
        "id": "custom-test-rule",
        "name": "قانون تستی",
        "description": "تشخیص رویداد تستی",
        "event_type": "test.ping",
        "category": "TEST_PING",
        "severity": "low",
        "priority": 5,
        "cooldown_sec": 0,
        "conditions": [{"field": "value", "operator": "gt", "value": 10}],
    }
    payload.update(overrides)
    return payload


def test_rule_mutations_require_admin(
    client: TestClient,
    admin_headers: dict[str, str],
    analyst_headers: dict[str, str],
):
    denied = client.post(RULES, json=custom_rule_payload(), headers=analyst_headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "این عملیات فقط برای مدیران مجاز است"
    assert client.post(RULES, json=custom_rule_payload(), headers=admin_headers).status_code == 201

    # analysts keep read access
    assert client.get(RULES, headers=analyst_headers).status_code == 200
    assert client.get(f"{RULES}/custom-test-rule", headers=analyst_headers).status_code == 200
    assert client.get(f"{RULES}/export", headers=analyst_headers).status_code == 200

    # every other mutation is admin-only too
    assert (
        client.put(
            f"{RULES}/custom-test-rule",
            json=custom_rule_payload(priority=9),
            headers=analyst_headers,
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"{RULES}/custom-test-rule", json={"enabled": False}, headers=analyst_headers
        ).status_code
        == 403
    )
    assert client.delete(f"{RULES}/custom-test-rule", headers=analyst_headers).status_code == 403
    assert (
        client.post(
            f"{RULES}/import",
            json={"content": json.dumps({"rules": [custom_rule_payload(id="other-rule")]})},
            headers=analyst_headers,
        ).status_code
        == 403
    )
    assert client.post(f"{RULES}/reset", headers=analyst_headers).status_code == 403

    # the denied attempts did not change anything or write audit rows
    rule = client.get(f"{RULES}/custom-test-rule", headers=admin_headers).json()
    assert rule["priority"] == 5 and rule["enabled"] is True


def test_rules_require_user_auth(client: TestClient, agent_headers: dict[str, str]):
    assert client.get(RULES).status_code == 401
    assert client.post(RULES, json=custom_rule_payload(), headers=agent_headers).status_code == 401
    assert client.get(f"{RULES}/port-scan").status_code == 401
    assert client.delete(f"{RULES}/port-scan").status_code == 401


def test_default_rules_are_seeded_and_listed(client: TestClient, admin_headers: dict[str, str]):
    client.get("/health")
    resp = client.get(RULES, headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == len(data["items"]) == 10
    ids = [item["id"] for item in data["items"]]
    assert ids[0] in {
        "sensitive-file-change",
        "honeypot-touch",
        "panel-access-attempt",
        "dlp-violation",
    }
    assert "port-scan" in ids
    assert all(item["is_builtin"] for item in data["items"])
    port_scan = next(item for item in data["items"] if item["id"] == "port-scan")
    assert port_scan["kind"] == "threshold"
    assert port_scan["definition"]["aggregate"] == "distinct"

    filtered = client.get(RULES, params={"event_type": "fim.event"}, headers=admin_headers).json()
    assert {item["id"] for item in filtered["items"]} == {
        "sensitive-file-change",
        "file-integrity-change",
    }
    enabled = client.get(RULES, params={"enabled": "false"}, headers=admin_headers).json()
    assert enabled["total"] == 0
    crit = client.get(RULES, params={"severity": "critical"}, headers=admin_headers).json()
    assert all(item["severity"] == "critical" for item in crit["items"])


def test_create_get_update_delete_rule(client: TestClient, admin_headers: dict[str, str]):
    created = client.post(RULES, json=custom_rule_payload(), headers=admin_headers)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["id"] == "custom-test-rule"
    assert body["is_builtin"] is False
    assert body["conditions"][0]["value"] == 10

    duplicate = client.post(RULES, json=custom_rule_payload(), headers=admin_headers)
    assert duplicate.status_code == 409

    fetched = client.get(f"{RULES}/custom-test-rule", headers=admin_headers)
    assert fetched.status_code == 200
    assert fetched.json()["name"] == "قانون تستی"

    replaced_payload = custom_rule_payload(
        name="نسخه دوم",
        severity="critical",
        conditions=[{"field": "value", "operator": "gte", "value": 50}],
    )
    replaced = client.put(f"{RULES}/custom-test-rule", json=replaced_payload, headers=admin_headers)
    assert replaced.status_code == 200
    assert replaced.json()["severity"] == "critical"
    assert replaced.json()["name"] == "نسخه دوم"

    mismatch = client.put(
        f"{RULES}/custom-test-rule",
        json=custom_rule_payload(id="other-id"),
        headers=admin_headers,
    )
    assert mismatch.status_code == 422

    deleted = client.delete(f"{RULES}/custom-test-rule", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.get(f"{RULES}/custom-test-rule", headers=admin_headers).status_code == 404
    assert client.delete(f"{RULES}/custom-test-rule", headers=admin_headers).status_code == 404


def test_create_validation_errors(client: TestClient, admin_headers: dict[str, str]):
    for bad in (
        custom_rule_payload(id="X"),
        custom_rule_payload(severity="urgent"),
        custom_rule_payload(category="bad"),
        custom_rule_payload(event_type="nodot"),
        custom_rule_payload(conditions=[{"field": "x", "operator": "regex", "value": "("}]),
    ):
        resp = client.post(RULES, json=bad, headers=admin_headers)
        assert resp.status_code == 422, (bad, resp.text)


def test_put_and_patch_missing_rule_return_404(client: TestClient, admin_headers: dict[str, str]):
    assert (
        client.put(
            f"{RULES}/nope", json=custom_rule_payload(id="nope"), headers=admin_headers
        ).status_code
        == 404
    )
    assert (
        client.patch(f"{RULES}/nope", json={"enabled": False}, headers=admin_headers).status_code
        == 404
    )


def test_patch_toggle_and_validation(client: TestClient, admin_headers: dict[str, str]):
    patched = client.patch(
        f"{RULES}/suspicious-process",
        json={"enabled": False, "priority": 77, "description": "غیرفعال"},
        headers=admin_headers,
    )
    assert patched.status_code == 200, patched.text
    data = patched.json()
    assert data["enabled"] is False
    assert data["priority"] == 77
    assert data["description"] == "غیرفعال"
    # Threshold/condition fields preserved across partial updates.
    assert data["definition"]["event_type"] == "process.suspicious"

    invalid = client.patch(
        f"{RULES}/suspicious-process",
        json={"conditions": [{"field": "x", "operator": "gt", "value": "nope"}]},
        headers=admin_headers,
    )
    assert invalid.status_code == 422

    extra = client.patch(
        f"{RULES}/suspicious-process", json={"event_type": "x.y"}, headers=admin_headers
    )
    assert extra.status_code == 422


def test_rule_changes_hot_reload_alert_engine(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    register_agent(client, agent_headers, "PC-RULES-1")
    # Unknown event type -> no alert.
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 20}}]
    )
    assert resp.status_code == 200
    assert resp.json()["alerts_created"] == []

    assert client.post(RULES, json=custom_rule_payload(), headers=admin_headers).status_code == 201
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 20}}]
    )
    assert resp.status_code == 200
    created = resp.json()["alerts_created"]
    assert len(created) == 1
    assert created[0]["category"] == "TEST_PING"
    assert created[0]["severity"] == "low"

    # Condition not satisfied -> no new alert.
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 5}}]
    )
    assert resp.json()["alerts_created"] == []

    # Disabling the rule stops detection immediately.
    assert (
        client.patch(
            f"{RULES}/custom-test-rule", json={"enabled": False}, headers=admin_headers
        ).status_code
        == 200
    )
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 99}}]
    )
    assert resp.json()["alerts_created"] == []

    # Re-enabling restores it; deleting removes it for good.
    client.patch(f"{RULES}/custom-test-rule", json={"enabled": True}, headers=admin_headers)
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 99}}]
    )
    assert len(resp.json()["alerts_created"]) == 1
    client.delete(f"{RULES}/custom-test-rule", headers=admin_headers)
    resp = send_events(
        client, agent_headers, "PC-RULES-1", [{"type": "test.ping", "payload": {"value": 99}}]
    )
    assert resp.json()["alerts_created"] == []


def test_export_rules_yaml_and_json(client: TestClient, admin_headers: dict[str, str]):
    yaml_resp = client.get(f"{RULES}/export", headers=admin_headers)
    assert yaml_resp.status_code == 200
    assert yaml_resp.json()["format"] == "yaml"
    assert "rules:" in yaml_resp.json()["content"]
    assert "port-scan" in yaml_resp.json()["content"]

    json_resp = client.get(f"{RULES}/export", params={"format": "json"}, headers=admin_headers)
    assert json_resp.status_code == 200
    parsed = json.loads(json_resp.json()["content"])
    assert parsed["version"] == 1
    assert len(parsed["rules"]) == 10
    assert (
        client.get(f"{RULES}/export", params={"format": "xml"}, headers=admin_headers).status_code
        == 422
    )


def test_import_rules_upsert_replace_and_errors(client: TestClient, admin_headers: dict[str, str]):
    yaml_doc = """
rules:
  - id: imported-rule
    name: Imported
    event_type: imported.event
    category: IMPORTED_EVENT
    severity: medium
    conditions:
      - field: path
        operator: startswith
        value: /etc
"""
    resp = client.post(
        f"{RULES}/import", json={"content": yaml_doc, "format": "yaml"}, headers=admin_headers
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["imported"] == 1
    assert "imported-rule" in {rule["id"] for rule in data["rules"]}
    assert len(data["rules"]) == 11

    # Upsert updates existing rule without replacing others.
    updated_doc = json.dumps(
        {
            "rules": [
                {
                    "id": "imported-rule",
                    "name": "Updated",
                    "event_type": "imported.event",
                    "category": "IMPORTED_EVENT",
                    "severity": "high",
                }
            ]
        }
    )
    resp = client.post(
        f"{RULES}/import", json={"content": updated_doc, "format": "json"}, headers=admin_headers
    )
    assert resp.status_code == 200
    rules = {rule["id"]: rule for rule in resp.json()["rules"]}
    assert len(rules) == 11
    assert rules["imported-rule"]["name"] == "Updated"
    assert rules["imported-rule"]["severity"] == "high"

    # Replace wipes everything else.
    replace_doc = (
        '{"rules": [{"id": "only-rule", "name": "Only", "event_type": "only.event", '
        '"category": "ONLY_CAT", "severity": "warning"}]}'
    )
    resp = client.post(
        f"{RULES}/import",
        json={"content": replace_doc, "format": "auto", "replace": True},
        headers=admin_headers,
    )
    assert resp.status_code == 200
    assert [rule["id"] for rule in resp.json()["rules"]] == ["only-rule"]

    for bad in (
        {"content": "   ", "format": "auto"},
        {"content": "rules: [broken", "format": "yaml"},
        {"content": "rules: []", "format": "xml"},
        {"content": '{"rules": [{"id": "x"}]}', "format": "json"},
    ):
        resp = client.post(f"{RULES}/import", json=bad, headers=admin_headers)
        assert resp.status_code == 422, (bad, resp.text)


def test_reset_restores_defaults(client: TestClient, admin_headers: dict[str, str]):
    client.post(RULES, json=custom_rule_payload(), headers=admin_headers)
    client.patch(f"{RULES}/port-scan", json={"enabled": False}, headers=admin_headers)
    resp = client.post(f"{RULES}/reset", headers=admin_headers)
    assert resp.status_code == 200
    rules = resp.json()["rules"]
    assert len(rules) == 10
    assert all(rule["is_builtin"] for rule in rules)
    assert all(rule["enabled"] for rule in rules)
    assert "custom-test-rule" not in {rule["id"] for rule in rules}
