"""RBAC, user management and multi-tenant isolation tests (Phase 5)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.rbac import (
    PERMISSIONS,
    ROLE_PERMISSIONS,
    ROLES,
    has_permission,
    normalize_role,
    permission_matrix,
    permissions_for_role,
)
from app.core.security import hash_password
from app.core.utils import utcnow
from app.models.agent import Agent
from app.models.response import AuditLog
from app.models.tenant import Tenant
from app.models.user import User
from tests.conftest import (
    SessionLocal,
    register_agent,
    send_events,
)

RBAC = "/api/v1/rbac"
TENANTS = "/api/v1/tenants"
PASSWORD = "strong-pass-123"


def _make_user(
    username: str,
    role: str = "analyst",
    tenant_id: str = "default",
    *,
    password: str = PASSWORD,
    is_active: bool = True,
) -> None:
    with SessionLocal() as db:
        db.add(
            User(
                username=username,
                hashed_password=hash_password(password),
                role=role,
                tenant_id=tenant_id,
                is_active=is_active,
                created_at=utcnow(),
            )
        )
        db.commit()


def _login(client: TestClient, username: str, password: str = PASSWORD) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_rbac_matrix_helpers_cover_all_roles():
    assert ROLES == ("admin", "analyst", "auditor", "viewer")
    admin_perms = permissions_for_role("admin")
    assert admin_perms == frozenset(PERMISSIONS)
    assert has_permission("admin", "rbac.manage")
    assert has_permission("analyst", "yara.scan")
    assert not has_permission("analyst", "yara.write")
    assert not has_permission("analyst", "threat_intel.manage")
    assert has_permission("auditor", "audit.read")
    assert has_permission("auditor", "compliance.generate")
    assert has_permission("auditor", "rbac.read")
    assert not has_permission("viewer", "compliance.read")
    assert has_permission("viewer", "alerts.read")
    assert permissions_for_role("ADMIN") == ROLE_PERMISSIONS["admin"]
    assert normalize_role("  Analyst ") == "analyst"
    assert normalize_role("superuser") == "viewer"
    assert normalize_role(None) == "viewer"
    assert permissions_for_role(None) == ROLE_PERMISSIONS["viewer"]
    matrix = permission_matrix()
    assert set(matrix) == set(ROLES)
    assert matrix["analyst"] == sorted(ROLE_PERMISSIONS["analyst"])
    assert "rbac.manage" in matrix["admin"]


def test_roles_and_permission_matrix_endpoints(client: TestClient, admin_headers: dict[str, str]):
    _make_user("rbac-auditor", "auditor")
    auditor_headers = _login(client, "rbac-auditor")
    _make_user("rbac-analyst", "analyst")
    analyst_headers = _login(client, "rbac-analyst")
    _make_user("rbac-viewer", "viewer")
    viewer_headers = _login(client, "rbac-viewer")

    assert client.get(f"{RBAC}/roles").status_code == 401
    for headers in (admin_headers, auditor_headers):
        resp = client.get(f"{RBAC}/roles", headers=headers)
        assert resp.status_code == 200, resp.text
        roles = {item["role"]: item for item in resp.json()}
        assert set(roles) == set(ROLES)
        assert roles["admin"]["permissions"] == sorted(PERMISSIONS)
        assert roles["admin"]["description"]
        assert "yara.scan" in roles["analyst"]["permissions"]
        assert "rbac.manage" not in roles["auditor"]["permissions"]
        matrix = client.get(f"{RBAC}/permissions", headers=headers)
        assert matrix.status_code == 200, matrix.text
        body = matrix.json()
        assert body["permissions"] == list(PERMISSIONS)
        assert body["current_role"] == (
            "admin" if "admin" in str(headers) or headers is admin_headers else "auditor"
        )
        assert len(body["roles"]) == 4

    for headers in (analyst_headers, viewer_headers):
        denied = client.get(f"{RBAC}/roles", headers=headers)
        assert denied.status_code == 403
        assert "rbac.read" in denied.json()["detail"]
        assert client.get(f"{RBAC}/permissions", headers=headers).status_code == 403

    admin_matrix = client.get(f"{RBAC}/permissions", headers=admin_headers).json()
    assert admin_matrix["current_role"] == "admin"
    assert admin_matrix["current_permissions"] == sorted(PERMISSIONS)
    auditor_matrix = client.get(f"{RBAC}/permissions", headers=auditor_headers).json()
    assert auditor_matrix["current_role"] == "auditor"
    assert "audit.read" in auditor_matrix["current_permissions"]


def test_user_management_crud_guards_and_audit(client: TestClient, admin_headers: dict[str, str]):
    resp = client.post(
        f"{RBAC}/users",
        json={
            "username": "auditor1",
            "password": PASSWORD,
            "role": "auditor",
            "tenant_id": "default",
        },
        headers=admin_headers,
    )
    assert resp.status_code == 201, resp.text
    created = resp.json()
    assert created["username"] == "auditor1"
    assert created["role"] == "auditor"
    assert created["tenant_id"] == "default"
    assert created["is_active"] is True

    duplicate = client.post(
        f"{RBAC}/users",
        json={"username": "auditor1", "password": PASSWORD, "role": "viewer"},
        headers=admin_headers,
    )
    assert duplicate.status_code == 409
    assert "auditor1" in duplicate.json()["detail"]

    missing_tenant = client.post(
        f"{RBAC}/users",
        json={
            "username": "ghost-user",
            "password": PASSWORD,
            "role": "viewer",
            "tenant_id": "no-such-tenant",
        },
        headers=admin_headers,
    )
    assert missing_tenant.status_code == 404

    tenant_resp = client.post(
        TENANTS,
        json={"id": "tenant-b", "name": "Tenant B"},
        headers=admin_headers,
    )
    assert tenant_resp.status_code == 201, tenant_resp.text
    second = client.post(
        f"{RBAC}/users",
        json={
            "username": "tenantb-user",
            "password": PASSWORD,
            "role": "analyst",
            "tenant_id": "tenant-b",
        },
        headers=admin_headers,
    )
    assert second.status_code == 201, second.text
    second_id = second.json()["id"]

    listed = client.get(f"{RBAC}/users", headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 3
    filtered_role = client.get(
        f"{RBAC}/users", params={"role": "auditor"}, headers=admin_headers
    ).json()
    assert [item["username"] for item in filtered_role["items"]] == ["auditor1"]
    filtered_tenant = client.get(
        f"{RBAC}/users", params={"tenant_id": "tenant-b"}, headers=admin_headers
    ).json()
    assert [item["username"] for item in filtered_tenant["items"]] == ["tenantb-user"]

    # Patching role, password and activation state.
    patched = client.patch(
        f"{RBAC}/users/{created['id']}",
        json={"role": "analyst", "password": "new-password-456", "is_active": False},
        headers=admin_headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["role"] == "analyst"
    assert patched.json()["is_active"] is False
    assert (
        client.post(
            "/api/v1/auth/login", json={"username": "auditor1", "password": PASSWORD}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": "auditor1", "password": "new-password-456"},
        ).status_code
        == 401
    )

    reactivated = client.patch(
        f"{RBAC}/users/{created['id']}",
        json={"is_active": True, "tenant_id": "tenant-b"},
        headers=admin_headers,
    )
    assert reactivated.status_code == 200
    assert reactivated.json()["tenant_id"] == "tenant-b"
    _login(client, "auditor1", "new-password-456")

    assert (
        client.patch(
            f"{RBAC}/users/99999", json={"role": "viewer"}, headers=admin_headers
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"{RBAC}/users/{second_id}", json={"tenant_id": "missing"}, headers=admin_headers
        ).status_code
        == 404
    )

    # Administrators cannot demote, deactivate or move themselves.
    me = client.get("/api/v1/auth/me", headers=admin_headers).json()
    for body in (
        {"role": "viewer"},
        {"is_active": False},
        {"tenant_id": "tenant-b"},
    ):
        guard = client.patch(f"{RBAC}/users/{me['id']}", json=body, headers=admin_headers)
        assert guard.status_code == 409
    self_delete = client.delete(f"{RBAC}/users/{me['id']}", headers=admin_headers)
    assert self_delete.status_code == 409

    # Patching self with unchanged role/tenant is harmless.
    same = client.patch(
        f"{RBAC}/users/{me['id']}",
        json={"role": "admin", "tenant_id": "default", "is_active": True},
        headers=admin_headers,
    )
    assert same.status_code == 200

    # Non-admin users cannot mutate users or list other tenants.
    tenantb_headers = _login(client, "tenantb-user")
    denied_create = client.post(
        f"{RBAC}/users",
        json={"username": "nope", "password": PASSWORD, "role": "viewer"},
        headers=tenantb_headers,
    )
    assert denied_create.status_code == 403
    assert (
        client.patch(
            f"{RBAC}/users/{second_id}", json={"role": "viewer"}, headers=tenantb_headers
        ).status_code
        == 403
    )
    assert client.delete(f"{RBAC}/users/{second_id}", headers=tenantb_headers).status_code == 403

    _make_user("tenantb-auditor", "auditor", "tenant-b")
    auditor_headers = _login(client, "tenantb-auditor")
    auditor_users = client.get(f"{RBAC}/users", headers=auditor_headers).json()
    assert sorted(item["username"] for item in auditor_users["items"]) == [
        "auditor1",
        "tenantb-auditor",
        "tenantb-user",
    ]
    cross = client.get(f"{RBAC}/users", params={"tenant_id": "default"}, headers=auditor_headers)
    assert cross.status_code == 403

    # Deleting a user removes it and records audit entries.
    deleted = client.delete(f"{RBAC}/users/{created['id']}", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.delete(f"{RBAC}/users/{created['id']}", headers=admin_headers).status_code == 404

    with SessionLocal() as db:
        actions = list(
            db.scalars(
                select(AuditLog.action)
                .where(AuditLog.resource_type == "user")
                .order_by(AuditLog.id)
            )
        )
    assert "rbac.user_create" in actions
    assert "rbac.user_update" in actions
    assert "rbac.user_delete" in actions


def test_tenant_crud_and_guards(client: TestClient, admin_headers: dict[str, str]):
    listed = client.get(TENANTS, headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    default = listed.json()["items"][0]
    assert default["id"] == "default"
    assert default["users_count"] == 1
    assert default["agents_count"] == 0
    assert client.get(TENANTS).status_code == 401

    created = client.post(
        TENANTS,
        json={"id": "acme", "name": "Acme Corp", "description": "Acme workspace"},
        headers=admin_headers,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["id"] == "acme" and body["name"] == "Acme Corp"
    assert body["agents_count"] == 0 and body["users_count"] == 0
    assert (
        client.post(
            TENANTS, json={"id": "acme", "name": "Duplicate"}, headers=admin_headers
        ).status_code
        == 409
    )
    bad_id = client.post(TENANTS, json={"id": "A!", "name": "Bad"}, headers=admin_headers)
    assert bad_id.status_code == 422

    got = client.get(f"{TENANTS}/acme", headers=admin_headers)
    assert got.status_code == 200 and got.json()["id"] == "acme"
    assert client.get(f"{TENANTS}/missing", headers=admin_headers).status_code == 404
    assert (
        client.patch(f"{TENANTS}/missing", json={"name": "x"}, headers=admin_headers).status_code
        == 404
    )
    assert client.delete(f"{TENANTS}/missing", headers=admin_headers).status_code == 404

    patched = client.patch(
        f"{TENANTS}/acme",
        json={"name": "Acme Updated", "description": "Updated", "is_active": False},
        headers=admin_headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["name"] == "Acme Updated"
    assert patched.json()["is_active"] is False

    inactive_user = client.post(
        f"{RBAC}/users",
        json={
            "username": "acme-user",
            "password": PASSWORD,
            "role": "analyst",
            "tenant_id": "acme",
        },
        headers=admin_headers,
    )
    assert inactive_user.status_code == 404
    client.patch(f"{TENANTS}/acme", json={"is_active": True}, headers=admin_headers)

    # The default tenant can neither be deactivated nor deleted.
    deactivate_default = client.patch(
        f"{TENANTS}/default", json={"is_active": False}, headers=admin_headers
    )
    assert deactivate_default.status_code == 409
    delete_default = client.delete(f"{TENANTS}/default", headers=admin_headers)
    assert delete_default.status_code == 409
    renamed_default = client.patch(
        f"{TENANTS}/default", json={"name": "Renamed Default"}, headers=admin_headers
    )
    assert renamed_default.status_code == 200
    assert renamed_default.json()["name"] == "Renamed Default"

    # Non-empty tenant cannot be deleted.
    user = client.post(
        f"{RBAC}/users",
        json={
            "username": "acme-user",
            "password": PASSWORD,
            "role": "auditor",
            "tenant_id": "acme",
        },
        headers=admin_headers,
    )
    assert user.status_code == 201, user.text
    in_use = client.delete(f"{TENANTS}/acme", headers=admin_headers)
    assert in_use.status_code == 409
    summary = client.get(f"{TENANTS}/acme", headers=admin_headers).json()
    assert summary["users_count"] == 1

    # Non-admin users only see and read their own tenant.
    acme_headers = _login(client, "acme-user")
    scoped = client.get(TENANTS, headers=acme_headers)
    assert scoped.status_code == 200
    assert [item["id"] for item in scoped.json()["items"]] == ["acme"]
    assert scoped.json()["total"] == 1
    assert client.get(f"{TENANTS}/acme", headers=acme_headers).status_code == 200
    forbidden = client.get(f"{TENANTS}/default", headers=acme_headers)
    assert forbidden.status_code == 403
    assert (
        client.post(
            TENANTS, json={"id": "other", "name": "Other"}, headers=acme_headers
        ).status_code
        == 403
    )
    assert (
        client.patch(f"{TENANTS}/acme", json={"name": "x"}, headers=acme_headers).status_code == 403
    )
    assert client.delete(f"{TENANTS}/acme", headers=acme_headers).status_code == 403

    # Deleting the only user makes the tenant empty and deletable.
    assert (
        client.delete(f"{RBAC}/users/{user.json()['id']}", headers=admin_headers).status_code == 204
    )
    deleted = client.delete(f"{TENANTS}/acme", headers=admin_headers)
    assert deleted.status_code == 204
    assert client.get(f"{TENANTS}/acme", headers=admin_headers).status_code == 404

    with SessionLocal() as db:
        actions = list(
            db.scalars(
                select(AuditLog.action)
                .where(AuditLog.resource_type == "tenant")
                .order_by(AuditLog.id)
            )
        )
    assert "tenant.create" in actions
    assert "tenant.update" in actions
    assert "tenant.delete" in actions


def test_tenant_scoping_of_agents_events_alerts_and_stats(
    client: TestClient,
    admin_headers: dict[str, str],
    agent_headers: dict[str, str],
):
    created = client.post(
        TENANTS, json={"id": "tenant-b", "name": "Tenant B"}, headers=admin_headers
    )
    assert created.status_code == 201, created.text
    tenant_b_agent = {**agent_headers, "X-Tenant-ID": "tenant-b"}

    register_agent(client, agent_headers, "PC-A")
    register_agent(client, tenant_b_agent, "PC-B")

    # Heartbeats without a header land in the default tenant.
    with SessionLocal() as db:
        assert db.get(Agent, "PC-A").tenant_id == "default"  # type: ignore[union-attr]
        assert db.get(Agent, "PC-B").tenant_id == "tenant-b"  # type: ignore[union-attr]

    # An existing agent keeps its original tenant even if the header differs.
    register_agent(client, {**agent_headers, "X-Tenant-ID": "tenant-b"}, "PC-A")
    with SessionLocal() as db:
        assert db.get(Agent, "PC-A").tenant_id == "default"  # type: ignore[union-attr]

    unknown_tenant = {**agent_headers, "X-Tenant-ID": "ghost"}
    assert (
        client.post(
            "/api/v1/agents/heartbeat",
            json={"host_id": "PC-X"},
            headers=unknown_tenant,
        ).status_code
        == 404
    )

    for headers, host, value in (
        (agent_headers, "PC-A", 1),
        (tenant_b_agent, "PC-B", 2),
    ):
        resp = send_events(
            client,
            headers,
            host,
            [
                {"type": "honeypot.touch", "payload": {"port": 22, "value": value}},
                {"type": "test.ping", "payload": {"value": value}},
            ],
        )
        assert resp.status_code == 200, resp.text
        assert len(resp.json()["alerts_created"]) == 1

    agent_headers_b = {**admin_headers, "X-Tenant-ID": "tenant-b"}

    default_agents = client.get("/api/v1/agents", headers=admin_headers).json()
    assert [item["id"] for item in default_agents["items"]] == ["PC-A"]
    assert default_agents["total"] == 1
    b_agents = client.get("/api/v1/agents", headers=agent_headers_b).json()
    assert [item["id"] for item in b_agents["items"]] == ["PC-B"]
    query_override = client.get(
        "/api/v1/agents", params={"tenant_id": "tenant-b"}, headers=admin_headers
    ).json()
    assert [item["id"] for item in query_override["items"]] == ["PC-B"]

    assert client.get("/api/v1/agents/PC-B", headers=admin_headers).status_code == 404
    detail_b = client.get("/api/v1/agents/PC-B", headers=agent_headers_b)
    assert detail_b.status_code == 200
    assert detail_b.json()["id"] == "PC-B"
    assert len(detail_b.json()["recent_events"]) == 2
    assert len(detail_b.json()["active_alerts"]) == 1
    assert (
        client.get("/api/v1/agents/PC-B?tenant_id=tenant-b", headers=admin_headers).status_code
        == 200
    )

    default_events = client.get("/api/v1/events", headers=admin_headers).json()
    assert default_events["total"] == 2
    assert {item["host_id"] for item in default_events["items"]} == {"PC-A"}
    b_events = client.get("/api/v1/events", headers=agent_headers_b).json()
    assert b_events["total"] == 2
    assert {item["host_id"] for item in b_events["items"]} == {"PC-B"}

    default_alerts = client.get("/api/v1/alerts", headers=admin_headers).json()
    assert default_alerts["total"] == 1
    assert default_alerts["items"][0]["host_id"] == "PC-A"
    b_alerts = client.get("/api/v1/alerts", headers=agent_headers_b).json()
    assert b_alerts["total"] == 1
    b_alert = b_alerts["items"][0]
    assert b_alert["host_id"] == "PC-B"

    # Acknowledging across tenants is not possible.
    assert (
        client.post(f"/api/v1/alerts/{b_alert['id']}/ack", headers=admin_headers).status_code == 404
    )
    acked = client.post(f"/api/v1/alerts/{b_alert['id']}/ack", headers=agent_headers_b)
    assert acked.status_code == 200
    assert acked.json()["alert"]["acknowledged"] is True

    stats_default = client.get("/api/v1/stats/overview", headers=admin_headers).json()
    assert stats_default["agents"] == {"total": 1, "online": 1, "offline": 0}
    assert stats_default["events"] == {"last_24h": 2, "total": 2}
    assert stats_default["alerts"]["open"] == 1
    stats_b = client.get("/api/v1/stats/overview", headers=agent_headers_b).json()
    assert stats_b["agents"]["total"] == 1
    assert stats_b["events"]["total"] == 2
    assert stats_b["alerts"]["open"] == 0
    assert any(point["events"] == 2 for point in stats_b["timeline"])
    assert any(point["alerts"] == 1 for point in stats_b["timeline"])

    # Unknown or inactive target tenants return 404 for administrators.
    assert (
        client.get("/api/v1/agents", headers={**admin_headers, "X-Tenant-ID": "ghost"}).status_code
        == 404
    )
    client.patch(f"{TENANTS}/tenant-b", json={"is_active": False}, headers=admin_headers)
    inactive = client.get("/api/v1/agents", headers=agent_headers_b)
    assert inactive.status_code == 404
    client.patch(f"{TENANTS}/tenant-b", json={"is_active": True}, headers=admin_headers)

    # Regular users are pinned to their tenant and cannot override the header.
    user = client.post(
        f"{RBAC}/users",
        json={
            "username": "b-analyst",
            "password": PASSWORD,
            "role": "analyst",
            "tenant_id": "tenant-b",
        },
        headers=admin_headers,
    )
    assert user.status_code == 201, user.text
    b_user_headers = _login(client, "b-analyst")
    own_agents = client.get("/api/v1/agents", headers=b_user_headers).json()
    assert [item["id"] for item in own_agents["items"]] == ["PC-B"]
    own_events = client.get("/api/v1/events", headers=b_user_headers).json()
    assert own_events["total"] == 2
    own_alerts = client.get("/api/v1/alerts", headers=b_user_headers).json()
    assert own_alerts["total"] == 1
    own_stats = client.get("/api/v1/stats/overview", headers=b_user_headers).json()
    assert own_stats["agents"]["total"] == 1

    override = client.get("/api/v1/agents", headers={**b_user_headers, "X-Tenant-ID": "default"})
    assert override.status_code == 403
    assert override.json()["detail"] == "دسترسی به داده‌های مستأجر دیگر مجاز نیست"
    query_override_denied = client.get(
        "/api/v1/events", params={"tenant_id": "default"}, headers=b_user_headers
    )
    assert query_override_denied.status_code == 403
    assert client.get("/api/v1/agents/PC-A", headers=b_user_headers).status_code == 404


def test_permission_denials_for_phase5_endpoints(client: TestClient, admin_headers: dict[str, str]):
    _make_user("viewer-p5", "viewer")
    viewer_headers = _login(client, "viewer-p5")
    _make_user("analyst-p5", "analyst")
    analyst_headers = _login(client, "analyst-p5")

    # Viewer has neither compliance, rbac, tenants, threat-intel nor YARA access.
    assert client.get("/api/v1/compliance/summary", headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/mitre/summary", headers=viewer_headers).status_code == 200
    assert client.get(f"{RBAC}/roles", headers=viewer_headers).status_code == 403
    assert client.get(TENANTS, headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/threat-intel/status", headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/yara/rules", headers=viewer_headers).status_code == 403

    # Analyst can read/scan but cannot manage.
    assert client.post("/api/v1/yara/rules", json={}, headers=analyst_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/yara/scan",
            json={"content": "nothing suspicious"},
            headers=analyst_headers,
        ).status_code
        == 200
    )
    assert client.get(f"{TENANTS}", headers=analyst_headers).status_code == 403
    assert client.get("/api/v1/compliance/summary", headers=analyst_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/compliance/report", json={"framework": "gdpr"}, headers=analyst_headers
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/threat-intel/cache", headers=analyst_headers).status_code == 403


def test_seed_default_tenant_is_idempotent():
    from app.core.config import get_settings
    from app.services.tenant_service import seed_default_tenant

    assert seed_default_tenant(get_settings()) is False
    with SessionLocal() as db:
        tenant = db.get(Tenant, "default")
        assert tenant is not None
        assert tenant.is_active is True
