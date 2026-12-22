"""Compliance reports (ISO 27001/GDPR), PDF output and MITRE ATT&CK tests (Phase 5)."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.security import hash_password
from app.core.utils import utcnow
from app.models.alert import Alert
from app.models.response import AuditLog
from app.models.tenant import Tenant
from app.models.user import User
from app.services import compliance_service, mitre_service
from tests.conftest import SessionLocal, register_agent, send_events

COMPLIANCE = "/api/v1/compliance"
FRAMEWORKS = f"{COMPLIANCE}/frameworks"
SUMMARY = f"{COMPLIANCE}/summary"
REPORT = f"{COMPLIANCE}/report"
MITRE = "/api/v1/mitre"
MITRE_SUMMARY = f"{MITRE}/summary"
MITRE_CATALOG = f"{MITRE}/catalog"
PASSWORD = "compliance-pass-123"


def _make_user(username: str, role: str, tenant_id: str = "default") -> None:
    with SessionLocal() as db:
        db.add(
            User(
                username=username,
                hashed_password=hash_password(PASSWORD),
                role=role,
                tenant_id=tenant_id,
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()


def _login(client: TestClient, username: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _user_headers(client: TestClient, username: str, role: str) -> dict[str, str]:
    _make_user(username, role)
    return _login(client, username)


def _add_tenant(tenant_id: str, name: str = "Tenant B") -> None:
    with SessionLocal() as db:
        if db.get(Tenant, tenant_id) is None:
            db.add(Tenant(id=tenant_id, name=name, is_active=True))
            db.commit()


def _create_alerts(
    client: TestClient,
    headers: dict[str, str],
    host_id: str,
    events: list[dict[str, Any]],
) -> None:
    register_agent(client, headers, host_id)
    resp = send_events(client, headers, host_id, events)
    assert resp.status_code == 200, resp.text


def test_compliance_frameworks_endpoint_and_permissions(client: TestClient):
    admin_headers = _login_for_admin(client)
    resp = client.get(FRAMEWORKS, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [item["id"] for item in body] == ["iso27001", "gdpr"]
    assert body[0] == {
        "id": "iso27001",
        "name": "ISO/IEC 27001:2022",
        "description": "Information security management system controls relevant to Sentinel.",
        "controls_count": 10,
    }
    assert body[1]["name"] == "GDPR"
    assert body[1]["controls_count"] == 8

    analyst_headers = _user_headers(client, "fw-analyst", "analyst")
    assert client.get(FRAMEWORKS, headers=analyst_headers).status_code == 200
    viewer_headers = _user_headers(client, "fw-viewer", "viewer")
    denied = client.get(FRAMEWORKS, headers=viewer_headers)
    assert denied.status_code == 403
    assert "compliance.read" in denied.json()["detail"]
    assert client.get(FRAMEWORKS).status_code == 401
    assert client.get(SUMMARY).status_code == 401


def _login_for_admin(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "admin-test-password"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_compliance_summary_iso_gdpr_tenant_scoping_and_time_filters(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    _add_tenant("tenant-b")
    tenant_b_agent = {**agent_headers, "X-Tenant-ID": "tenant-b"}
    _create_alerts(
        client,
        agent_headers,
        "PC-A",
        [
            {"type": "usb.device", "payload": {"device": "USB-STICK"}},
            {"type": "test.ping", "payload": {"value": 1}},
        ],
    )
    _create_alerts(
        client,
        tenant_b_agent,
        "PC-B",
        [{"type": "honeypot.touch", "payload": {"port": 22}}],
    )

    iso = client.get(SUMMARY, headers=admin_headers)
    assert iso.status_code == 200, iso.text
    data = iso.json()
    assert data["framework"] == "iso27001"
    assert data["framework_name"] == "ISO/IEC 27001:2022"
    assert data["organization"] == "Sentinel Security"
    assert data["generated_at"]
    assert len(data["controls"]) == 10
    statuses = {item["id"]: item["status"] for item in data["controls"]}
    # Threat intel is not configured in the test environment, so A.5.7 is partial.
    assert statuses["A.5.7"] == "partial"
    assert statuses["A.5.34"] == "partial"
    assert sum(1 for value in statuses.values() if value == "implemented") == 8
    a57 = next(item for item in data["controls"] if item["id"] == "A.5.7")
    assert "configure AbuseIPDB/VirusTotal" in a57["evidence"]
    assert data["compliance_score"] == 90
    assert data["metrics"] == {
        "agents": 1,
        "events": 2,
        "alerts": 1,
        "open_alerts": 1,
        "audit_events": 0,
        "rules": 10,
        "yara_rules": 3,
        "users": 1,
    }

    gdpr = client.get(SUMMARY, params={"framework": "gdpr"}, headers=admin_headers)
    assert gdpr.status_code == 200, gdpr.text
    gdpr_data = gdpr.json()
    assert gdpr_data["framework"] == "gdpr"
    assert gdpr_data["framework_name"] == "GDPR"
    assert len(gdpr_data["controls"]) == 8
    assert gdpr_data["compliance_score"] == 75
    assert [c["id"] for c in gdpr_data["controls"]][-1] == "Art. 17"

    invalid = client.get(SUMMARY, params={"framework": "soc2"}, headers=admin_headers)
    assert invalid.status_code == 422

    tenant_b_headers = {**admin_headers, "X-Tenant-ID": "tenant-b"}
    scoped = client.get(SUMMARY, headers=tenant_b_headers)
    assert scoped.status_code == 200, scoped.text
    scoped_metrics = scoped.json()["metrics"]
    assert scoped_metrics["agents"] == 1
    assert scoped_metrics["events"] == 1
    assert scoped_metrics["alerts"] == 1
    assert scoped_metrics["open_alerts"] == 1
    assert scoped_metrics["users"] == 0
    assert scoped_metrics["rules"] == 10
    assert scoped_metrics["yara_rules"] == 3
    assert scoped_metrics["audit_events"] == 0
    query_scoped = client.get(SUMMARY, params={"tenant_id": "tenant-b"}, headers=admin_headers)
    assert query_scoped.status_code == 200
    assert query_scoped.json()["metrics"] == scoped_metrics

    future = client.get(SUMMARY, params={"since": "2099-01-01T00:00:00Z"}, headers=admin_headers)
    assert future.status_code == 200, future.text
    future_metrics = future.json()["metrics"]
    assert future_metrics["agents"] == 1
    assert future_metrics["rules"] == 10
    assert future_metrics["events"] == 0
    assert future_metrics["alerts"] == 0
    assert future_metrics["open_alerts"] == 0
    assert future_metrics["audit_events"] == 0

    past = client.get(
        SUMMARY,
        params={"since": "2000-01-01T00:00:00Z", "until": "2099-01-01T00:00:00Z"},
        headers=admin_headers,
    )
    assert past.status_code == 200
    assert past.json()["metrics"]["events"] == 2
    assert past.json()["metrics"]["alerts"] == 1

    before = client.get(
        SUMMARY,
        params={"until": "2000-01-01T00:00:00Z"},
        headers=admin_headers,
    )
    assert before.status_code == 200
    assert before.json()["metrics"]["events"] == 0
    assert before.json()["metrics"]["alerts"] == 0
    assert before.json()["metrics"]["open_alerts"] == 0

    # Analysts are pinned to their own tenant.
    analyst_headers = _user_headers(client, "scope-analyst", "analyst")
    analyst_summary = client.get(SUMMARY, headers=analyst_headers)
    assert analyst_summary.status_code == 200
    assert analyst_summary.json()["metrics"]["agents"] == 1
    assert analyst_summary.json()["metrics"]["users"] == 2
    override = client.get(SUMMARY, params={"tenant_id": "tenant-b"}, headers=analyst_headers)
    assert override.status_code == 403


def test_compliance_report_pdf_audit_and_role_guards(
    client: TestClient, admin_headers: dict[str, str]
):
    _add_tenant("tenant-b")
    auditor_headers = _user_headers(client, "report-auditor", "auditor")

    resp = client.post(REPORT, json={"framework": "gdpr"}, headers=auditor_headers)
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/pdf"
    assert (
        resp.headers["content-disposition"] == 'attachment; filename="sentinel-gdpr-compliance.pdf"'
    )
    pdf = resp.content
    assert pdf.startswith(b"%PDF-1.4\n")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"GDPR Compliance Report" in pdf
    assert b"Overall compliance score: 75%" in pdf
    assert b"/Helvetica" in pdf

    with SessionLocal() as db:
        rows = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "compliance.report_generate"))
        )
    assert len(rows) == 1
    row = rows[0]
    assert row.actor == "report-auditor"
    assert row.actor_role == "auditor"
    assert row.resource_type == "compliance"
    assert row.resource_id == "gdpr"
    assert row.detail == {
        "framework": "gdpr",
        "tenant_id": "default",
        "bytes": len(pdf),
        "score": 75,
    }
    assert row.ip is not None

    iso = client.post(
        REPORT,
        json={
            "framework": "iso27001",
            "since": "2000-01-01T00:00:00Z",
            "until": "2099-01-01T00:00:00Z",
        },
        headers={**admin_headers, "X-Tenant-ID": "tenant-b"},
    )
    assert iso.status_code == 200, iso.text
    assert iso.headers["content-disposition"] == (
        'attachment; filename="sentinel-iso27001-compliance.pdf"'
    )
    assert b"ISO/IEC 27001:2022 Compliance Report" in iso.content
    assert b"Overall compliance score: 90%" in iso.content
    with SessionLocal() as db:
        rows = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "compliance.report_generate")
                .order_by(AuditLog.id)
            )
        )
    assert rows[1].detail["framework"] == "iso27001"
    assert rows[1].detail["tenant_id"] == "tenant-b"
    assert rows[1].detail["bytes"] == len(iso.content)
    assert rows[1].detail["score"] == 90

    analyst_headers = _user_headers(client, "report-analyst", "analyst")
    denied = client.post(REPORT, json={"framework": "gdpr"}, headers=analyst_headers)
    assert denied.status_code == 403
    assert "compliance.generate" in denied.json()["detail"]
    viewer_headers = _user_headers(client, "report-viewer", "viewer")
    assert client.post(REPORT, json={}, headers=viewer_headers).status_code == 403
    assert client.post(REPORT, json={"framework": "gdpr"}).status_code == 401

    bad_framework = client.post(REPORT, json={"framework": "hipaa"}, headers=admin_headers)
    assert bad_framework.status_code == 422
    extra = client.post(REPORT, json={"framework": "gdpr", "extra": True}, headers=admin_headers)
    assert extra.status_code == 422


def test_pdf_writer_handles_long_wrapped_text_special_chars_and_multiple_pages():
    controls = [
        {
            "id": f"A.{idx}",
            "title": f"Control ({idx}) \\ path",
            "status": "partial" if idx % 2 else "implemented",
            "evidence": "Evidence " + ("x" * 180) + f" item-{idx}",
        }
        for idx in range(40)
    ]
    summary: dict[str, Any] = {
        "organization": "Acme (Security) \\ Co",
        "framework_name": "ISO/IEC 27001:2022",
        "generated_at": utcnow(),
        "compliance_score": 77,
        "metrics": {
            "agents": 1,
            "events": 2,
            "alerts": 3,
            "open_alerts": 4,
            "audit_events": 5,
            "rules": 6,
            "yara_rules": 7,
            "users": 8,
        },
        "controls": controls,
    }
    pdf = compliance_service.build_compliance_pdf(summary)
    assert pdf.startswith(b"%PDF-1.4\n")
    assert pdf.endswith(b"%%EOF\n")
    assert b"Acme \\(Security\\) \\\\ Co" in pdf
    assert b"Overall compliance score: 77%" in pdf
    assert b"/Count " in pdf
    assert b"Page 1 of " in pdf
    assert b"Page 2 of " in pdf

    assert compliance_service._wrap_line("", 10) == [""]
    assert compliance_service._wrap_line("short", 10) == ["short"]
    assert compliance_service._wrap_line("one two three four", 7) == ["one two", "three", "four"]
    assert compliance_service._wrap_line("abcdefghijklmnop", 5) == ["abcde", "fghij", "klmno", "p"]


def test_mitre_catalog_helpers_and_permissions(client: TestClient):
    viewer_headers = _user_headers(client, "mitre-viewer", "viewer")
    resp = client.get(MITRE_CATALOG, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    catalog = resp.json()
    assert len(catalog) == 22
    assert [item["key"] for item in catalog] == list(mitre_service.MAPPING)
    by_key = {item["key"]: item for item in catalog}
    assert [t["id"] for t in by_key["usb.device"]["techniques"]] == ["T1091", "T1052.001"]
    assert [t["id"] for t in by_key["RANSOMWARE"]["techniques"]] == ["T1486"]
    assert by_key["dns.anomaly"]["techniques"][0] == {
        "id": "T1071.004",
        "name": "DNS",
        "tactic": "Command and Control",
        "description": "Adversaries use DNS application-layer protocol for C2 or exfiltration.",
    }
    for item in catalog:
        assert item["techniques"], item["key"]
        for technique in item["techniques"]:
            assert technique["id"] in mitre_service.TECHNIQUES

    assert client.get(MITRE_CATALOG).status_code == 401
    assert client.get(MITRE_SUMMARY).status_code == 401

    assert mitre_service.techniques_for("does.not.exist") == []
    assert [t["id"] for t in mitre_service.techniques_for("USB_DEVICE")] == [
        "T1091",
        "T1052.001",
    ]
    assert mitre_service.map_alert("UNKNOWN", {}) == []
    assert mitre_service.map_alert("UNKNOWN") == []
    assert [t["id"] for t in mitre_service.map_alert("X", {"event_type": "dns.query"})] == [
        "T1071.004"
    ]
    assert [t["id"] for t in mitre_service.map_alert("RANSOMWARE")] == ["T1486"]
    placeholder = mitre_service.technique_details("T9999")
    assert placeholder == {
        "id": "T9999",
        "name": "T9999",
        "tactic": "Unknown",
        "description": "",
    }
    assert mitre_service.technique_details("T1059")["name"] == "Command and Scripting Interpreter"


def test_mitre_summary_counts_tactics_techniques_and_tenant_scope(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    empty = client.get(MITRE_SUMMARY, headers=admin_headers)
    assert empty.status_code == 200
    empty_body = empty.json()
    assert empty_body["total_alerts"] == 0
    assert empty_body["mapped_alerts"] == 0
    assert empty_body["coverage_percent"] == 0.0
    assert empty_body["tactics"] == {}
    assert empty_body["techniques"] == []
    assert len(empty_body["catalog"]) == 22

    _add_tenant("tenant-b")
    tenant_b_agent = {**agent_headers, "X-Tenant-ID": "tenant-b"}
    _create_alerts(
        client,
        agent_headers,
        "PC-A",
        [
            {"type": "honeypot.touch", "payload": {"port": 22}},
            {"type": "usb.device", "payload": {"device": "USB"}},
            {"type": "dlp.violation", "payload": {"pattern": "card"}},
            {"type": "dns.anomaly", "payload": {"domain": "evil.example"}},
            {"type": "test.ping", "payload": {}},
        ],
    )
    _create_alerts(
        client,
        tenant_b_agent,
        "PC-B",
        [{"type": "honeypot.touch", "payload": {"port": 23}}],
    )

    summary = client.get(MITRE_SUMMARY, headers=admin_headers)
    assert summary.status_code == 200, summary.text
    body = summary.json()
    assert body["total_alerts"] == 4
    assert body["mapped_alerts"] == 4
    assert body["coverage_percent"] == 100.0
    assert body["tactics"] == {
        "Reconnaissance": 1,
        "Discovery": 1,
        "Initial Access": 1,
        "Exfiltration": 3,
        "Command and Control": 2,
    }
    technique_counts = {item["id"]: item["count"] for item in body["techniques"]}
    assert technique_counts == {
        "T1595": 1,
        "T1046": 1,
        "T1091": 1,
        "T1052.001": 1,
        "T1567": 1,
        "T1048": 1,
        "T1071.004": 1,
        "T1568": 1,
    }
    by_id = {item["id"]: item for item in body["techniques"]}
    assert by_id["T1091"]["name"] == "Replication Through Removable Media"
    assert by_id["T1091"]["tactic"] == "Initial Access"
    assert len(body["catalog"]) == 22

    tenant_b_headers = {**admin_headers, "X-Tenant-ID": "tenant-b"}
    scoped = client.get(MITRE_SUMMARY, headers=tenant_b_headers)
    assert scoped.status_code == 200
    scoped_body = scoped.json()
    assert scoped_body["total_alerts"] == 1
    assert scoped_body["mapped_alerts"] == 1
    assert scoped_body["coverage_percent"] == 100.0
    assert scoped_body["tactics"] == {"Reconnaissance": 1, "Discovery": 1}
    assert {item["id"]: item["count"] for item in scoped_body["techniques"]} == {
        "T1595": 1,
        "T1046": 1,
    }
    query_scoped = client.get(
        MITRE_SUMMARY, params={"tenant_id": "tenant-b"}, headers=admin_headers
    )
    assert query_scoped.json()["total_alerts"] == 1

    analyst_headers = _user_headers(client, "mitre-analyst", "analyst")
    analyst_view = client.get(MITRE_SUMMARY, headers=analyst_headers)
    assert analyst_view.status_code == 200
    assert analyst_view.json()["total_alerts"] == 4
    override = client.get(MITRE_SUMMARY, params={"tenant_id": "tenant-b"}, headers=analyst_headers)
    assert override.status_code == 403


def test_mitre_summary_unmapped_and_detail_hint_fallback(
    client: TestClient, admin_headers: dict[str, str], agent_headers: dict[str, str]
):
    register_agent(client, agent_headers, "PC-HINT")
    with SessionLocal() as db:
        db.add_all(
            [
                Alert(
                    id="alert-unmapped",
                    ts=utcnow(),
                    severity="low",
                    category="UNKNOWN_CATEGORY",
                    host_id="PC-HINT",
                    detail={},
                ),
                Alert(
                    id="alert-hinted",
                    ts=utcnow(),
                    severity="low",
                    category="UNKNOWN_CATEGORY",
                    host_id="PC-HINT",
                    detail={"event_type": "network.sample"},
                ),
            ]
        )
        db.commit()

    resp = client.get(MITRE_SUMMARY, headers=admin_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_alerts"] == 2
    assert body["mapped_alerts"] == 1
    assert body["coverage_percent"] == 50.0
    assert body["tactics"] == {"Exfiltration": 1}
    assert [(t["id"], t["count"]) for t in body["techniques"]] == [("T1048", 1)]
