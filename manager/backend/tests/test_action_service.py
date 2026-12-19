"""Service-level tests for the remote action lifecycle, audit and results."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.utils import utcnow
from app.models.event import Event
from app.models.response import AgentAction, AuditLog
from app.services import action_service as svc
from app.services.audit_service import (
    _sanitize_detail,
    client_ip,
    list_audit_rows,
    record_audit,
)
from tests.conftest import SessionLocal, register_agent


@pytest.fixture
def agent(client: TestClient, agent_headers: dict[str, str]) -> str:
    register_agent(client, agent_headers, "PC-ACT-01")
    return "PC-ACT-01"


def _audit_actions() -> list[str]:
    with SessionLocal() as db:
        return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def test_create_sensitive_action_needs_confirmation_and_hashes_token(agent, settings, db_session):
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="kill_process",
        params={"pid": 4321},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
        request_ip="10.0.0.1",
    )
    db_session.commit()
    assert token and len(token) >= 24
    assert action.status == "pending_confirmation"
    assert action.confirmation_token_hash != token
    assert action.confirmation_token_hash == svc.hash_confirmation_token(token)
    assert action.confirmation_expires_at is not None
    assert "confirmation_token_hash" not in svc.action_snapshot(action)
    assert svc.requires_confirmation("kill_process", settings)
    assert not svc.requires_confirmation("network_restore", settings)

    row = svc.get_action(db_session, action.id)
    assert row.source == "manual"
    audit = db_session.scalar(select(AuditLog).where(AuditLog.action == "action.create"))
    assert audit is not None
    assert audit.actor == "admin"
    assert audit.ip == "10.0.0.1"
    assert audit.detail["kind"] == "kill_process"


def test_create_non_sensitive_action_is_queued_directly(agent, settings, db_session):
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    assert token is None
    assert action.status == "pending"
    assert action.confirmed_by is None


def test_create_action_errors(agent, settings, db_session):
    with pytest.raises(svc.ActionNotFoundError):
        svc.create_action(
            db_session,
            host_id="PC-MISSING",
            kind="network_restore",
            params={},
            requested_by="admin",
            requested_role="admin",
            settings=settings,
        )
    with pytest.raises(svc.ActionError):
        svc.create_action(
            db_session,
            host_id=agent,
            kind="kill_process",
            params={"pid": 1},
            requested_by="admin",
            requested_role="admin",
            settings=settings,
        )
    disabled = settings.model_copy(update={"response_enabled": False})
    with pytest.raises(svc.ActionError, match="disabled"):
        svc.create_action(
            db_session,
            host_id=agent,
            kind="network_restore",
            params={},
            requested_by="admin",
            requested_role="admin",
            settings=disabled,
        )


def test_auto_confirm_marks_playbook_approval(agent, settings, db_session):
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_isolate",
        params={},
        requested_by="system",
        requested_role="playbook",
        settings=settings,
        source="playbook",
        auto_confirm=True,
        audit=False,
    )
    db_session.commit()
    assert token is None
    assert action.status == "pending"
    assert action.confirmed_by == "playbook:auto_approve"
    assert action.confirmed_at is not None


def test_confirm_token_single_use_and_mismatch(agent, settings, db_session):
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="quarantine_file",
        params={"path": "C:/tmp/evil.exe"},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    assert token is not None
    now = utcnow()
    with pytest.raises(svc.ActionError, match="نامعتبر"):
        svc.confirm_action(
            db_session,
            action,
            token="wrong-token",
            user="admin",
            role="admin",
            settings=settings,
            now=now,
        )
    svc.confirm_action(
        db_session, action, token=token, user="boss", role="admin", settings=settings, now=now
    )
    db_session.commit()
    assert action.status == "pending"
    assert action.confirmed_by == "boss"
    assert action.confirmation_token_hash is None
    assert action.confirmation_expires_at is None
    with pytest.raises(svc.ActionConflictError):
        svc.confirm_action(
            db_session,
            action,
            token=token,
            user="boss",
            role="admin",
            settings=settings,
            now=now,
        )


def test_confirmation_expiry_and_token_reissue(agent, settings, db_session):
    start = utcnow()
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="screen_capture",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
        now=start,
    )
    db_session.commit()
    assert action.confirmation_expires_at == start + timedelta(
        seconds=settings.action_confirmation_ttl_sec
    )
    new_token, expires_at = svc.issue_confirmation_token(
        db_session, action, settings=settings, now=start
    )
    assert new_token != token
    assert expires_at == start + timedelta(seconds=settings.action_confirmation_ttl_sec)
    late = start + timedelta(seconds=settings.action_confirmation_ttl_sec + 1)
    with pytest.raises(svc.ActionConflictError, match="مهلت"):
        svc.confirm_action(
            db_session,
            action,
            token=new_token,
            user="admin",
            role="admin",
            settings=settings,
            now=late,
        )
    assert action.status == "expired"
    assert action.confirmation_token_hash is None
    with pytest.raises(svc.ActionConflictError):
        svc.issue_confirmation_token(db_session, action, settings=settings, now=late)


def test_expire_stale_actions_for_pending_and_confirmation(agent, settings, db_session):
    start = utcnow()
    pending, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
        now=start,
    )
    confirming, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="kill_process",
        params={"pid": 99},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
        now=start,
    )
    db_session.commit()
    assert svc.expire_stale_actions(db_session, settings=settings, now=start) == 0
    late = start + timedelta(seconds=settings.action_confirmation_ttl_sec + 1)
    assert svc.expire_stale_actions(db_session, settings=settings, now=late) == 1
    assert confirming.status == "expired"
    assert pending.status == "pending"
    later = start + timedelta(seconds=settings.action_delivery_ttl_sec + 1)
    assert svc.expire_stale_actions(db_session, settings=settings, now=later) == 1
    assert pending.status == "expired"
    assert pending.error == "delivery window expired"


def test_cancel_action_only_before_delivery(agent, settings, db_session):
    action, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    svc.cancel_action(db_session, action, user="admin")
    db_session.commit()
    assert action.status == "cancelled"
    assert action.error == "cancelled by admin"
    with pytest.raises(svc.ActionConflictError):
        svc.cancel_action(db_session, action, user="admin")


def test_pending_delivery_marks_delivered_once(agent, settings, db_session):
    action, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    peek = svc.pending_actions_for_host(
        db_session, host_id=agent, settings=settings, mark_delivered=False
    )
    assert [row.id for row in peek] == [action.id]
    assert action.status == "pending"
    delivered = svc.pending_actions_for_host(db_session, host_id=agent, settings=settings)
    db_session.commit()
    assert [row.id for row in delivered] == [action.id]
    assert action.status == "delivered"
    assert action.delivered_at is not None
    assert svc.pending_actions_for_host(db_session, host_id=agent, settings=settings) == []


def test_record_result_creates_event_audit_and_is_idempotent(agent, settings, db_session):
    action, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    svc.record_action_result(
        db_session,
        action,
        status="completed",
        result={"message": "ok", "big": "x" * 4000, "nested": {"k": "v" * 600}},
        error=None,
        settings=settings,
        host_id=agent,
    )
    db_session.commit()
    assert action.status == "completed"
    assert action.completed_at is not None
    events = list(db_session.scalars(select(Event).where(Event.type == svc.RESULT_EVENT_TYPE)))
    assert len(events) == 1
    payload = events[0].payload
    assert payload["action_id"] == action.id
    assert payload["result"]["big"] == "<4000 chars>"
    assert "truncated" in payload["result"]["nested"]
    audit = db_session.scalar(select(AuditLog).where(AuditLog.action == "action.result"))
    assert audit is not None
    assert audit.actor == f"agent:{agent}"
    # duplicate delivery is ignored (no second event)
    svc.record_action_result(
        db_session,
        action,
        status="failed",
        result={},
        error="late",
        settings=settings,
        host_id=agent,
    )
    db_session.commit()
    assert action.status == "completed"
    assert len(list(db_session.scalars(select(Event)))) == 1
    # terminal actions cannot be cancelled
    with pytest.raises(svc.ActionConflictError):
        svc.cancel_action(db_session, action, user="admin")


def test_record_result_validation_and_limits(agent, settings, db_session):
    action, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_restore",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    with pytest.raises(svc.ActionError):
        svc.record_action_result(
            db_session,
            action,
            status="pending",
            result={},
            error=None,
            settings=settings,
            host_id=agent,
        )
    with pytest.raises(svc.ActionConflictError):
        svc.record_action_result(
            db_session,
            action,
            status="completed",
            result={},
            error=None,
            settings=settings,
            host_id="PC-OTHER",
        )
    small = settings.model_copy(update={"max_action_result_bytes": 16})
    with pytest.raises(svc.ActionError, match="too large"):
        svc.record_action_result(
            db_session,
            action,
            status="completed",
            result={"x": "y" * 50},
            error=None,
            settings=small,
            host_id=agent,
        )
    confirming, _ = svc.create_action(
        db_session,
        host_id=agent,
        kind="kill_process",
        params={"pid": 50},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    with pytest.raises(svc.ActionConflictError):
        svc.record_action_result(
            db_session,
            confirming,
            status="failed",
            result={},
            error="x",
            settings=settings,
            host_id=agent,
        )
    with pytest.raises(svc.ActionNotFoundError):
        svc.get_action(db_session, "act_missing")
    failed_status = svc.record_action_result(
        db_session,
        action,
        status="failed",
        result={},
        error="boom" * 1000,
        settings=settings,
        host_id=agent,
    )
    assert failed_status.error is not None and len(failed_status.error) == 2000


def test_list_action_rows_filters_and_pagination(agent, settings, db_session):
    for index in range(3):
        svc.create_action(
            db_session,
            host_id=agent,
            kind="network_restore" if index else "kill_process",
            params={"pid": 60 + index} if index == 0 else {},
            requested_by="admin",
            requested_role="admin",
            settings=settings,
            audit=False,
        )
    db_session.commit()
    rows, total = svc.list_action_rows(db_session)
    assert total == 3 and len(rows) == 3
    rows, total = svc.list_action_rows(
        db_session, kind="kill_process", status="pending_confirmation"
    )
    assert total == 1 and rows[0].kind == "kill_process"
    rows, total = svc.list_action_rows(db_session, host_id="PC-OTHER")
    assert total == 0
    rows, total = svc.list_action_rows(db_session, limit=1, offset=1)
    assert total == 3 and len(rows) == 1
    assert isinstance(rows[0], AgentAction)


def test_result_summary_truncates_very_large_results():
    summary = svc._summarize_result({"a": "x" * 100, "b": "y" * 100}, 60)
    assert "truncated" in summary
    assert svc._summarize_result({}, 10) == {}
    assert svc._summarize_result(None, 10) == {}


def test_audit_helpers_and_filters(db_session):
    record_audit(db_session, action="z.action", actor="bob", actor_role="admin", detail={"a": 1})
    record_audit(
        db_session,
        action="a.action",
        actor="alice",
        actor_role="admin",
        outcome="failure",
        host_id="PC-1",
        resource_type="rule",
        resource_id="r1",
        detail={"blob": "x" * 5000},
    )
    db_session.commit()
    big = db_session.scalar(select(AuditLog).where(AuditLog.action == "a.action"))
    assert "truncated" in big.detail
    assert _sanitize_detail(None) == {}
    rows, total = list_audit_rows(db_session)
    assert total == 2 and rows[0].action in {"z.action", "a.action"}
    rows, total = list_audit_rows(db_session, actor="alice", outcome="failure", host_id="PC-1")
    assert total == 1 and rows[0].resource_id == "r1"
    rows, total = list_audit_rows(db_session, resource_type="rule", action="a.action")
    assert total == 1
    rows, total = list_audit_rows(db_session, since=utcnow() + timedelta(hours=1))
    assert total == 0
    rows, total = list_audit_rows(db_session, until=utcnow() + timedelta(hours=1), limit=1)
    assert total == 2 and len(rows) == 1
    assert client_ip(None) is None


def test_audit_actions_recorded_for_service_calls(agent, settings, db_session):
    before = _audit_actions()
    action, token = svc.create_action(
        db_session,
        host_id=agent,
        kind="network_isolate",
        params={},
        requested_by="admin",
        requested_role="admin",
        settings=settings,
    )
    db_session.commit()
    svc.confirm_action(
        db_session, action, token=token or "", user="admin", role="admin", settings=settings
    )
    db_session.commit()
    after = _audit_actions()
    assert after[len(before) :] == ["action.create"]
