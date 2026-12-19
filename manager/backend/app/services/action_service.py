"""Remote response action lifecycle: creation, two-step confirmation, delivery, results."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.utils import utcnow
from app.engines.action_models import ActionParamError, validate_action_params
from app.models.agent import Agent
from app.models.event import Event
from app.models.response import AgentAction
from app.services.audit_service import OUTCOME_FAILURE, OUTCOME_SUCCESS, record_audit

logger = logging.getLogger(__name__)

STATUS_PENDING_CONFIRMATION = "pending_confirmation"
STATUS_PENDING = "pending"
STATUS_DELIVERED = "delivered"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_EXPIRED = "expired"
STATUS_CANCELLED = "cancelled"

ACTIVE_STATUSES = (STATUS_PENDING_CONFIRMATION, STATUS_PENDING, STATUS_DELIVERED)
TERMINAL_STATUSES = (STATUS_COMPLETED, STATUS_FAILED, STATUS_EXPIRED, STATUS_CANCELLED)

RESULT_EVENT_TYPE = "response.action_result"


class ActionError(ValueError):
    """Domain error for invalid action transitions."""


class ActionNotFoundError(ActionError):
    """Requested action does not exist."""


class ActionConflictError(ActionError):
    """Action is not in a state that allows the requested transition."""


def generate_action_id() -> str:
    """Return a short unique action identifier."""
    return f"act_{uuid.uuid4().hex[:16]}"


def generate_confirmation_token() -> str:
    """Return a high-entropy single-use confirmation token."""
    return secrets.token_urlsafe(24)


def hash_confirmation_token(token: str) -> str:
    """Hash a confirmation token before persisting it."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def requires_confirmation(kind: str, settings: Settings) -> bool:
    """Return True when ``kind`` needs the two-step confirmation flow."""
    return kind in settings.action_confirm_required_set


def action_snapshot(action: AgentAction) -> dict[str, Any]:
    """Plain dict sent to agents over WebSocket/polling (never includes token hash)."""
    return {
        "id": action.id,
        "host_id": action.host_id,
        "kind": action.kind,
        "params": dict(action.params or {}),
        "status": action.status,
        "alert_id": action.alert_id,
        "playbook_id": action.playbook_id,
        "created_at": action.created_at.isoformat() if action.created_at else None,
        "expires_at": action.expires_at.isoformat() if action.expires_at else None,
    }


def expire_stale_actions(db: Session, *, settings: Settings, now: datetime | None = None) -> int:
    """Mark actions whose confirmation or delivery window elapsed as expired."""
    moment = now or utcnow()
    expired = 0
    rows = list(
        db.scalars(
            select(AgentAction).where(
                AgentAction.status.in_([STATUS_PENDING_CONFIRMATION, STATUS_PENDING])
            )
        )
    )
    for row in rows:
        if row.status == STATUS_PENDING_CONFIRMATION:
            deadline = row.confirmation_expires_at or row.expires_at
            if deadline is not None and deadline <= moment:
                row.status = STATUS_EXPIRED
                row.confirmation_token_hash = None
                row.confirmation_expires_at = None
                row.completed_at = moment
                row.error = "confirmation window expired"
                expired += 1
        elif row.status == STATUS_PENDING:
            if row.expires_at is not None and row.expires_at <= moment:
                row.status = STATUS_EXPIRED
                row.completed_at = moment
                row.error = "delivery window expired"
                expired += 1
    if expired:
        db.flush()
    del settings  # reserved for future per-kind TTLs
    return expired


def create_action(
    db: Session,
    *,
    host_id: str,
    kind: str,
    params: dict[str, Any] | None,
    requested_by: str,
    requested_role: str,
    settings: Settings,
    source: str = "manual",
    alert_id: str | None = None,
    playbook_id: str | None = None,
    playbook_run_id: int | None = None,
    auto_confirm: bool = False,
    request_ip: str | None = None,
    now: datetime | None = None,
    audit: bool = True,
) -> tuple[AgentAction, str | None]:
    """Create a queued action; returns ``(action, confirmation_token_or_None)``.

    Sensitive kinds start in ``pending_confirmation`` with a single-use token
    unless ``auto_confirm`` is set (used by explicitly auto-approved playbooks).
    """
    if not settings.response_enabled:
        raise ActionError("response actions are disabled")
    if db.get(Agent, host_id) is None:
        raise ActionNotFoundError("Agent پیدا نشد")
    try:
        clean_params = validate_action_params(kind, params)
    except ActionParamError as exc:
        raise ActionError(str(exc)) from exc

    moment = now or utcnow()
    confirmation_needed = requires_confirmation(kind, settings) and not auto_confirm
    status = STATUS_PENDING_CONFIRMATION if confirmation_needed else STATUS_PENDING
    action = AgentAction(
        id=generate_action_id(),
        host_id=host_id,
        kind=kind,
        params=clean_params,
        status=status,
        source=source,
        alert_id=alert_id,
        playbook_id=playbook_id,
        playbook_run_id=playbook_run_id,
        requested_by=requested_by[:64],
        requested_role=requested_role[:32],
        created_at=moment,
        expires_at=moment + timedelta(seconds=max(1, settings.action_delivery_ttl_sec)),
    )
    token: str | None = None
    if confirmation_needed:
        token = generate_confirmation_token()
        action.confirmation_token_hash = hash_confirmation_token(token)
        action.confirmation_expires_at = moment + timedelta(
            seconds=max(1, settings.action_confirmation_ttl_sec)
        )
    elif requires_confirmation(kind, settings) and auto_confirm:
        action.confirmed_by = "playbook:auto_approve"
        action.confirmed_at = moment
    db.add(action)
    db.flush()
    if audit:
        record_audit(
            db,
            action="action.create",
            actor=requested_by,
            actor_role=requested_role,
            resource_type="agent_action",
            resource_id=action.id,
            host_id=host_id,
            detail={
                "kind": kind,
                "source": source,
                "status": status,
                "alert_id": alert_id,
                "playbook_id": playbook_id,
            },
            ip=request_ip,
            ts=moment,
        )
    return action, token


def get_action(db: Session, action_id: str) -> AgentAction:
    """Fetch an action by id or raise :class:`ActionNotFoundError`."""
    action = db.get(AgentAction, action_id)
    if action is None:
        raise ActionNotFoundError("اقدام پیدا نشد")
    return action


def issue_confirmation_token(
    db: Session,
    action: AgentAction,
    *,
    settings: Settings,
    now: datetime | None = None,
) -> tuple[str, datetime]:
    """(Re)issue a confirmation token for a pending_confirmation action."""
    moment = now or utcnow()
    expire_stale_actions(db, settings=settings, now=moment)
    if action.status != STATUS_PENDING_CONFIRMATION:
        raise ActionConflictError("این اقدام در انتظار تأیید نیست")
    token = generate_confirmation_token()
    expires_at = moment + timedelta(seconds=max(1, settings.action_confirmation_ttl_sec))
    action.confirmation_token_hash = hash_confirmation_token(token)
    action.confirmation_expires_at = expires_at
    db.flush()
    return token, expires_at


def confirm_action(
    db: Session,
    action: AgentAction,
    *,
    token: str,
    user: str,
    role: str,
    settings: Settings,
    now: datetime | None = None,
) -> AgentAction:
    """Verify a confirmation token and move the action to the delivery queue."""
    moment = now or utcnow()
    expire_stale_actions(db, settings=settings, now=moment)
    if action.status == STATUS_EXPIRED:
        raise ActionConflictError("مهلت تأیید این اقدام به پایان رسیده است")
    if action.status != STATUS_PENDING_CONFIRMATION:
        raise ActionConflictError("این اقدام در انتظار تأیید نیست")
    expected = action.confirmation_token_hash
    provided = hash_confirmation_token(token)
    if not expected or not hmac.compare_digest(expected, provided):
        raise ActionError("کد تأیید نامعتبر است")
    if action.confirmation_expires_at is not None and action.confirmation_expires_at <= moment:
        action.status = STATUS_EXPIRED
        action.confirmation_token_hash = None
        action.completed_at = moment
        action.error = "confirmation window expired"
        db.flush()
        raise ActionConflictError("مهلت تأیید این اقدام به پایان رسیده است")
    action.status = STATUS_PENDING
    action.confirmed_by = user[:64]
    action.confirmed_at = moment
    action.confirmation_token_hash = None
    action.confirmation_expires_at = None
    db.flush()
    return action


def cancel_action(
    db: Session,
    action: AgentAction,
    *,
    user: str,
    now: datetime | None = None,
) -> AgentAction:
    """Cancel an action that has not been completed yet."""
    moment = now or utcnow()
    if action.status not in (STATUS_PENDING_CONFIRMATION, STATUS_PENDING):
        raise ActionConflictError("این اقدام قابل لغو نیست")
    action.status = STATUS_CANCELLED
    action.confirmation_token_hash = None
    action.confirmation_expires_at = None
    action.completed_at = moment
    action.error = f"cancelled by {user}"
    db.flush()
    return action


def pending_actions_for_host(
    db: Session,
    *,
    host_id: str,
    settings: Settings,
    now: datetime | None = None,
    mark_delivered: bool = True,
) -> list[AgentAction]:
    """Return queued actions for a host; optionally mark them delivered."""
    moment = now or utcnow()
    expire_stale_actions(db, settings=settings, now=moment)
    rows = list(
        db.scalars(
            select(AgentAction)
            .where(AgentAction.host_id == host_id, AgentAction.status == STATUS_PENDING)
            .order_by(AgentAction.created_at.asc(), AgentAction.id.asc())
        )
    )
    if mark_delivered and rows:
        for row in rows:
            row.status = STATUS_DELIVERED
            row.delivered_at = moment
        db.flush()
    return rows


def _summarize_result(result: dict[str, Any] | None, max_chars: int) -> dict[str, Any]:
    if not result:
        return {}
    summary: dict[str, Any] = {}
    for key, value in result.items():
        if isinstance(value, str) and len(value) > 256:
            summary[key] = f"<{len(value)} chars>"
        elif isinstance(value, (dict, list)):
            encoded = json.dumps(value, ensure_ascii=False, default=str)
            summary[key] = value if len(encoded) <= 512 else {"truncated": encoded[:512] + "…"}
        else:
            summary[key] = value
    encoded = json.dumps(summary, ensure_ascii=False, default=str)
    if len(encoded) > max_chars:
        return {"truncated": encoded[: max_chars - 16] + "…"}
    return summary


def record_action_result(
    db: Session,
    action: AgentAction,
    *,
    status: str,
    result: dict[str, Any] | None,
    error: str | None,
    settings: Settings,
    host_id: str,
    now: datetime | None = None,
) -> AgentAction:
    """Persist the agent's execution result (idempotent for duplicate reports)."""
    if status not in (STATUS_COMPLETED, STATUS_FAILED):
        raise ActionError("status must be completed or failed")
    if action.host_id != host_id:
        raise ActionConflictError("این اقدام برای سیستم دیگری صادر شده است")
    if action.status in (STATUS_COMPLETED, STATUS_FAILED):
        return action  # idempotent duplicate delivery
    if action.status not in (STATUS_PENDING, STATUS_DELIVERED):
        raise ActionConflictError("این اقدام دیگر قابل تکمیل نیست")
    payload = dict(result or {})
    encoded = json.dumps(payload, ensure_ascii=False, default=str)
    if len(encoded) > settings.max_action_result_bytes:
        raise ActionError("result is too large")
    moment = now or utcnow()
    if action.delivered_at is None:
        action.delivered_at = moment
    action.status = status
    action.result = payload
    action.error = (error or "")[:2000] or None
    action.completed_at = moment
    db.flush()
    event_payload = {
        "action_id": action.id,
        "kind": action.kind,
        "status": status,
        "source": action.source,
        "alert_id": action.alert_id,
        "playbook_id": action.playbook_id,
        "error": action.error,
        "result": _summarize_result(payload, settings.action_result_event_max_chars),
    }
    db.add(
        Event(
            ts=moment,
            host_id=action.host_id,
            type=RESULT_EVENT_TYPE,
            payload=event_payload,
            user=action.requested_by,
        )
    )
    record_audit(
        db,
        action="action.result",
        actor=f"agent:{action.host_id}",
        actor_role="agent",
        resource_type="agent_action",
        resource_id=action.id,
        host_id=action.host_id,
        outcome=OUTCOME_SUCCESS if status == STATUS_COMPLETED else OUTCOME_FAILURE,
        detail={"kind": action.kind, "status": status, "error": action.error},
        ts=moment,
    )
    return action


def list_action_rows(
    db: Session,
    *,
    host_id: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[AgentAction], int]:
    """List actions newest-first with optional filters."""
    from sqlalchemy import func

    filters: list[Any] = []
    if host_id:
        filters.append(AgentAction.host_id == host_id)
    if kind:
        filters.append(AgentAction.kind == kind)
    if status:
        filters.append(AgentAction.status == status)
    total = db.scalar(select(func.count()).select_from(AgentAction).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(AgentAction)
            .where(*filters)
            .order_by(AgentAction.created_at.desc(), AgentAction.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return rows, int(total)


__all__ = [
    "ACTIVE_STATUSES",
    "RESULT_EVENT_TYPE",
    "STATUS_CANCELLED",
    "STATUS_COMPLETED",
    "STATUS_DELIVERED",
    "STATUS_EXPIRED",
    "STATUS_FAILED",
    "STATUS_PENDING",
    "STATUS_PENDING_CONFIRMATION",
    "TERMINAL_STATUSES",
    "ActionConflictError",
    "ActionError",
    "ActionNotFoundError",
    "action_snapshot",
    "cancel_action",
    "confirm_action",
    "create_action",
    "expire_stale_actions",
    "generate_action_id",
    "generate_confirmation_token",
    "get_action",
    "hash_confirmation_token",
    "issue_confirmation_token",
    "list_action_rows",
    "pending_actions_for_host",
    "record_action_result",
    "requires_confirmation",
]
