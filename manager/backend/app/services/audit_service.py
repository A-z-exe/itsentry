"""Audit log persistence and query helpers (Phase 4)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.response import AuditLog

OUTCOME_SUCCESS = "success"
OUTCOME_FAILURE = "failure"
OUTCOME_DENIED = "denied"

MAX_DETAIL_CHARS = 4000


def client_ip(request: Request | None) -> str | None:
    """Best-effort client IP from a request (honours X-Forwarded-For first hop)."""
    if request is None:
        return None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first[:64]
    client = request.client
    if client is not None and client.host:
        return client.host[:64]
    return None


def _sanitize_detail(detail: dict[str, Any] | None) -> dict[str, Any]:
    if not detail:
        return {}
    try:
        encoded = json.dumps(detail, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return {"detail": str(detail)[:MAX_DETAIL_CHARS]}
    if len(encoded) <= MAX_DETAIL_CHARS:
        return detail
    return {"truncated": encoded[: MAX_DETAIL_CHARS - 32] + "…"}


def record_audit(
    db: Session,
    *,
    action: str,
    actor: str = "system",
    actor_role: str = "system",
    resource_type: str = "",
    resource_id: str | None = None,
    host_id: str | None = None,
    outcome: str = OUTCOME_SUCCESS,
    detail: dict[str, Any] | None = None,
    ip: str | None = None,
    ts: datetime | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append an audit log row (caller controls the transaction unless ``commit``)."""
    row = AuditLog(
        ts=ts,
        actor=(actor or "system")[:64],
        actor_role=(actor_role or "system")[:32],
        action=action[:64],
        resource_type=(resource_type or "")[:32],
        resource_id=(str(resource_id) if resource_id is not None else None),
        host_id=host_id[:64] if host_id else None,
        outcome=outcome[:16],
        detail=_sanitize_detail(detail),
        ip=ip[:64] if ip else None,
    )
    if ts is None:
        from app.core.utils import utcnow

        row.ts = utcnow()
    db.add(row)
    if commit:
        db.commit()
        db.refresh(row)
    else:
        db.flush()
    return row


def list_audit_rows(
    db: Session,
    *,
    actor: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    host_id: str | None = None,
    outcome: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[AuditLog], int]:
    """Return audit rows newest-first plus the filtered total."""
    filters: list[Any] = []
    if actor:
        filters.append(AuditLog.actor == actor)
    if action:
        filters.append(AuditLog.action == action)
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type)
    if host_id:
        filters.append(AuditLog.host_id == host_id)
    if outcome:
        filters.append(AuditLog.outcome == outcome)
    if since is not None:
        filters.append(AuditLog.ts >= since)
    if until is not None:
        filters.append(AuditLog.ts <= until)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(AuditLog)
            .where(*filters)
            .order_by(AuditLog.ts.desc(), AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return rows, int(total)


__all__ = [
    "OUTCOME_DENIED",
    "OUTCOME_FAILURE",
    "OUTCOME_SUCCESS",
    "client_ip",
    "list_audit_rows",
    "record_audit",
]
