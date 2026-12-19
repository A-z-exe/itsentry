"""Audit log query API (admin-only)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.utils import normalize_utc
from app.db.session import get_db
from app.models.user import User
from app.schemas import AuditListResponse, AuditLogOut
from app.services.audit_service import list_audit_rows

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("", response_model=AuditListResponse)
def list_audit(
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    actor: Annotated[str | None, Query(max_length=64)] = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    resource_type: Annotated[str | None, Query(max_length=32)] = None,
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    outcome: Annotated[str | None, Query(max_length=16)] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditListResponse:
    """List audit log entries newest-first with optional filters."""
    del user
    rows, total = list_audit_rows(
        db,
        actor=actor,
        action=action,
        resource_type=resource_type,
        host_id=host_id,
        outcome=outcome,
        since=normalize_utc(since) if since is not None else None,
        until=normalize_utc(until) if until is not None else None,
        limit=limit,
        offset=offset,
    )
    return AuditListResponse(
        items=[AuditLogOut.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


__all__ = ["router"]
