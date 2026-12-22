"""Alerts listing and acknowledgement endpoints."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_tenant_id, require_admin
from app.core.utils import normalize_utc, utcnow
from app.db.session import get_db
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.user import User
from app.schemas import AlertAckResponse, AlertListResponse, AlertOut
from app.services.audit_service import client_ip, record_audit

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

Severity = Literal["critical", "high", "medium", "low", "warning"]


@router.get("", response_model=AlertListResponse)
def list_alerts(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    severity: Annotated[Severity | None, Query()] = None,
    category: Annotated[str | None, Query(max_length=64)] = None,
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    acknowledged: Annotated[bool | None, Query()] = None,
    since: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertListResponse:
    """List alerts (newest first) with severity/category/host/ack filters."""
    del user
    filters = [Agent.tenant_id == tenant_id]
    if severity is not None:
        filters.append(Alert.severity == severity)
    if category:
        filters.append(Alert.category == category)
    if host_id:
        filters.append(Alert.host_id == host_id)
    if acknowledged is not None:
        filters.append(Alert.acknowledged.is_(acknowledged))
    if since is not None:
        filters.append(Alert.ts >= normalize_utc(since))

    total = (
        db.scalar(
            select(func.count())
            .select_from(Alert)
            .join(Agent, Alert.host_id == Agent.id)
            .where(*filters)
        )
        or 0
    )
    rows = list(
        db.scalars(
            select(Alert)
            .join(Agent, Alert.host_id == Agent.id)
            .where(*filters)
            .order_by(Alert.ts.desc(), Alert.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return AlertListResponse(
        items=[AlertOut.model_validate(row) for row in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@router.post("/{alert_id}/ack", response_model=AlertAckResponse)
def acknowledge_alert(
    alert_id: str,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
) -> AlertAckResponse:
    """Acknowledge an alert (idempotent)."""
    alert = db.scalar(
        select(Alert)
        .join(Agent, Alert.host_id == Agent.id)
        .where(Alert.id == alert_id, Agent.tenant_id == tenant_id)
    )
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="هشدار پیدا نشد")
    if not alert.acknowledged:
        alert.acknowledged = True
        alert.acknowledged_at = utcnow()
        record_audit(
            db,
            action="alert.ack",
            actor=user.username,
            actor_role=user.role,
            resource_type="alert",
            resource_id=alert.id,
            host_id=alert.host_id,
            detail={"category": alert.category, "severity": alert.severity},
            ip=client_ip(request),
        )
        db.commit()
        db.refresh(alert)
    return AlertAckResponse(alert=AlertOut.model_validate(alert))
