"""Read-only events endpoint for the dashboard."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_tenant_id
from app.core.utils import normalize_utc
from app.db.session import get_db
from app.models.agent import Agent
from app.models.event import Event
from app.models.user import User
from app.schemas import EventListResponse, EventOut

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.get("", response_model=EventListResponse)
def list_events(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    type: Annotated[str | None, Query(max_length=64)] = None,
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
    order: Annotated[Literal["asc", "desc"], Query()] = "desc",
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EventListResponse:
    """List telemetry events with host/type/time filters."""
    del user
    filters = []
    if host_id:
        filters.append(Event.host_id == host_id)
    if type:
        filters.append(Event.type == type)
    if since is not None:
        filters.append(Event.ts >= normalize_utc(since))
    if until is not None:
        filters.append(Event.ts <= normalize_utc(until))

    total = (
        db.scalar(
            select(func.count())
            .select_from(Event)
            .join(Agent, Event.host_id == Agent.id)
            .where(Agent.tenant_id == tenant_id, *filters)
        )
        or 0
    )
    ordering = Event.ts.asc() if order == "asc" else Event.ts.desc()
    rows = list(
        db.scalars(
            select(Event)
            .join(Agent, Event.host_id == Agent.id)
            .where(Agent.tenant_id == tenant_id, *filters)
            .order_by(ordering, Event.id.asc() if order == "asc" else Event.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return EventListResponse(
        items=[EventOut.model_validate(row) for row in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )
