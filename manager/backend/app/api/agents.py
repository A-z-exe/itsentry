"""Agent ingest (heartbeat, events) and user-facing agent endpoints."""

import logging
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import (
    AgentPrincipal,
    ensure_host_allowed,
    get_action_hub,
    get_agent_principal,
    get_alert_engine,
    get_current_user,
    get_notifier,
    get_registration_tenant_id,
    get_tenant_id,
)
from app.core.config import Settings, get_settings
from app.core.utils import normalize_utc, utcnow
from app.db.session import get_db
from app.engines.alert_engine import AlertEngine
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.event import Event
from app.models.user import User
from app.schemas import (
    AgentDetail,
    AgentListResponse,
    AgentOut,
    AlertBrief,
    AlertOut,
    EventOut,
    EventsIngestRequest,
    EventsIngestResponse,
    HeartbeatRequest,
    HeartbeatResponse,
)
from app.services.action_service import pending_actions_for_host
from app.services.agent_service import agent_activity_counts, agent_to_dict
from app.services.playbook_service import run_matching_playbooks
from app.services.telegram import TelegramNotifier
from app.services.ws_hub import ActionHub

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/agents", tags=["agents"])


def _extract_user(payload: dict) -> str | None:
    value = payload.get("username") or payload.get("user")
    if isinstance(value, str) and value.strip():
        return value.strip()[:128]
    return None


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    body: HeartbeatRequest,
    principal: Annotated[AgentPrincipal, Depends(get_agent_principal)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    tenant_id: Annotated[str, Depends(get_registration_tenant_id)],
) -> HeartbeatResponse:
    """Register or refresh an agent's presence (upsert)."""
    ensure_host_allowed(principal, body.host_id)
    now = utcnow()
    agent = db.get(Agent, body.host_id)
    if agent is None:
        agent = Agent(
            id=body.host_id,
            tenant_id=tenant_id,
            machine=body.machine or body.host_id,
            os=body.os,
            os_ver=body.os_ver,
            ip=body.ip,
            user=body.user,
            agent_version=body.agent_version,
            first_seen=now,
        )
        db.add(agent)
    else:
        if body.machine:
            agent.machine = body.machine
        if body.os:
            agent.os = body.os
        if body.os_ver:
            agent.os_ver = body.os_ver
        if body.ip:
            agent.ip = body.ip
        if body.user is not None:
            agent.user = body.user
        if body.agent_version:
            agent.agent_version = body.agent_version
    agent.last_seen = now
    agent.is_online = True
    pending = pending_actions_for_host(
        db, host_id=body.host_id, settings=settings, mark_delivered=False
    )
    db.commit()
    logger.info(
        "Agent heartbeat received",
        extra={"extra_fields": {"host_id": body.host_id, "mode": principal.mode}},
    )
    return HeartbeatResponse(
        host_id=agent.id,
        server_time=now,
        next_heartbeat_sec=settings.heartbeat_timeout_sec // 4 or 30,
        pending_actions=len(pending),
    )


@router.post("/events", response_model=EventsIngestResponse)
async def ingest_events(
    body: EventsIngestRequest,
    principal: Annotated[AgentPrincipal, Depends(get_agent_principal)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
    notifier: Annotated[TelegramNotifier, Depends(get_notifier)],
    settings: Annotated[Settings, Depends(get_settings)],
    hub: Annotated[ActionHub, Depends(get_action_hub)],
) -> EventsIngestResponse:
    """Store a batch of events and run the alert engine over each one."""
    ensure_host_allowed(principal, body.host_id)
    agent = db.get(Agent, body.host_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent ناشناخته است؛ ابتدا heartbeat ارسال کنید",
        )

    now = utcnow()
    created: list[AlertBrief] = []
    for item in body.events:
        ts = normalize_utc(item.ts) or now
        user = _extract_user(item.payload)
        db.add(
            Event(
                ts=ts,
                host_id=body.host_id,
                type=item.type,
                payload=item.payload,
                user=user,
            )
        )
        draft = engine.evaluate(
            host_id=body.host_id,
            event_type=item.type,
            payload=item.payload,
            user=user,
            ts=ts,
        )
        if draft is None:
            continue
        alert = Alert(
            id=draft.id,
            ts=draft.ts,
            severity=draft.severity,
            category=draft.category,
            host_id=draft.host_id,
            user=draft.user,
            detail=draft.detail,
            notification_status="pending",
        )
        db.add(alert)
        db.flush()
        alert.notification_status = await notifier.send_alert(alert)
        run_matching_playbooks(db, alert=alert, settings=settings, hub=hub)
        created.append(AlertBrief(id=alert.id, category=alert.category, severity=alert.severity))

    db.commit()
    return EventsIngestResponse(accepted=len(body.events), alerts_created=created)


@router.get("", response_model=AgentListResponse)
def list_agents(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    status_filter: Annotated[Literal["online", "offline"] | None, Query(alias="status")] = None,
    search: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AgentListResponse:
    """List agents with presence, activity counts and optional filters."""
    del user  # authenticated by dependency
    now = utcnow()
    timeout = settings.heartbeat_timeout_sec
    cutoff = now - timedelta(seconds=timeout)

    filters = [Agent.tenant_id == tenant_id]
    if status_filter == "online":
        filters.append(Agent.last_seen >= cutoff)
    elif status_filter == "offline":
        filters.append(Agent.last_seen < cutoff)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        filters.append(
            or_(
                Agent.id.ilike(pattern, escape="\\"),
                Agent.machine.ilike(pattern, escape="\\"),
                Agent.os.ilike(pattern, escape="\\"),
                Agent.user.ilike(pattern, escape="\\"),
            )
        )

    total = db.scalar(select(func.count()).select_from(Agent).where(*filters)) or 0
    agents = list(
        db.scalars(
            select(Agent)
            .where(*filters)
            .order_by(Agent.last_seen.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    events_map, alerts_map = agent_activity_counts(db, [a.id for a in agents], now)
    items = [
        AgentOut(
            **agent_to_dict(
                a,
                now=now,
                timeout_sec=timeout,
                events_24h=events_map.get(a.id, 0),
                open_alerts=alerts_map.get(a.id, 0),
            )
        )
        for a in agents
    ]
    return AgentListResponse(items=items, total=int(total))


@router.get("/{host_id}", response_model=AgentDetail)
def get_agent(
    host_id: str,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
) -> AgentDetail:
    """Return one agent with its 10 latest events and open alerts."""
    del user
    agent = db.get(Agent, host_id)
    if agent is None or agent.tenant_id != tenant_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent پیدا نشد")
    now = utcnow()
    events_map, alerts_map = agent_activity_counts(db, [agent.id], now)
    base = agent_to_dict(
        agent,
        now=now,
        timeout_sec=settings.heartbeat_timeout_sec,
        events_24h=events_map.get(agent.id, 0),
        open_alerts=alerts_map.get(agent.id, 0),
    )
    recent_events = list(
        db.scalars(
            select(Event).where(Event.host_id == host_id).order_by(Event.ts.desc()).limit(10)
        )
    )
    active_alerts = list(
        db.scalars(
            select(Alert)
            .where(Alert.host_id == host_id, Alert.acknowledged.is_(False))
            .order_by(Alert.ts.desc())
            .limit(20)
        )
    )
    return AgentDetail(
        **base,
        recent_events=[EventOut.model_validate(e) for e in recent_events],
        active_alerts=[AlertOut.model_validate(a) for a in active_alerts],
    )
