"""Agent presence helpers shared by API routers and the offline sweeper."""

from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.utils import utcnow
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.event import Event


def is_online(last_seen: datetime, now: datetime, timeout_sec: int) -> bool:
    """Return True when the agent checked in within the timeout window."""
    return (now - last_seen).total_seconds() <= timeout_sec


def agent_activity_counts(
    db: Session, host_ids: list[str], now: datetime | None = None
) -> tuple[dict[str, int], dict[str, int]]:
    """Return (events in last 24h, open alerts) keyed by host id."""
    if not host_ids:
        return {}, {}
    since = (now or utcnow()) - timedelta(hours=24)
    event_rows = db.execute(
        select(Event.host_id, func.count(Event.id))
        .where(Event.host_id.in_(host_ids), Event.ts >= since)
        .group_by(Event.host_id)
    ).all()
    alert_rows = db.execute(
        select(Alert.host_id, func.count(Alert.id))
        .where(Alert.host_id.in_(host_ids), Alert.acknowledged.is_(False))
        .group_by(Alert.host_id)
    ).all()
    events = {row[0]: int(row[1]) for row in event_rows}
    alerts = {row[0]: int(row[1]) for row in alert_rows}
    return events, alerts


def agent_to_dict(
    agent: Agent,
    *,
    now: datetime,
    timeout_sec: int,
    events_24h: int = 0,
    open_alerts: int = 0,
) -> dict:
    """Serialize an Agent ORM row with computed presence/activity fields."""
    return {
        "id": agent.id,
        "machine": agent.machine,
        "os": agent.os,
        "os_ver": agent.os_ver,
        "ip": agent.ip,
        "user": agent.user,
        "agent_version": agent.agent_version,
        "first_seen": agent.first_seen,
        "last_seen": agent.last_seen,
        "online": is_online(agent.last_seen, now, timeout_sec),
        "seconds_since_seen": max(0, int((now - agent.last_seen).total_seconds())),
        "events_24h": events_24h,
        "open_alerts": open_alerts,
    }


def sweep_offline_agents(db: Session, timeout_sec: int, now: datetime | None = None) -> int:
    """Mark agents without a recent heartbeat as offline; return rows updated."""
    current = now or utcnow()
    cutoff = current - timedelta(seconds=timeout_sec)
    result = db.execute(
        update(Agent)
        .where(Agent.last_seen < cutoff, Agent.is_online.is_(True))
        .values(is_online=False)
    )
    db.commit()
    return int(result.rowcount or 0)
