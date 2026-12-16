"""Dashboard overview statistics."""

from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import Settings, get_settings
from app.core.utils import utcnow
from app.db.session import get_db
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.event import Event
from app.models.user import User
from app.schemas import (
    StatsAgents,
    StatsAlerts,
    StatsEvents,
    StatsOverview,
    TimelinePoint,
)
from app.services.agent_service import is_online

router = APIRouter(prefix="/api/v1/stats", tags=["stats"])

TIMELINE_HOURS = 24


@router.get("/overview", response_model=StatsOverview)
def overview(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> StatsOverview:
    """Return headline counters and an hourly 24h timeline."""
    del user
    now = utcnow()
    since = now - timedelta(hours=24)

    agents = list(db.scalars(select(Agent)))
    timeout = settings.heartbeat_timeout_sec
    online = sum(1 for a in agents if is_online(a.last_seen, now, timeout))

    events_total = int(db.scalar(select(func.count()).select_from(Event)) or 0)
    events_24h = int(
        db.scalar(select(func.count()).select_from(Event).where(Event.ts >= since)) or 0
    )

    open_alerts = list(db.scalars(select(Alert).where(Alert.acknowledged.is_(False))))
    severity_counts = {sev: 0 for sev in ("critical", "high", "medium", "warning")}
    for alert in open_alerts:
        if alert.severity in severity_counts:
            severity_counts[alert.severity] += 1

    # Hourly buckets (oldest -> newest), aligned to the current hour.
    bucket_start = now.replace(minute=0, second=0, microsecond=0) - timedelta(
        hours=TIMELINE_HOURS - 1
    )
    buckets: dict[datetime, dict[str, int]] = {
        bucket_start + timedelta(hours=i): {"events": 0, "alerts": 0} for i in range(TIMELINE_HOURS)
    }

    def _bucket(ts: datetime) -> datetime | None:
        key = ts.replace(minute=0, second=0, microsecond=0)
        return key if key in buckets else None

    for ts in db.scalars(select(Event.ts).where(Event.ts >= bucket_start)):
        key = _bucket(ts)
        if key is not None:
            buckets[key]["events"] += 1
    for ts in db.scalars(select(Alert.ts).where(Alert.ts >= bucket_start)):
        key = _bucket(ts)
        if key is not None:
            buckets[key]["alerts"] += 1

    timeline = [
        TimelinePoint(ts=key, events=val["events"], alerts=val["alerts"])
        for key, val in buckets.items()
    ]
    return StatsOverview(
        agents=StatsAgents(total=len(agents), online=online, offline=len(agents) - online),
        events=StatsEvents(last_24h=events_24h, total=events_total),
        alerts=StatsAlerts(
            open=len(open_alerts),
            critical=severity_counts["critical"],
            high=severity_counts["high"],
            medium=severity_counts["medium"],
            warning=severity_counts["warning"],
        ),
        timeline=timeline,
    )
