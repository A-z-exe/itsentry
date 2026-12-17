"""Pydantic request/response schemas for the Sentinel API."""

import json
import re
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

HOST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
EVENT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]+)+$")
MAX_PAYLOAD_CHARS = 16_384

HostId = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=HOST_ID_PATTERN.pattern, max_length=64),
]
EventType = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=EVENT_TYPE_PATTERN.pattern, max_length=64),
]


# --------------------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
    is_active: bool


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class AgentTokenRequest(BaseModel):
    host_id: HostId
    api_key: str = Field(min_length=1, max_length=512)


class AgentTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


# --------------------------------------------------------------------------- agents
class HeartbeatRequest(BaseModel):
    host_id: HostId
    machine: str = Field(default="", max_length=255)
    os: str = Field(default="", max_length=64)
    os_ver: str = Field(default="", max_length=128)
    ip: str = Field(default="", max_length=64)
    uptime_sec: int | None = Field(default=None, ge=0)
    agent_version: str = Field(default="", max_length=32)
    user: str | None = Field(default=None, max_length=128)


class HeartbeatResponse(BaseModel):
    ok: bool = True
    host_id: str
    server_time: datetime
    next_heartbeat_sec: int


class AgentOut(BaseModel):
    id: str
    machine: str
    os: str
    os_ver: str
    ip: str
    user: str | None
    agent_version: str
    first_seen: datetime
    last_seen: datetime
    online: bool
    seconds_since_seen: int
    events_24h: int
    open_alerts: int


class AgentListResponse(BaseModel):
    items: list[AgentOut]
    total: int


# --------------------------------------------------------------------------- events
class EventIn(BaseModel):
    ts: datetime | None = None
    type: EventType
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def _payload_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
        if len(encoded) > MAX_PAYLOAD_CHARS:
            raise ValueError(f"payload exceeds {MAX_PAYLOAD_CHARS} characters")
        return value


class EventsIngestRequest(BaseModel):
    host_id: HostId
    events: list[EventIn] = Field(min_length=1, max_length=100)


class AlertBrief(BaseModel):
    id: str
    category: str
    severity: str


class EventsIngestResponse(BaseModel):
    accepted: int
    alerts_created: list[AlertBrief]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    host_id: str
    type: str
    payload: dict[str, Any]
    user: str | None = None


class EventListResponse(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


# --------------------------------------------------------------------------- alerts
class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ts: datetime
    severity: str
    category: str
    host_id: str
    user: str | None
    detail: dict[str, Any]
    ai_summary: str | None
    acknowledged: bool
    acknowledged_at: datetime | None
    notification_status: str


class AlertListResponse(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertAckResponse(BaseModel):
    ok: bool = True
    alert: AlertOut


class AgentDetail(AgentOut):
    recent_events: list[EventOut] = Field(default_factory=list)
    active_alerts: list[AlertOut] = Field(default_factory=list)


# --------------------------------------------------------------------------- rules
class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str
    enabled: bool
    event_type: str
    category: str
    severity: str
    kind: str
    priority: int
    is_builtin: bool
    conditions: list[dict[str, Any]] = Field(default_factory=list)
    definition: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class RuleListResponse(BaseModel):
    items: list[RuleOut]
    total: int


class RulePatch(BaseModel):
    """Partial update: only supplied keys override the current definition."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    severity: str | None = None
    priority: int | None = Field(default=None, ge=-1000, le=1000)
    conditions: list[dict[str, Any]] | None = None


class RuleImportRequest(BaseModel):
    content: str = Field(min_length=1, max_length=500_000)
    format: Literal["auto", "yaml", "json"] = "auto"
    replace: bool = False


class RuleImportResponse(BaseModel):
    imported: int
    rules: list[RuleOut]


class RuleExportResponse(BaseModel):
    format: Literal["yaml", "json"]
    content: str


class RuleResetResponse(BaseModel):
    ok: bool = True
    rules: list[RuleOut]


# --------------------------------------------------------------------------- stats
class StatsAgents(BaseModel):
    total: int
    online: int
    offline: int


class StatsEvents(BaseModel):
    last_24h: int
    total: int


class StatsAlerts(BaseModel):
    open: int
    critical: int
    high: int
    medium: int
    warning: int


class TimelinePoint(BaseModel):
    ts: datetime
    events: int
    alerts: int


class StatsOverview(BaseModel):
    agents: StatsAgents
    events: StatsEvents
    alerts: StatsAlerts
    timeline: list[TimelinePoint]


class HealthResponse(BaseModel):
    status: str
    version: str
    database: str
    telegram: str


# --------------------------------------------------------------------------- ai
class IncidentSummaryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    force: bool = False


class IncidentSummaryResponse(BaseModel):
    alert_id: str
    summary: str
    provider: str
    model: str
    cached: bool
    events_considered: int
    generated_at: datetime


class AnomalyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: int
    host_id: str
    ts: datetime
    detected_at: datetime
    method: str
    score: float
    features: dict[str, Any]
    reasons: list[str]
    alert_id: str | None


class AnomalyListResponse(BaseModel):
    items: list[AnomalyOut]
    total: int
    limit: int
    offset: int


class AnomalyScanResponse(BaseModel):
    hosts_scanned: int
    scanned_events: int
    anomalies_created: int
    alerts_created: int


class AIStatusResponse(BaseModel):
    provider: str
    enabled: bool
    model: str | None
    base_url: str | None
    api_key_configured: bool
    anomaly: dict[str, Any]
    daily_report: dict[str, Any]


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=2000)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=4000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=20)
    use_context: bool = True


class ChatResponse(BaseModel):
    reply: str
    provider: str
    model: str
    used_context: bool


class DailyReportOut(BaseModel):
    date: date
    generated_at: datetime
    provider: str
    model: str
    narrative: str
    stats: dict[str, Any]
