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
    tenant_id: str = "default"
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
    pending_actions: int = 0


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


# --------------------------------------------------------------------------- response actions
ActionKindLiteral = Literal[
    "kill_process",
    "network_isolate",
    "network_restore",
    "screen_capture",
    "quarantine_file",
    "restore_file",
]


class ActionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: HostId
    kind: ActionKindLiteral
    params: dict[str, Any] = Field(default_factory=dict)
    alert_id: str | None = Field(default=None, max_length=32)


class ActionConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=8, max_length=256)


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    host_id: str
    kind: str
    params: dict[str, Any]
    status: str
    source: str
    alert_id: str | None = None
    playbook_id: str | None = None
    playbook_run_id: int | None = None
    requested_by: str
    requested_role: str
    confirmed_by: str | None = None
    confirmed_at: datetime | None = None
    created_at: datetime
    delivered_at: datetime | None = None
    completed_at: datetime | None = None
    expires_at: datetime | None = None
    confirmation_expires_at: datetime | None = None
    result: dict[str, Any] | None = None
    error: str | None = None


class ActionCreateResponse(BaseModel):
    action: ActionOut
    confirmation_token: str | None = None
    confirmation_expires_at: datetime | None = None


class ActionConfirmationResponse(BaseModel):
    action: ActionOut
    confirmation_token: str
    confirmation_expires_at: datetime


class ActionListResponse(BaseModel):
    items: list[ActionOut]
    total: int
    limit: int
    offset: int


class AgentActionOut(BaseModel):
    id: str
    kind: str
    params: dict[str, Any]
    alert_id: str | None = None
    playbook_id: str | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None


class PendingActionsResponse(BaseModel):
    host_id: str
    actions: list[AgentActionOut]


class AgentActionResultRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["completed", "failed"]
    result: dict[str, Any] = Field(default_factory=dict)
    error: str | None = Field(default=None, max_length=2000)


# --------------------------------------------------------------------------- playbooks
class PlaybookOut(BaseModel):
    id: str
    name: str
    description: str
    enabled: bool
    priority: int
    auto_approve: bool
    is_builtin: bool
    trigger: dict[str, Any]
    actions: list[dict[str, Any]]
    definition: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class PlaybookListResponse(BaseModel):
    items: list[PlaybookOut]
    total: int


class PlaybookPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=-1000, le=1000)
    auto_approve: bool | None = None


class PlaybookImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=200_000)
    format: Literal["auto", "yaml", "json"] = "auto"
    overwrite: bool = False


class PlaybookImportResponse(BaseModel):
    imported: int
    ids: list[str]


class PlaybookExportResponse(BaseModel):
    format: str
    content: str
    count: int


class PlaybookResetResponse(BaseModel):
    restored: int


class PlaybookRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    playbook_id: str | None = None
    playbook_name: str
    alert_id: str | None = None
    host_id: str
    status: str
    trigger: str
    steps: list[dict[str, Any]]
    actions_created: int
    error: str | None = None
    started_at: datetime
    finished_at: datetime | None = None


class PlaybookRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: HostId
    alert_id: str | None = Field(default=None, max_length=32)


class PlaybookRunResponse(BaseModel):
    run: PlaybookRunOut
    actions: list[ActionOut]


class PlaybookRunListResponse(BaseModel):
    items: list[PlaybookRunOut]
    total: int
    limit: int
    offset: int


# --------------------------------------------------------------------------- audit log
class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    actor: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str | None = None
    host_id: str | None = None
    outcome: str
    detail: dict[str, Any]
    ip: str | None = None


class AuditListResponse(BaseModel):
    items: list[AuditLogOut]
    total: int
    limit: int
    offset: int


# --------------------------------------------------------------- Phase 5: tenants / RBAC
TenantId = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        pattern=r"^[a-z][a-z0-9_-]{1,63}$",
        min_length=2,
        max_length=64,
    ),
]
RoleName = Literal["admin", "analyst", "auditor", "viewer"]


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: TenantId
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    is_active: bool = True


class TenantPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    is_active: bool | None = None


class TenantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str
    is_active: bool
    created_at: datetime
    agents_count: int = 0
    users_count: int = 0


class TenantListResponse(BaseModel):
    items: list[TenantOut]
    total: int


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,64}$")
    password: str = Field(min_length=8, max_length=128)
    role: RoleName = "analyst"
    tenant_id: TenantId = "default"
    is_active: bool = True


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: RoleName | None = None
    password: str | None = Field(default=None, min_length=8, max_length=128)
    tenant_id: TenantId | None = None
    is_active: bool | None = None


class UserListResponse(BaseModel):
    items: list[UserOut]
    total: int


class RoleOut(BaseModel):
    role: str
    description: str
    permissions: list[str]


class RbacMatrixResponse(BaseModel):
    roles: list[RoleOut]
    permissions: list[str]
    current_role: str
    current_permissions: list[str]


# --------------------------------------------------------------------------- Phase 5: threat intel
IndicatorType = Literal["ip", "domain", "hash", "url", "unknown"]
ThreatIntelSource = Literal["abuseipdb", "virustotal"]


class ThreatIntelLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(min_length=1, max_length=500)
    sources: list[ThreatIntelSource] | None = Field(default=None, max_length=2)
    force: bool = False


class ThreatIntelSourceResult(BaseModel):
    source: str
    status: Literal["ok", "disabled", "not_applicable", "error"]
    verdict: Literal["malicious", "suspicious", "clean", "unknown"] = "unknown"
    score: float = 0.0
    malicious: int = 0
    total: int = 0
    detail: str = ""
    cached: bool = False


class ThreatIntelLookupResponse(BaseModel):
    indicator: str
    indicator_type: IndicatorType
    configured: bool
    verdict: Literal["malicious", "suspicious", "clean", "unknown"]
    score: float
    summary: str
    results: list[ThreatIntelSourceResult]
    checked_at: datetime


class ThreatIntelStatusResponse(BaseModel):
    enabled: bool
    configured_sources: list[str]
    available: bool
    cache_ttl_sec: int
    cache_entries: int


class ThreatIntelCacheOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    indicator: str
    source: str
    indicator_type: str
    verdict: str
    score: float
    malicious_count: int
    total_count: int
    checked_at: datetime


class ThreatIntelCacheListResponse(BaseModel):
    items: list[ThreatIntelCacheOut]
    total: int


# --------------------------------------------------------------------------- Phase 5: YARA
class YaraRuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=500)
    source: str = Field(min_length=1, max_length=100_000)
    enabled: bool = True
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    tags: list[str] = Field(default_factory=list, max_length=20)


class YaraRulePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=500)
    source: str | None = Field(default=None, min_length=1, max_length=100_000)
    enabled: bool | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    tags: list[str] | None = Field(default=None, max_length=20)


class YaraRuleOut(BaseModel):
    id: str
    name: str
    description: str
    source: str
    enabled: bool
    severity: str
    tags: list[str]
    is_builtin: bool
    rule_names: list[str]
    created_at: datetime
    updated_at: datetime


class YaraRuleListResponse(BaseModel):
    items: list[YaraRuleOut]
    total: int


class YaraScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(max_length=4_000_000)
    encoding: Literal["utf-8", "base64"] = "utf-8"
    rule_ids: list[str] | None = Field(default=None, max_length=200)


class YaraMatchOut(BaseModel):
    rule_id: str
    rule: str
    tags: list[str]
    severity: str
    meta: dict[str, Any]
    matched_strings: list[str]


class YaraScanResponse(BaseModel):
    scanned_bytes: int
    rules_evaluated: int
    matched: list[YaraMatchOut]
    matches_count: int


# ---------------------------------------------------------- Phase 5: compliance / MITRE
ComplianceFramework = Literal["iso27001", "gdpr"]


class ComplianceReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: ComplianceFramework = "iso27001"
    since: datetime | None = None
    until: datetime | None = None


class ComplianceControlOut(BaseModel):
    id: str
    title: str
    status: Literal["implemented", "partial", "not_applicable"]
    evidence: str


class ComplianceMetrics(BaseModel):
    agents: int
    events: int
    alerts: int
    open_alerts: int
    audit_events: int
    rules: int
    yara_rules: int
    users: int


class ComplianceSummaryResponse(BaseModel):
    framework: str
    framework_name: str
    organization: str
    generated_at: datetime
    controls: list[ComplianceControlOut]
    metrics: ComplianceMetrics
    compliance_score: int


class ComplianceFrameworkOut(BaseModel):
    id: str
    name: str
    description: str
    controls_count: int


class MitreTechniqueOut(BaseModel):
    id: str
    name: str
    tactic: str
    description: str


class MitreMappingOut(BaseModel):
    key: str
    techniques: list[MitreTechniqueOut]


class MitreSummaryResponse(BaseModel):
    total_alerts: int
    mapped_alerts: int
    coverage_percent: float
    tactics: dict[str, int]
    techniques: list[dict[str, Any]]
    catalog: list[MitreMappingOut]
