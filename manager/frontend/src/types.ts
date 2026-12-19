export interface User {
  id: number;
  username: string;
  role: string;
  is_active?: boolean;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: User;
}

export interface Agent {
  id: string;
  machine: string;
  os: string;
  os_ver: string;
  ip: string;
  user: string | null;
  agent_version: string;
  first_seen: string;
  last_seen: string;
  online: boolean;
  seconds_since_seen: number;
  events_24h: number;
  open_alerts: number;
}

export interface AgentListResponse {
  items: Agent[];
  total: number;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'warning';

export interface EventItem {
  id: number;
  ts: string;
  host_id: string;
  type: string;
  payload: Record<string, unknown>;
  user?: string | null;
}

export interface EventListResponse {
  items: EventItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertItem {
  id: string;
  ts: string;
  severity: Severity | string;
  category: string;
  host_id: string;
  user: string | null;
  detail: Record<string, unknown>;
  ai_summary: string | null;
  acknowledged: boolean;
  acknowledged_at: string | null;
  notification_status: string;
}

export interface AlertListResponse {
  items: AlertItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertAckResponse {
  ok: boolean;
  alert: AlertItem;
}

export interface AgentDetail extends Agent {
  recent_events: EventItem[];
  active_alerts: AlertItem[];
}

export interface StatsOverview {
  agents: { total: number; online: number; offline: number };
  events: { last_24h: number; total: number };
  alerts: { open: number; critical: number; high: number; medium: number; warning: number };
  timeline: Array<{ ts: string; events: number; alerts: number }>;
}

export type RuleKind = 'match' | 'threshold';
export type RuleAggregate = 'distinct' | 'count' | 'sum';
export type RuleSeverity = 'critical' | 'high' | 'medium' | 'low' | 'warning';

export type ConditionOperator =
  | 'equals'
  | 'not_equals'
  | 'contains'
  | 'not_contains'
  | 'startswith'
  | 'endswith'
  | 'regex'
  | 'in'
  | 'not_in'
  | 'gt'
  | 'gte'
  | 'lt'
  | 'lte'
  | 'exists'
  | 'not_exists';

export type ThresholdOperator = 'gt' | 'gte' | 'lt' | 'lte';

export interface RuleCondition {
  field: string;
  operator?: ConditionOperator;
  value?: unknown;
  case_sensitive?: boolean;
}

export interface RuleDefinition {
  id: string;
  name: string;
  description?: string;
  enabled?: boolean;
  event_type: string;
  category: string;
  severity: RuleSeverity;
  kind?: RuleKind;
  priority?: number;
  conditions?: RuleCondition[];
  cooldown_sec?: number | null;
  aggregate?: RuleAggregate | null;
  field?: string | null;
  group_by?: string | null;
  operator?: ThresholdOperator | null;
  threshold?: number | null;
  threshold_mb?: number | null;
  window_sec?: number | null;
}

export interface RuleItem {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  event_type: string;
  category: string;
  severity: string;
  kind: string;
  priority: number;
  is_builtin: boolean;
  conditions: RuleCondition[];
  definition: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface RuleListResponse {
  items: RuleItem[];
  total: number;
}

export interface RulePatch {
  name?: string;
  description?: string;
  enabled?: boolean;
  severity?: string;
  priority?: number;
  conditions?: RuleCondition[];
}

export interface RuleImportResponse {
  imported: number;
  rules: RuleItem[];
}

export interface RuleExportResponse {
  format: string;
  content: string;
}

export interface RuleResetResponse {
  ok: boolean;
  rules: RuleItem[];
}

export type AIProvider = 'disabled' | 'openai' | 'ollama' | string;

export interface AIAnomalyStatus {
  enabled: boolean;
  method: string;
  interval_sec: number;
  min_samples: number;
  threshold: number;
}

export interface AIDailyReportStatus {
  enabled: boolean;
  hour_utc: number;
}

export interface AIStatus {
  provider: AIProvider;
  enabled: boolean;
  model: string | null;
  base_url: string | null;
  api_key_configured: boolean;
  anomaly: AIAnomalyStatus;
  daily_report: AIDailyReportStatus;
}

export interface IncidentSummary {
  alert_id: string;
  summary: string;
  provider: string;
  model: string;
  cached: boolean;
  events_considered: number;
  generated_at: string;
}

export interface AnomalyItem {
  id: number;
  event_id: number;
  host_id: string;
  ts: string;
  detected_at: string;
  method: string;
  score: number;
  features: Record<string, unknown>;
  reasons: string[];
  alert_id: string | null;
}

export interface AnomalyListResponse {
  items: AnomalyItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AnomalyScanResponse {
  hosts_scanned: number;
  scanned_events: number;
  anomalies_created: number;
  alerts_created: number;
}

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatResponse {
  reply: string;
  provider: string;
  model: string;
  used_context: boolean;
}

export interface DailyReportStats {
  date?: string;
  events: {
    total: number;
    active_hosts: number;
    by_type: Record<string, number>;
    by_host: Record<string, number>;
    timeline?: Array<{ hour: number; events: number; alerts: number }>;
  };
  alerts: {
    total: number;
    open: number;
    acknowledged: number;
    by_severity: Record<string, number>;
    by_category: Record<string, number>;
  };
  anomalies: {
    total: number;
    by_host: Record<string, number>;
  };
  agents: {
    total: number;
  };
}

export interface DailyReport {
  date: string;
  generated_at: string;
  provider: string;
  model: string;
  narrative: string;
  stats: DailyReportStats;
}

export type ActionKind =
  | 'kill_process'
  | 'network_isolate'
  | 'network_restore'
  | 'screen_capture'
  | 'quarantine_file'
  | 'restore_file';

export type ActionStatus =
  | 'pending_confirmation'
  | 'pending'
  | 'delivered'
  | 'completed'
  | 'failed'
  | 'expired'
  | 'cancelled';

export interface ActionItem {
  id: string;
  host_id: string;
  kind: ActionKind | string;
  params: Record<string, unknown>;
  status: ActionStatus | string;
  source: string;
  alert_id: string | null;
  playbook_id: string | null;
  playbook_run_id: number | null;
  requested_by: string;
  requested_role: string;
  confirmed_by: string | null;
  confirmed_at: string | null;
  created_at: string;
  delivered_at: string | null;
  completed_at: string | null;
  expires_at: string | null;
  confirmation_expires_at: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
}

export interface ActionListResponse {
  items: ActionItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ActionCreateRequest {
  host_id: string;
  kind: ActionKind;
  params?: Record<string, unknown>;
  alert_id?: string | null;
}

export interface ActionCreateResponse {
  action: ActionItem;
  confirmation_token: string | null;
  confirmation_expires_at: string | null;
}

export interface ActionConfirmationResponse {
  action: ActionItem;
  confirmation_token: string;
  confirmation_expires_at: string;
}

export interface PlaybookTrigger {
  categories: string[];
  severities: string[];
}

export interface PlaybookActionSpec {
  kind: string;
  params: Record<string, unknown>;
}

export interface PlaybookItem {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  auto_approve: boolean;
  is_builtin: boolean;
  trigger: PlaybookTrigger;
  actions: PlaybookActionSpec[];
  definition: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface PlaybookListResponse {
  items: PlaybookItem[];
  total: number;
}

export interface PlaybookPatch {
  enabled?: boolean;
  priority?: number;
  auto_approve?: boolean;
}

export interface PlaybookImportResponse {
  imported: number;
  ids: string[];
}

export interface PlaybookExportResponse {
  format: string;
  content: string;
  count: number;
}

export interface PlaybookResetResponse {
  restored: number;
}

export interface PlaybookRun {
  id: number;
  playbook_id: string | null;
  playbook_name: string;
  alert_id: string | null;
  host_id: string;
  status: string;
  trigger: string;
  steps: Array<Record<string, unknown>>;
  actions_created: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface PlaybookRunListResponse {
  items: PlaybookRun[];
  total: number;
  limit: number;
  offset: number;
}

export interface PlaybookRunResponse {
  run: PlaybookRun;
  actions: ActionItem[];
}

export interface AuditLogItem {
  id: number;
  ts: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  host_id: string | null;
  outcome: string;
  detail: Record<string, unknown>;
  ip: string | null;
}

export interface AuditListResponse {
  items: AuditLogItem[];
  total: number;
  limit: number;
  offset: number;
}
