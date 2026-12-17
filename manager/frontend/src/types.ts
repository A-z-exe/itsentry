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
