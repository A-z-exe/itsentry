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
