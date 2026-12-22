import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { App } from '../App';
import { AuthProvider } from '../context/AuthContext';
import { TOKEN_STORAGE_KEY, USER_STORAGE_KEY } from '../lib/api';
import type {
  ActionItem,
  Agent,
  AgentDetail,
  AlertItem,
  AuditLogItem,
  EventItem,
  PlaybookItem,
  PlaybookRun,
  RuleItem,
  StatsOverview,
  User,
} from '../types';

export const testUser: User = {
  id: 1,
  username: 'admin',
  role: 'admin',
  is_active: true,
};

export function seedAuth(token = 'test-token', user: User = testUser): void {
  window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function renderApp(initialPath = '/') {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}

export interface MockRequest {
  url: URL;
  method: string;
  body: unknown;
  headers: Headers;
}

export interface MockResult {
  status?: number;
  body?: unknown;
  rawBody?: string;
  contentType?: string;
}

export type RouteHandler = (request: MockRequest) => MockResult | undefined;

export function mockFetch(handler: RouteHandler) {
  const calls: MockRequest[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers as HeadersInit | undefined);
    let body: unknown;
    if (typeof init?.body === 'string') {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    const request: MockRequest = { url, method, body, headers };
    calls.push(request);
    const result = handler(request);
    if (!result) {
      return new Response(JSON.stringify({ detail: `Unhandled ${method} ${url.pathname}` }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    const status = result.status ?? 200;
    if (status === 204) return new Response(null, { status });
    const text = result.rawBody ?? JSON.stringify(result.body ?? {});
    return new Response(text, {
      status,
      headers: { 'Content-Type': result.contentType ?? 'application/json' },
    });
  });
  vi.stubGlobal('fetch', fn);
  return { fn, calls };
}

/** Answer GET /auth/me for a seeded session so the AuthProvider bootstrap succeeds. */
export function withMe(handler: RouteHandler, user: User = testUser): RouteHandler {
  return (request) => {
    if (request.method === 'GET' && request.url.pathname === '/api/v1/auth/me') {
      return { body: user };
    }
    return handler(request);
  };
}

export const sampleAgent: Agent = {
  id: 'PC-OFFICE-01',
  machine: 'OFFICE-PC',
  os: 'windows',
  os_ver: '10.0.22631',
  ip: '192.168.1.10',
  user: 'ali',
  agent_version: '0.1.0',
  first_seen: '2026-12-15T08:00:00Z',
  last_seen: '2026-12-16T09:00:00Z',
  online: true,
  seconds_since_seen: 12,
  events_24h: 120,
  open_alerts: 2,
};

export const sampleEvent: EventItem = {
  id: 1,
  ts: '2026-12-16T09:00:00Z',
  host_id: 'PC-OFFICE-01',
  type: 'process.suspicious',
  payload: { pid: 42, name: 'evil.exe', cmdline: 'evil -enc' },
  user: 'ali',
};

export const sampleAlert: AlertItem = {
  id: 'ALT-20261216-ABC123',
  ts: '2026-12-16T09:01:00Z',
  severity: 'high',
  category: 'SUSPICIOUS_PROC',
  host_id: 'PC-OFFICE-01',
  user: 'ali',
  detail: { pid: 42, name: 'evil.exe' },
  ai_summary: null,
  acknowledged: false,
  acknowledged_at: null,
  notification_status: 'dry_run',
};

export const sampleRule: RuleItem = {
  id: 'sensitive-file-change',
  name: 'تغییر فایل حساس',
  description: 'تغییر در فایل‌های حساس سیستم',
  enabled: true,
  event_type: 'fim.event',
  category: 'SENSITIVE_FILE_CHANGE',
  severity: 'critical',
  kind: 'match',
  priority: 30,
  is_builtin: true,
  conditions: [{ field: 'sensitive', operator: 'equals', value: true, case_sensitive: false }],
  definition: {
    id: 'sensitive-file-change',
    name: 'تغییر فایل حساس',
    description: 'تغییر در فایل‌های حساس سیستم',
    enabled: true,
    event_type: 'fim.event',
    category: 'SENSITIVE_FILE_CHANGE',
    severity: 'critical',
    kind: 'match',
    priority: 30,
    conditions: [{ field: 'sensitive', operator: 'equals', value: true, case_sensitive: false }],
  },
  created_at: '2026-12-16T08:00:00Z',
  updated_at: '2026-12-16T08:00:00Z',
};

export const sampleThresholdRule: RuleItem = {
  id: 'port-scan',
  name: 'اسکن پورت',
  description: 'بیش از ۱۰ پورت متمایز در ۵ ثانیه',
  enabled: true,
  event_type: 'network.connection',
  category: 'PORT_SCAN',
  severity: 'high',
  kind: 'threshold',
  priority: 25,
  is_builtin: true,
  conditions: [],
  definition: {
    id: 'port-scan',
    name: 'اسکن پورت',
    description: 'بیش از ۱۰ پورت متمایز در ۵ ثانیه',
    enabled: true,
    event_type: 'network.connection',
    category: 'PORT_SCAN',
    severity: 'high',
    kind: 'threshold',
    priority: 25,
    conditions: [],
    aggregate: 'distinct',
    field: 'port',
    group_by: 'source_ip',
    operator: 'gt',
    threshold: 10,
    window_sec: 5,
  },
  created_at: '2026-12-16T08:00:00Z',
  updated_at: '2026-12-16T08:00:00Z',
};

export const sampleAgentDetail: AgentDetail = {
  ...sampleAgent,
  recent_events: [sampleEvent],
  active_alerts: [sampleAlert],
};

export const sampleStats: StatsOverview = {
  agents: { total: 3, online: 2, offline: 1 },
  events: { last_24h: 150, total: 900 },
  alerts: { open: 4, critical: 1, high: 2, medium: 1, warning: 0 },
  timeline: [
    { ts: '2026-12-16T08:00:00Z', events: 10, alerts: 1 },
    { ts: '2026-12-16T09:00:00Z', events: 25, alerts: 3 },
  ],
};

export const sampleAction: ActionItem = {
  id: 'act_0123456789abcdef',
  host_id: 'PC-OFFICE-01',
  kind: 'kill_process',
  params: { pid: 4242 },
  status: 'pending_confirmation',
  source: 'manual',
  alert_id: null,
  playbook_id: null,
  playbook_run_id: null,
  requested_by: 'admin',
  requested_role: 'admin',
  confirmed_by: null,
  confirmed_at: null,
  created_at: '2026-12-16T09:10:00Z',
  delivered_at: null,
  completed_at: null,
  expires_at: '2026-12-16T09:20:00Z',
  confirmation_expires_at: '2026-12-16T09:15:00Z',
  result: null,
  error: null,
};

export const sampleCompletedAction: ActionItem = {
  ...sampleAction,
  id: 'act_fedcba9876543210',
  kind: 'network_isolate',
  params: { allow_manager: true },
  status: 'completed',
  confirmed_by: 'admin',
  confirmed_at: '2026-12-16T09:12:00Z',
  delivered_at: '2026-12-16T09:12:05Z',
  completed_at: '2026-12-16T09:12:08Z',
  result: { isolated: true, rules: ['Sentinel-Isolate-Block'] },
};

export const samplePlaybook: PlaybookItem = {
  id: 'auto-isolate-critical',
  name: 'ایزوله خودکار هشدارهای بحرانی',
  description: 'با فعال‌سازی، Agentهای دارای هشدار بحرانی به‌صورت خودکار ایزوله می‌شوند.',
  enabled: false,
  priority: 100,
  auto_approve: true,
  is_builtin: true,
  trigger: { categories: ['SUSPICIOUS_PROC'], severities: ['critical'] },
  actions: [{ kind: 'network_isolate', params: { allow_manager: true } }],
  definition: {},
  created_at: '2026-12-16T08:00:00Z',
  updated_at: '2026-12-16T08:00:00Z',
};

export const samplePlaybookRun: PlaybookRun = {
  id: 7,
  playbook_id: 'auto-isolate-critical',
  playbook_name: 'ایزوله خودکار هشدارهای بحرانی',
  alert_id: null,
  host_id: 'PC-OFFICE-01',
  status: 'completed',
  trigger: 'manual',
  steps: [{ step: 1, kind: 'network_isolate', status: 'created' }],
  actions_created: 1,
  error: null,
  started_at: '2026-12-16T09:30:00Z',
  finished_at: '2026-12-16T09:30:01Z',
};

export const sampleAuditLog: AuditLogItem = {
  id: 11,
  ts: '2026-12-16T09:10:00Z',
  actor: 'admin',
  actor_role: 'admin',
  action: 'action.create',
  resource_type: 'agent_action',
  resource_id: 'act_0123456789abcdef',
  host_id: 'PC-OFFICE-01',
  outcome: 'success',
  detail: { kind: 'kill_process' },
  ip: '127.0.0.1',
};
