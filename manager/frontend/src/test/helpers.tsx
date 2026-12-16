import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { App } from '../App';
import { AuthProvider } from '../context/AuthContext';
import { TOKEN_STORAGE_KEY, USER_STORAGE_KEY } from '../lib/api';
import type { Agent, AgentDetail, AlertItem, EventItem, StatsOverview, User } from '../types';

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
    return new Response(text, { status, headers: { 'Content-Type': 'application/json' } });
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
