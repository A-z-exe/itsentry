import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  API_BASE,
  ApiError,
  UNAUTHORIZED_EVENT,
  api,
  buildQuery,
  clearSession,
  errorMessage,
  getStoredToken,
  getStoredUser,
  storeSession,
} from './api';
import { mockFetch, seedAuth, testUser } from '../test/helpers';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('session storage', () => {
  it('stores, reads and clears the session', () => {
    expect(getStoredToken()).toBeNull();
    expect(getStoredUser()).toBeNull();
    storeSession('tok', testUser);
    expect(getStoredToken()).toBe('tok');
    expect(getStoredUser()).toEqual(testUser);
    clearSession();
    expect(getStoredToken()).toBeNull();
    expect(getStoredUser()).toBeNull();
  });

  it('survives malformed or unavailable storage', () => {
    window.localStorage.setItem('sentinel_user', '{bad json');
    expect(getStoredUser()).toBeNull();
    window.localStorage.setItem('sentinel_user', JSON.stringify({ username: 'x' }));
    expect(getStoredUser()).toBeNull();

    const getItem = vi.spyOn(window.localStorage, 'getItem').mockImplementation(() => {
      throw new Error('denied');
    });
    const setItem = vi.spyOn(window.localStorage, 'setItem').mockImplementation(() => {
      throw new Error('denied');
    });
    const removeItem = vi.spyOn(window.localStorage, 'removeItem').mockImplementation(() => {
      throw new Error('denied');
    });
    expect(getStoredToken()).toBeNull();
    expect(getStoredUser()).toBeNull();
    expect(() => storeSession('t', testUser)).not.toThrow();
    expect(() => clearSession()).not.toThrow();
    getItem.mockRestore();
    setItem.mockRestore();
    removeItem.mockRestore();
  });
});

describe('buildQuery', () => {
  it('encodes defined values and skips empty ones', () => {
    expect(buildQuery({})).toBe('');
    expect(buildQuery({ a: 1, b: 'x y', c: undefined, d: null, e: '' })).toBe('?a=1&b=x+y');
  });
});

describe('request handling', () => {
  it('logs in without an Authorization header', async () => {
    const fetchMock = mockFetch((request) => {
      expect(request.method).toBe('POST');
      expect(request.url.pathname).toBe('/api/v1/auth/login');
      expect(request.body).toEqual({ username: 'admin', password: 'secret' });
      return {
        body: {
          access_token: 'jwt',
          token_type: 'bearer',
          expires_in: 3600,
          user: testUser,
        },
      };
    });
    const result = await api.login('admin', 'secret');
    expect(result.access_token).toBe('jwt');
    expect(fetchMock.fn).toHaveBeenCalledTimes(1);
    expect(fetchMock.calls[0].headers.get('Authorization')).toBeNull();
  });

  it('sends the bearer token and JSON content type', async () => {
    seedAuth('my-token');
    const fetchMock = mockFetch((request) => {
      expect(request.url.pathname).toBe('/api/v1/alerts/ALT-1/ack');
      expect(request.method).toBe('POST');
      expect(request.headers.get('Authorization')).toBe('Bearer my-token');
      expect(request.headers.get('Accept')).toBe('application/json');
      return { body: { ok: true, alert: { id: 'ALT-1' } } };
    });
    await api.ackAlert('ALT-1');
    expect(fetchMock.calls).toHaveLength(1);
  });

  it('builds encoded query strings for list endpoints', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname.endsWith('/agents')) {
        return { body: { items: [], total: 0 } };
      }
      if (request.url.pathname.endsWith('/events')) {
        return { body: { items: [], total: 0, limit: 10, offset: 0 } };
      }
      if (request.url.pathname.endsWith('/alerts')) {
        return { body: { items: [], total: 0, limit: 10, offset: 0 } };
      }
      return undefined;
    });
    await api.listAgents({ status: 'online', search: 'PC 1', limit: 10, offset: 5 });
    await api.listEvents({ host_id: 'PC-1', type: 'fim.event', limit: 10, offset: 0 });
    await api.listAlerts({ severity: 'high', acknowledged: false, limit: 10, offset: 2 });
    const queries = fetchMock.calls.map((call) => call.url.search);
    expect(queries[0]).toBe('?status=online&search=PC+1&limit=10&offset=5');
    expect(queries[1]).toBe('?host_id=PC-1&type=fim.event&limit=10&offset=0');
    expect(queries[2]).toBe('?severity=high&acknowledged=false&limit=10&offset=2');
    expect(fetchMock.calls[0].url.pathname).toBe(`${API_BASE}/agents`);
  });

  it('encodes host and alert identifiers in paths', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname.includes('/agents/')) {
        return { body: { recent_events: [], active_alerts: [] } };
      }
      return { body: { ok: true } };
    });
    await api.getAgent('PC 1/2');
    expect(fetchMock.calls[0].url.pathname).toBe('/api/v1/agents/PC%201%2F2');
  });

  it('handles 204 responses', async () => {
    seedAuth('tok');
    mockFetch((request) => {
      expect(request.url.pathname).toBe('/api/v1/stats/overview');
      return { status: 204 };
    });
    await expect(api.statsOverview()).resolves.toBeUndefined();
  });

  it('handles 401 by clearing the session and emitting an event', async () => {
    seedAuth('tok');
    mockFetch(() => ({ status: 401, body: { detail: 'توکن منقضی شده است' } }));
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    await expect(api.me()).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      message: 'توکن منقضی شده است',
    });
    expect(getStoredToken()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
  });

  it('extracts string, validation-array and fallback error details', async () => {
    seedAuth('tok');
    mockFetch((request) => {
      if (request.url.pathname === '/api/v1/auth/me') {
        return { status: 400, rawBody: JSON.stringify({ detail: 'plain detail' }) };
      }
      if (request.url.pathname === '/api/v1/alerts') {
        return {
          status: 422,
          body: {
            detail: [
              { msg: 'field required', loc: ['body'] },
              { loc: ['body'] },
              { msg: 'bad value' },
            ],
          },
        };
      }
      if (request.url.pathname === '/api/v1/events') {
        return { status: 403, rawBody: JSON.stringify({ detail: [] }) };
      }
      return { status: 500, rawBody: '<html>oops</html>' };
    });
    await expect(api.me()).rejects.toThrow('plain detail');
    await expect(api.listAlerts()).rejects.toThrow('field required؛ bad value');
    await expect(api.listEvents()).rejects.toThrow('درخواست ناموفق بود (کد 403)');
    await expect(api.statsOverview()).rejects.toThrow('درخواست ناموفق بود (کد 500)');
  });

  it('handles string and non-object error bodies', async () => {
    seedAuth('tok');
    mockFetch((request) => {
      if (request.url.pathname === '/api/v1/auth/me') {
        return { status: 400, rawBody: JSON.stringify('just a string') };
      }
      return { status: 400, rawBody: JSON.stringify({ nope: true }) };
    });
    await expect(api.me()).rejects.toThrow('just a string');
    await expect(api.listAlerts()).rejects.toThrow('کد 400');
  });

  it('reports network failures and invalid JSON responses', async () => {
    seedAuth('tok');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('network down');
      }),
    );
    await expect(api.me()).rejects.toMatchObject({
      status: 0,
      message: 'اتصال به سرور برقرار نشد',
    });

    mockFetch(() => ({ status: 200, rawBody: 'not-json' }));
    await expect(api.me()).rejects.toMatchObject({ status: 200 });
  });

  it('handles error bodies that are not JSON', async () => {
    seedAuth('tok');
    mockFetch(() => ({ status: 502, rawBody: '<html>bad gateway</html>' }));
    await expect(api.me()).rejects.toThrow('کد 502');
  });
});

describe('response, playbook and audit endpoints', () => {
  it('calls action endpoints with encoded ids and JSON bodies', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/actions' && request.method === 'GET') {
        return { body: { items: [], total: 0, limit: 50, offset: 0 } };
      }
      if (request.url.pathname === '/api/v1/actions' && request.method === 'POST') {
        return { status: 201, body: { action: { id: 'act_1' }, confirmation_token: null } };
      }
      if (request.url.pathname.endsWith('/confirmation-token')) {
        return { body: { action: { id: 'act_1' }, confirmation_token: 'tok' } };
      }
      return { body: { id: 'act_1', status: 'pending' } };
    });

    await api.listActions({ host_id: 'PC-1', kind: 'kill_process', status: 'pending', limit: 5 });
    await api.createAction({ host_id: 'PC-1', kind: 'kill_process', params: { pid: 10 } });
    await api.getAction('act_1');
    await api.confirmAction('act_1', 'secret-token');
    await api.reissueActionToken('act_1');
    await api.cancelAction('act_1');

    expect(fetchMock.calls[0].url.search).toBe(
      '?host_id=PC-1&kind=kill_process&status=pending&limit=5',
    );
    expect(fetchMock.calls[1].body).toEqual({
      host_id: 'PC-1',
      kind: 'kill_process',
      params: { pid: 10 },
    });
    expect(fetchMock.calls[2].url.pathname).toBe('/api/v1/actions/act_1');
    expect(fetchMock.calls[3].url.pathname).toBe('/api/v1/actions/act_1/confirm');
    expect(fetchMock.calls[3].body).toEqual({ token: 'secret-token' });
    expect(fetchMock.calls[4].method).toBe('POST');
    expect(fetchMock.calls[4].url.pathname).toBe('/api/v1/actions/act_1/confirmation-token');
    expect(fetchMock.calls[5].url.pathname).toBe('/api/v1/actions/act_1/cancel');
  });

  it('calls playbook list, patch, run, export, import, reset and runs endpoints', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/playbooks' && request.method === 'GET') {
        return { body: { items: [], total: 0 } };
      }
      if (request.url.pathname === '/api/v1/playbooks/export') {
        return { body: { format: 'yaml', content: 'x', count: 0 } };
      }
      if (request.url.pathname === '/api/v1/playbooks/runs') {
        return { body: { items: [], total: 0, limit: 50, offset: 0 } };
      }
      if (request.method === 'DELETE') {
        return { status: 204 };
      }
      return { body: { id: 'pb-1' } };
    });

    await api.listPlaybooks();
    await api.getPlaybook('pb-1');
    await api.patchPlaybook('pb-1', { enabled: true, priority: 5 });
    await api.runPlaybook('pb-1', { host_id: 'PC-1', alert_id: 'ALT-1' });
    await api.exportPlaybooks('json');
    await api.importPlaybooks('playbooks: []', 'yaml', true);
    await api.resetPlaybooks();
    await api.listPlaybookRuns({ playbook_id: 'pb-1', status: 'failed', limit: 10, offset: 20 });
    await api.deletePlaybook('pb-1');

    const [list, get, patch, run, exportCall, importCall, reset, runs, del] = fetchMock.calls;
    expect(list.url.pathname).toBe('/api/v1/playbooks');
    expect(get.url.pathname).toBe('/api/v1/playbooks/pb-1');
    expect(patch.method).toBe('PATCH');
    expect(patch.body).toEqual({ enabled: true, priority: 5 });
    expect(run.url.pathname).toBe('/api/v1/playbooks/pb-1/run');
    expect(run.body).toEqual({ host_id: 'PC-1', alert_id: 'ALT-1' });
    expect(exportCall.url.searchParams.get('format')).toBe('json');
    expect(importCall.body).toEqual({ content: 'playbooks: []', format: 'yaml', overwrite: true });
    expect(reset.url.pathname).toBe('/api/v1/playbooks/reset');
    expect(runs.url.search).toBe('?playbook_id=pb-1&status=failed&limit=10&offset=20');
    expect(del.method).toBe('DELETE');
  });

  it('calls the audit endpoint with filters', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch(() => ({
      body: { items: [], total: 0, limit: 50, offset: 0 },
    }));
    await api.listAudit({
      actor: 'admin',
      action: 'action.create',
      resource_type: 'agent_action',
      host_id: 'PC-1',
      outcome: 'success',
      since: '2026-12-01T00:00:00Z',
      until: '2026-12-31T00:00:00Z',
      limit: 50,
      offset: 10,
    });
    const query = fetchMock.calls[0].url.searchParams;
    expect(fetchMock.calls[0].url.pathname).toBe('/api/v1/audit');
    expect(query.get('actor')).toBe('admin');
    expect(query.get('action')).toBe('action.create');
    expect(query.get('resource_type')).toBe('agent_action');
    expect(query.get('host_id')).toBe('PC-1');
    expect(query.get('outcome')).toBe('success');
    expect(query.get('since')).toBe('2026-12-01T00:00:00Z');
    expect(query.get('until')).toBe('2026-12-31T00:00:00Z');
    expect(query.get('offset')).toBe('10');
  });
});

describe('Phase 5 threat intel and YARA endpoints', () => {
  it('calls threat intel status, lookup, cache list and cache clear', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/threat-intel/status') {
        return {
          body: {
            enabled: true,
            configured_sources: [],
            available: false,
            cache_ttl_sec: 60,
            cache_entries: 0,
          },
        };
      }
      if (request.url.pathname === '/api/v1/threat-intel/cache' && request.method === 'GET') {
        return { body: { items: [], total: 0 } };
      }
      if (request.url.pathname === '/api/v1/threat-intel/cache' && request.method === 'DELETE') {
        return { body: { deleted: 4 } };
      }
      return {
        body: {
          indicator: '1.2.3.4',
          indicator_type: 'ip',
          configured: true,
          verdict: 'malicious',
          score: 90,
          summary: 'x',
          results: [],
          checked_at: '2026-12-16T09:00:00Z',
        },
      };
    });

    await api.threatIntelStatus();
    await api.lookupThreatIntel({ indicator: '1.2.3.4', sources: ['virustotal'], force: true });
    await api.listThreatIntelCache({ limit: 20, offset: 5 });
    await expect(api.clearThreatIntelCache()).resolves.toEqual({ deleted: 4 });

    const [status, lookup, cache, clear] = fetchMock.calls;
    expect(status.url.pathname).toBe('/api/v1/threat-intel/status');
    expect(lookup.method).toBe('POST');
    expect(lookup.url.pathname).toBe('/api/v1/threat-intel/lookup');
    expect(lookup.body).toEqual({ indicator: '1.2.3.4', sources: ['virustotal'], force: true });
    expect(cache.url.search).toBe('?limit=20&offset=5');
    expect(cache.headers.get('Authorization')).toBe('Bearer tok');
    expect(clear.method).toBe('DELETE');
    expect(clear.url.pathname).toBe('/api/v1/threat-intel/cache');
  });

  it('builds threat intel cache query without undefined values', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch(() => ({ body: { items: [], total: 0 } }));
    await api.listThreatIntelCache({ limit: 10 });
    await api.listThreatIntelCache();
    expect(fetchMock.calls[0].url.search).toBe('?limit=10');
    expect(fetchMock.calls[1].url.search).toBe('');
  });

  it('calls every YARA rule and scan endpoint with encoded ids and bodies', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.method === 'DELETE') return { status: 204 };
      if (request.url.pathname === '/api/v1/yara/rules' && request.method === 'GET') {
        return { body: { items: [], total: 0 } };
      }
      if (request.url.pathname === '/api/v1/yara/scan') {
        return { body: { scanned_bytes: 3, rules_evaluated: 1, matched: [], matches_count: 0 } };
      }
      return {
        body: {
          id: 'rule_one',
          name: 'r',
          description: '',
          source: 'x',
          enabled: true,
          severity: 'medium',
          tags: [],
          is_builtin: false,
          rule_names: ['r'],
          created_at: 't',
          updated_at: 't',
        },
      };
    });
    const createBody = { id: 'rule_one', name: 'r', source: 'rule r { condition: true }' };

    await api.listYaraRules({ enabled: false, severity: 'high' });
    await api.getYaraRule('rule/one');
    await api.createYaraRule(createBody);
    await api.updateYaraRule('rule_one', createBody);
    await api.patchYaraRule('rule_one', { enabled: false, severity: 'critical' });
    await expect(api.deleteYaraRule('rule_one')).resolves.toBeUndefined();
    await api.scanYara({ content: 'abc', encoding: 'utf-8', rule_ids: ['rule_one'] });

    const [list, get, create, update, patch, del, scan] = fetchMock.calls;
    expect(list.url.search).toBe('?enabled=false&severity=high');
    expect(get.url.pathname).toBe('/api/v1/yara/rules/rule%2Fone');
    expect(create.method).toBe('POST');
    expect(create.body).toEqual(createBody);
    expect(update.method).toBe('PUT');
    expect(update.url.pathname).toBe('/api/v1/yara/rules/rule_one');
    expect(update.body).toEqual(createBody);
    expect(patch.method).toBe('PATCH');
    expect(patch.body).toEqual({ enabled: false, severity: 'critical' });
    expect(del.method).toBe('DELETE');
    expect(del.url.pathname).toBe('/api/v1/yara/rules/rule_one');
    expect(scan.method).toBe('POST');
    expect(scan.body).toEqual({ content: 'abc', encoding: 'utf-8', rule_ids: ['rule_one'] });
  });
});

describe('Phase 5 compliance, MITRE, RBAC and tenant endpoints', () => {
  it('calls compliance frameworks, summary and PDF report endpoints', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/compliance/frameworks') {
        return { body: [{ id: 'gdpr', name: 'GDPR', description: 'x', controls_count: 8 }] };
      }
      if (request.url.pathname === '/api/v1/compliance/summary') {
        return {
          body: {
            framework: 'gdpr',
            framework_name: 'GDPR',
            organization: 'Org',
            generated_at: '2026-12-16T09:00:00Z',
            controls: [],
            metrics: {
              agents: 0,
              events: 0,
              alerts: 0,
              open_alerts: 0,
              audit_events: 0,
              rules: 0,
              yara_rules: 0,
              users: 1,
            },
            compliance_score: 50,
          },
        };
      }
      return { rawBody: '%PDF-1.4 payload', contentType: 'application/pdf' };
    });

    const frameworks = await api.listComplianceFrameworks();
    expect(frameworks).toHaveLength(1);
    await api.complianceSummary({ framework: 'gdpr', since: '2026-12-01', until: '2026-12-16' });
    const blob = await api.downloadComplianceReport({ framework: 'gdpr' });

    const [list, summary, report] = fetchMock.calls;
    expect(list.url.pathname).toBe('/api/v1/compliance/frameworks');
    expect(summary.url.search).toBe('?framework=gdpr&since=2026-12-01&until=2026-12-16');
    expect(report.method).toBe('POST');
    expect(report.url.pathname).toBe('/api/v1/compliance/report');
    expect(report.headers.get('Accept')).toBe('application/pdf');
    expect(report.headers.get('Content-Type')).toBe('application/json');
    expect(report.headers.get('Authorization')).toBe('Bearer tok');
    expect(report.body).toEqual({ framework: 'gdpr' });
    // jsdom on Node returns a plain object {size, type} rather than a real Blob instance;
    // check structural match instead of class identity to pass both local (Node 26) and CI (Node 22).
    expect(blob).toEqual(
      expect.objectContaining({ size: expect.any(Number), type: expect.any(String) }),
    );
    expect(blob.size).toBe('%PDF-1.4 payload'.length);
    expect(blob.type).toBe('application/pdf');
  });

  it('sends compliance summary and report without auth header or optional filters when logged out', async () => {
    const fetchMock = mockFetch(() => ({ rawBody: 'pdf', contentType: 'application/pdf' }));
    await api.downloadComplianceReport({ framework: 'iso27001', since: null });
    expect(fetchMock.calls[0].headers.get('Authorization')).toBeNull();
    expect(fetchMock.calls[0].body).toEqual({ framework: 'iso27001', since: null });
  });

  it('clears the session and surfaces detail when a PDF request returns 401', async () => {
    seedAuth('tok');
    mockFetch(() => ({ status: 401, body: { detail: 'توکن منقضی شده است' } }));
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    await expect(api.downloadComplianceReport({ framework: 'gdpr' })).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      message: 'توکن منقضی شده است',
    });
    expect(getStoredToken()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
  });

  it('handles PDF error fallbacks, network failures and unreadable blobs', async () => {
    seedAuth('tok');
    mockFetch((request) => {
      if (
        request.url.pathname.endsWith('/compliance/report') &&
        request.headers.get('X-Test') === null
      ) {
        return { status: 403, body: { detail: 'فقط نقش‌های مجاز می‌توانند گزارش تولید کنند' } };
      }
      return { status: 502, rawBody: '<html>bad gateway</html>', contentType: 'text/html' };
    });
    await expect(api.downloadComplianceReport({ framework: 'gdpr' })).rejects.toMatchObject({
      status: 403,
      message: 'فقط نقش‌های مجاز می‌توانند گزارش تولید کنند',
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response('<html>bad gateway</html>', {
            status: 502,
            headers: { 'Content-Type': 'text/html' },
          }),
      ),
    );
    await expect(api.downloadComplianceReport({ framework: 'gdpr' })).rejects.toMatchObject({
      status: 502,
      message: 'درخواست ناموفق بود (کد 502)',
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('offline');
      }),
    );
    await expect(api.downloadComplianceReport({ framework: 'gdpr' })).rejects.toMatchObject({
      status: 0,
      message: 'اتصال به سرور برقرار نشد',
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        blob: async () => {
          throw new Error('broken');
        },
      })),
    );
    await expect(api.downloadComplianceReport({ framework: 'gdpr' })).rejects.toMatchObject({
      status: 200,
      message: 'پاسخ نامعتبر از سرور دریافت شد',
    });
  });

  it('calls MITRE summary and catalog endpoints', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.url.pathname === '/api/v1/mitre/summary') {
        return {
          body: {
            total_alerts: 0,
            mapped_alerts: 0,
            coverage_percent: 0,
            tactics: {},
            techniques: [],
            catalog: [],
          },
        };
      }
      return { body: [] };
    });
    await api.mitreSummary();
    await api.mitreCatalog();
    expect(fetchMock.calls.map((call) => call.url.pathname)).toEqual([
      '/api/v1/mitre/summary',
      '/api/v1/mitre/catalog',
    ]);
  });

  it('calls RBAC role, permission and user management endpoints', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.method === 'DELETE') return { status: 204 };
      if (request.url.pathname === '/api/v1/rbac/roles') return { body: [] };
      if (request.url.pathname === '/api/v1/rbac/permissions') {
        return {
          body: { roles: [], permissions: [], current_role: 'admin', current_permissions: [] },
        };
      }
      if (request.url.pathname === '/api/v1/rbac/users' && request.method === 'GET') {
        return { body: { items: [], total: 0 } };
      }
      return {
        body: { id: 7, username: 'sara', role: 'analyst', tenant_id: 'default', is_active: true },
      };
    });

    await api.listRoles();
    await api.rbacMatrix();
    await api.listUsers({ tenant_id: 'acme', role: 'auditor' });
    await api.createUser({
      username: 'sara',
      password: 'Passw0rd!',
      role: 'analyst',
      tenant_id: 'default',
      is_active: true,
    });
    await api.patchUser(7, { role: 'auditor', is_active: false });
    await expect(api.deleteUser(7)).resolves.toBeUndefined();

    const [roles, matrix, users, create, patch, del] = fetchMock.calls;
    expect(roles.url.pathname).toBe('/api/v1/rbac/roles');
    expect(matrix.url.pathname).toBe('/api/v1/rbac/permissions');
    expect(users.url.search).toBe('?tenant_id=acme&role=auditor');
    expect(create.method).toBe('POST');
    expect(create.body).toEqual({
      username: 'sara',
      password: 'Passw0rd!',
      role: 'analyst',
      tenant_id: 'default',
      is_active: true,
    });
    expect(patch.method).toBe('PATCH');
    expect(patch.url.pathname).toBe('/api/v1/rbac/users/7');
    expect(patch.body).toEqual({ role: 'auditor', is_active: false });
    expect(del.method).toBe('DELETE');
    expect(del.url.pathname).toBe('/api/v1/rbac/users/7');
  });

  it('calls tenant management endpoints with encoded ids', async () => {
    seedAuth('tok');
    const fetchMock = mockFetch((request) => {
      if (request.method === 'DELETE') return { status: 204 };
      if (request.url.pathname === '/api/v1/tenants' && request.method === 'GET') {
        return { body: { items: [], total: 0 } };
      }
      return {
        body: {
          id: 'acme',
          name: 'Acme',
          description: '',
          is_active: true,
          created_at: 't',
          agents_count: 0,
          users_count: 0,
        },
      };
    });

    await api.listTenants({ limit: 10, offset: 0 });
    await api.getTenant('acme/co');
    await api.createTenant({ id: 'acme', name: 'Acme', description: 'd', is_active: true });
    await api.patchTenant('acme', { is_active: false });
    await expect(api.deleteTenant('acme')).resolves.toBeUndefined();

    const [list, get, create, patch, del] = fetchMock.calls;
    expect(list.url.search).toBe('?limit=10&offset=0');
    expect(get.url.pathname).toBe('/api/v1/tenants/acme%2Fco');
    expect(create.method).toBe('POST');
    expect(create.url.pathname).toBe('/api/v1/tenants');
    expect(create.body).toEqual({ id: 'acme', name: 'Acme', description: 'd', is_active: true });
    expect(patch.method).toBe('PATCH');
    expect(patch.url.pathname).toBe('/api/v1/tenants/acme');
    expect(patch.body).toEqual({ is_active: false });
    expect(del.method).toBe('DELETE');
    expect(del.url.pathname).toBe('/api/v1/tenants/acme');
  });
});

describe('ApiError and errorMessage', () => {
  it('exposes status and prefers error messages', () => {
    const error = new ApiError('boom', 500);
    expect(error.name).toBe('ApiError');
    expect(error.status).toBe(500);
    expect(errorMessage(error)).toBe('boom');
    expect(errorMessage(new Error(''))).toBe('خطای ناشناخته رخ داد');
    expect(errorMessage('oops')).toBe('خطای ناشناخته رخ داد');
  });
});
