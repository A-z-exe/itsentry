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
