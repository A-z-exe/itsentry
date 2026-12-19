import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { formatNumber } from '../lib/format';
import {
  mockFetch,
  renderApp,
  sampleAgentDetail,
  sampleAction,
  sampleAlert,
  seedAuth,
  withMe,
} from '../test/helpers';
import type { ActionItem, ActionListResponse } from '../types';

function actionList(items: ActionItem[]): { body: ActionListResponse } {
  return { body: { items, total: items.length, limit: 25, offset: 0 } };
}

describe('AgentDetailPage', () => {
  it('renders agent details, active alerts and recent events', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return { body: { items: [], total: 0, limit: 25, offset: 0 } };
        }
        if (request.url.pathname === '/api/v1/agents/PC-OFFICE-01') {
          return { body: sampleAgentDetail };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-OFFICE-01');

    expect(await screen.findByRole('heading', { name: 'OFFICE-PC' })).toBeInTheDocument();
    expect(screen.getByText('شناسه Agent: PC-OFFICE-01')).toBeInTheDocument();
    expect(screen.getByText('هشدارهای باز این Agent')).toBeInTheDocument();
    expect(screen.getAllByText('SUSPICIOUS_PROC').length).toBeGreaterThan(0);
    expect(screen.getByText('بالا')).toBeInTheDocument();
    expect(screen.getAllByText('process.suspicious').length).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: 'بازگشت به فهرست' })).toHaveAttribute(
      'href',
      '/agents',
    );
    expect(screen.getByText('تأیید')).toBeInTheDocument();
  });

  it('acknowledges an alert and updates the row', async () => {
    const user = userEvent.setup();
    seedAuth();
    const acked = {
      ...sampleAlert,
      acknowledged: true,
      acknowledged_at: '2026-12-16T09:05:00Z',
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return { body: { items: [], total: 0, limit: 25, offset: 0 } };
        }
        if (request.url.pathname === '/api/v1/agents/PC-OFFICE-01') {
          return { body: sampleAgentDetail };
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/alerts/${sampleAlert.id}/ack`
        ) {
          return { body: { ok: true, alert: acked } };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-OFFICE-01');

    const ackButton = await screen.findByRole('button', { name: 'تأیید' });
    await user.click(ackButton);

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'تأیید' })).not.toBeInTheDocument();
    });
    expect(screen.getByText('تأیید شده')).toBeInTheDocument();
    expect(fetchMock.calls.some((call) => call.method === 'POST')).toBe(true);
    // open alert counter dropped from 2 to 1
    expect(screen.getAllByText(formatNumber(1)).length).toBeGreaterThan(0);
  });

  it('shows an action error when acknowledging fails', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return { body: { items: [], total: 0, limit: 25, offset: 0 } };
        }
        if (request.url.pathname === '/api/v1/agents/PC-OFFICE-01') {
          return { body: sampleAgentDetail };
        }
        if (request.method === 'POST') {
          return { status: 500, body: { detail: 'ثبت تأیید ناموفق بود' } };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-OFFICE-01');

    await user.click(await screen.findByRole('button', { name: 'تأیید' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('ثبت تأیید ناموفق بود');
    expect(screen.getByRole('button', { name: 'تأیید' })).toBeInTheDocument();
  });

  it('renders an error state for an unknown agent', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return { body: { items: [], total: 0, limit: 25, offset: 0 } };
        }
        if (request.url.pathname === '/api/v1/agents/NOPE') {
          return { status: 404, body: { detail: 'Agent یافت نشد' } };
        }
        return undefined;
      }),
    );
    renderApp('/agents/NOPE');

    expect(await screen.findByRole('alert')).toHaveTextContent('Agent یافت نشد');
    expect(screen.getByRole('link', { name: 'بازگشت به فهرست' })).toHaveAttribute(
      'href',
      '/agents',
    );
  });

  it('renders empty states when there are no alerts or events', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return { body: { items: [], total: 0, limit: 25, offset: 0 } };
        }
        if (request.url.pathname === '/api/v1/agents/PC-EMPTY') {
          return {
            body: {
              ...sampleAgentDetail,
              id: 'PC-EMPTY',
              machine: '',
              active_alerts: [],
              recent_events: [],
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-EMPTY');

    expect(await screen.findByText('هشدار بازی برای این Agent وجود ندارد')).toBeInTheDocument();
    expect(screen.getByText('رویدادی برای این Agent ثبت نشده است')).toBeInTheDocument();
    // title falls back to the host id
    expect(screen.getByRole('heading', { name: 'PC-EMPTY' })).toBeInTheDocument();
  });

  it('lists remote actions for the host and confirms a sensitive action with a fresh token', async () => {
    const user = userEvent.setup();
    seedAuth();
    const updated: ActionItem = {
      ...sampleAction,
      status: 'pending',
      confirmed_by: 'admin',
      confirmed_at: '2026-12-16T09:12:30Z',
      confirmation_expires_at: null,
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents/PC-OFFICE-01') {
          return { body: sampleAgentDetail };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([sampleAction]);
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/actions/${sampleAction.id}/confirmation-token`
        ) {
          return {
            body: {
              action: sampleAction,
              confirmation_token: 'host-token-123456',
              confirmation_expires_at: '2026-12-16T09:15:00Z',
            },
          };
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/actions/${sampleAction.id}/confirm`
        ) {
          return { body: updated };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-OFFICE-01');

    const panel = await screen.findByRole('region', { name: 'اقدامات از راه دور Agent' });
    const table = await within(panel).findByRole('table', { name: 'اقدامات Agent' });
    expect(within(table).getByText('بستن پروسه')).toBeInTheDocument();
    expect(within(table).getByText('در انتظار تأیید')).toBeInTheDocument();

    await user.click(within(table).getByRole('button', { name: 'توکن جدید' }));
    expect(await within(panel).findByTestId('host-confirmation-token')).toHaveTextContent(
      'host-token-123456',
    );
    await user.type(within(panel).getByLabelText('توکن تأیید اقدام'), 'host-token-123456');
    await user.click(within(panel).getByRole('button', { name: 'تأیید و ارسال' }));

    expect(await within(table).findByText('در صف ارسال')).toBeInTheDocument();
    const confirmCall = fetchMock.calls.find(
      (call) => call.url.pathname === `/api/v1/actions/${sampleAction.id}/confirm`,
    );
    expect(confirmCall?.body).toEqual({ token: 'host-token-123456' });
  });

  it('creates an action for the current host from the detail panel', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents/PC-OFFICE-01') {
          return { body: sampleAgentDetail };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([]);
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/actions') {
          return {
            status: 201,
            body: {
              action: { ...sampleAction, kind: 'screen_capture', params: { format: 'png' } },
              confirmation_token: null,
              confirmation_expires_at: null,
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/agents/PC-OFFICE-01');

    const creator = await screen.findByRole('region', { name: 'ایجاد اقدام از راه دور' });
    await user.selectOptions(within(creator).getByLabelText('نوع اقدام'), 'screen_capture');
    await user.selectOptions(within(creator).getByLabelText('قالب تصویر'), 'png');
    await user.click(within(creator).getByRole('button', { name: 'ثبت اقدام' }));

    expect(await screen.findByText('اقدام در صف ارسال به Agent قرار گرفت')).toBeInTheDocument();
    const createCall = fetchMock.calls.find(
      (call) => call.method === 'POST' && call.url.pathname === '/api/v1/actions',
    );
    expect(createCall?.body).toEqual({
      host_id: 'PC-OFFICE-01',
      kind: 'screen_capture',
      params: { format: 'png', monitor: 0 },
    });
  });
});
