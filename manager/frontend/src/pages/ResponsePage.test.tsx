import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  mockFetch,
  renderApp,
  sampleAction,
  sampleAgent,
  sampleCompletedAction,
  seedAuth,
  withMe,
} from '../test/helpers';
import type { ActionItem, ActionListResponse } from '../types';

function actionList(items: ActionItem[]): { body: ActionListResponse } {
  return { body: { items, total: items.length, limit: 100, offset: 0 } };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ResponsePage', () => {
  it('lists actions with labels, status badges and result summaries', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([sampleAction, sampleCompletedAction]);
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/agents') {
          return { body: { items: [sampleAgent], total: 1 } };
        }
        return undefined;
      }),
    );
    renderApp('/response');

    expect(
      await screen.findByRole('heading', { name: 'پاسخ و اقدامات از راه دور' }),
    ).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'فهرست اقدامات' });
    expect(within(table).getByText('بستن پروسه')).toBeInTheDocument();
    expect(within(table).getByText('قطع شبکه (ایزوله)')).toBeInTheDocument();
    expect(within(table).getByText('در انتظار تأیید')).toBeInTheDocument();
    expect(within(table).getByText('انجام‌شده')).toBeInTheDocument();
    expect(within(table).getByText(/isolated/)).toBeInTheDocument();
    expect(within(table).getAllByText('admin').length).toBeGreaterThan(0);
    expect(within(table).getByText('{"pid":4242}')).toBeInTheDocument();
  });

  it('creates a sensitive action, shows the one-time token and confirms it', async () => {
    const user = userEvent.setup();
    seedAuth();
    const token = 'confirm-token-123456';
    const created: ActionItem = {
      ...sampleAction,
      id: 'act_new000000000001',
      status: 'pending_confirmation',
    };
    const confirmed: ActionItem = {
      ...created,
      status: 'pending',
      confirmed_by: 'admin',
      confirmed_at: '2026-12-16T09:11:00Z',
      confirmation_expires_at: null,
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([]);
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/agents') {
          return { body: { items: [sampleAgent], total: 1 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/actions') {
          return {
            status: 201,
            body: {
              action: created,
              confirmation_token: token,
              confirmation_expires_at: '2026-12-16T09:15:00Z',
            },
          };
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/actions/${created.id}/confirm`
        ) {
          return { body: confirmed };
        }
        return undefined;
      }),
    );
    renderApp('/response');

    await screen.findByRole('heading', { name: 'پاسخ و اقدامات از راه دور' });
    expect(await screen.findByRole('option', { name: /PC-OFFICE-01/ })).toBeInTheDocument();
    await user.type(screen.getByLabelText('شناسه پروسه (PID)'), '4242');
    await user.click(screen.getByRole('button', { name: 'ثبت اقدام' }));

    expect(await screen.findByTestId('confirmation-token')).toHaveTextContent(token);
    expect(screen.getByText(/اقدام حساس ثبت شد/)).toBeInTheDocument();
    const createCall = fetchMock.calls.find(
      (call) => call.method === 'POST' && call.url.pathname === '/api/v1/actions',
    );
    expect(createCall?.body).toEqual({
      host_id: 'PC-OFFICE-01',
      kind: 'kill_process',
      params: { pid: 4242 },
    });

    await user.type(screen.getByLabelText('توکن تأیید را وارد کنید'), token);
    await user.click(screen.getByRole('button', { name: 'تأیید و ارسال' }));

    await waitFor(() => {
      expect(screen.queryByTestId('confirmation-token')).not.toBeInTheDocument();
    });
    expect(screen.getByText('تأیید انجام شد و اقدام برای Agent ارسال شد')).toBeInTheDocument();
    const confirmCall = fetchMock.calls.find(
      (call) => call.url.pathname === `/api/v1/actions/${created.id}/confirm`,
    );
    expect(confirmCall?.body).toEqual({ token });
  });

  it('rejects invalid creation params without calling the API', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([]);
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/agents') {
          return { body: { items: [sampleAgent], total: 1 } };
        }
        return undefined;
      }),
    );
    renderApp('/response');
    await screen.findByRole('option', { name: /PC-OFFICE-01/ });
    await user.selectOptions(screen.getByLabelText('نوع اقدام'), 'quarantine_file');
    await user.click(screen.getByRole('button', { name: 'ثبت اقدام' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('مسیر کامل فایل را وارد کنید');
    expect(fetchMock.calls.some((call) => call.method === 'POST')).toBe(false);
  });

  it('reissues a confirmation token, cancels an action and filters by status', async () => {
    const user = userEvent.setup();
    seedAuth();
    const action: ActionItem = { ...sampleAction };
    const cancelled: ActionItem = { ...action, status: 'cancelled' };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([action]);
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/agents') {
          return { body: { items: [sampleAgent], total: 1 } };
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/actions/${action.id}/confirmation-token`
        ) {
          return {
            body: {
              action,
              confirmation_token: 'fresh-token-abcdef',
              confirmation_expires_at: '2026-12-16T09:20:00Z',
            },
          };
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/actions/${action.id}/cancel`
        ) {
          return { body: cancelled };
        }
        return undefined;
      }),
    );
    renderApp('/response');

    const table = await screen.findByRole('table', { name: 'فهرست اقدامات' });
    await user.click(within(table).getByRole('button', { name: 'توکن جدید' }));
    expect(await screen.findByTestId('confirmation-token')).toHaveTextContent('fresh-token-abcdef');
    await user.click(within(table).getByRole('button', { name: 'لغو' }));
    expect(await within(table).findByText('لغوشده')).toBeInTheDocument();
    expect(screen.getByText('اقدام لغو شد')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('وضعیت اقدام'), 'pending');
    await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) =>
          item.url.pathname === '/api/v1/actions' &&
          item.url.searchParams.get('status') === 'pending',
      );
      expect(call).toBeTruthy();
    });
  });

  it('hides the creation form from analysts', async () => {
    const analyst = { id: 2, username: 'sara', role: 'analyst', is_active: true };
    seedAuth('tok', analyst);
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/actions') {
          return actionList([sampleAction]);
        }
        return undefined;
      }, analyst),
    );
    renderApp('/response');

    const table = await screen.findByRole('table', { name: 'فهرست اقدامات' });
    expect(within(table).getByText('در انتظار تأیید')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'ثبت اقدام' })).not.toBeInTheDocument();
    expect(screen.getByText(/فقط مدیران می‌توانند/)).toBeInTheDocument();
  });
});
