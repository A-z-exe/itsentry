import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, sampleAuditLog, seedAuth, withMe } from '../test/helpers';
import type { AuditLogItem } from '../types';

function auditResponse(items: AuditLogItem[], total = items.length) {
  return { body: { items, total, limit: 50, offset: 0 } };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('AuditPage', () => {
  it('lists audit entries with role, outcome and detail', async () => {
    seedAuth();
    const denied: AuditLogItem = {
      ...sampleAuditLog,
      id: 12,
      actor: 'sara',
      actor_role: 'analyst',
      action: 'action.confirm',
      outcome: 'failure',
      host_id: null,
      resource_id: 'act_failed',
      detail: { error: 'already confirmed' },
    };
    mockFetch(withMe(() => auditResponse([sampleAuditLog, denied], 2)));
    renderApp('/audit');

    expect(await screen.findByRole('heading', { name: 'گزارش ممیزی مدیران' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'جدول گزارش ممیزی' });
    expect(within(table).getByText('admin')).toBeInTheDocument();
    expect(within(table).getByText('مدیر')).toBeInTheDocument();
    expect(within(table).getByText('action.create')).toBeInTheDocument();
    expect(within(table).getByText('action.confirm')).toBeInTheDocument();
    expect(within(table).getAllByText('agent_action').length).toBeGreaterThan(0);
    expect(within(table).getByText('موفق')).toBeInTheDocument();
    expect(within(table).getByText('ناموفق')).toBeInTheDocument();
    expect(within(table).getByText('sara')).toBeInTheDocument();
    expect(within(table).getByText('تحلیلگر')).toBeInTheDocument();
    expect(within(table).getAllByText('127.0.0.1').length).toBeGreaterThan(0);
    expect(within(table).getByText(/"kind":"kill_process"/)).toBeInTheDocument();
    expect(screen.getByText(/نمایش ۱ تا ۲ از ۲/)).toBeInTheDocument();
  });

  it('sends applied filters and paginates', async () => {
    const user = userEvent.setup();
    seedAuth();
    const items = Array.from({ length: 50 }, (_, index) => ({
      ...sampleAuditLog,
      id: index + 1,
    }));
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/audit') {
          const offset = Number(request.url.searchParams.get('offset') ?? '0');
          return {
            body: {
              items: items.map((item) => ({ ...item, id: item.id + offset })),
              total: 120,
              limit: 50,
              offset,
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/audit');
    await screen.findByRole('table', { name: 'جدول گزارش ممیزی' });

    await user.type(screen.getByLabelText('کاربر (actor)'), 'admin');
    await user.type(screen.getByLabelText('عمل (action)'), 'action.create');
    await user.type(screen.getByLabelText('نوع منبع'), 'agent_action');
    await user.type(screen.getByLabelText('شناسه Agent'), 'PC-1');
    await user.selectOptions(screen.getByLabelText('نتیجه'), 'denied');
    await user.click(screen.getByRole('button', { name: 'اعمال فیلتر' }));

    await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) =>
          item.url.pathname === '/api/v1/audit' && item.url.searchParams.get('actor') === 'admin',
      );
      expect(call).toBeTruthy();
      if (!call) return;
      expect(call.url.searchParams.get('action')).toBe('action.create');
      expect(call.url.searchParams.get('resource_type')).toBe('agent_action');
      expect(call.url.searchParams.get('host_id')).toBe('PC-1');
      expect(call.url.searchParams.get('outcome')).toBe('denied');
      expect(call.url.searchParams.get('offset')).toBe('0');
      expect(call.url.searchParams.get('limit')).toBe('50');
    });
    expect(await screen.findByText(/نمایش ۱ تا ۵۰ از ۱۲۰/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'صفحه بعد' }));
    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.url.searchParams.get('offset') === '50')).toBe(
        true,
      );
    });
    expect(await screen.findByText(/نمایش ۵۱ تا ۱۰۰ از ۱۲۰/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'پاک‌سازی' }));
    await waitFor(() => {
      expect(
        fetchMock.calls.some(
          (call) =>
            call.url.pathname === '/api/v1/audit' &&
            call.url.searchParams.get('actor') === null &&
            call.url.searchParams.get('offset') === '0',
        ),
      ).toBe(true);
    });
  });

  it('shows an empty state and surfaces API errors', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/audit') {
          const outcome = request.url.searchParams.get('outcome');
          if (outcome === 'failure') {
            return { status: 403, body: { detail: 'دسترسی فقط برای مدیران' } };
          }
          return auditResponse([]);
        }
        return undefined;
      }),
    );
    renderApp('/audit');

    expect(await screen.findByText('رکورد ممیزی با این فیلترها یافت نشد')).toBeInTheDocument();

    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText('نتیجه'), 'failure');
    await user.click(screen.getByRole('button', { name: 'اعمال فیلتر' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('دسترسی فقط برای مدیران');
  });
});
