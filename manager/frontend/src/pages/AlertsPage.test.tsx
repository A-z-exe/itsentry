import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { formatNumber } from '../lib/format';
import { mockFetch, renderApp, sampleAlert, seedAuth, withMe } from '../test/helpers';

function alertsBody(items = [sampleAlert], total = 1, limit = 25, offset = 0) {
  return { body: { items, total, limit, offset } };
}

describe('AlertsPage', () => {
  it('lists alerts with severity, notification status and AI summary', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          return alertsBody(
            [
              sampleAlert,
              {
                ...sampleAlert,
                id: 'ALT-2',
                severity: 'mystery',
                category: 'CUSTOM',
                user: null,
                detail: { x: 1 },
                ai_summary: 'فعالیت مشکوک در سیستم',
                acknowledged: true,
                notification_status: 'sent',
              },
            ],
            2,
          );
        }
        return undefined;
      }),
    );
    renderApp('/alerts');

    expect(await screen.findByText('SUSPICIOUS_PROC')).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByText('بالا')).toBeInTheDocument();
    expect(within(table).getByText('mystery')).toBeInTheDocument();
    expect(screen.getByText('آزمایشی (dry-run)')).toBeInTheDocument();
    expect(screen.getByText('ارسال‌شده')).toBeInTheDocument();
    expect(screen.getByText('خلاصه AI: فعالیت مشکوک در سیستم')).toBeInTheDocument();
    expect(within(table).getByText('تأیید شده')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'تأیید' })).toHaveLength(1);
    expect(
      screen.getByText(
        `نمایش ${formatNumber(1)} تا ${formatNumber(2)} از ${formatNumber(2)} هشدار`,
      ),
    ).toBeInTheDocument();
  });

  it('acknowledges an alert and updates the table', async () => {
    const user = userEvent.setup();
    seedAuth();
    const acked = {
      ...sampleAlert,
      acknowledged: true,
      acknowledged_at: '2026-12-16T09:10:00Z',
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          return alertsBody();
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
    renderApp('/alerts');

    const table = await screen.findByRole('table');
    await user.click(within(table).getByRole('button', { name: 'تأیید' }));
    await waitFor(() => {
      expect(within(table).queryByRole('button', { name: 'تأیید' })).not.toBeInTheDocument();
    });
    expect(within(table).getByText('تأیید شده')).toBeInTheDocument();
    expect(fetchMock.calls.some((call) => call.method === 'POST')).toBe(true);
  });

  it('shows an action error when acknowledging fails', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          return alertsBody();
        }
        if (request.method === 'POST') {
          return { status: 503, body: { detail: 'سرویس در دسترس نیست' } };
        }
        return undefined;
      }),
    );
    renderApp('/alerts');

    await screen.findByText('SUSPICIOUS_PROC');
    await user.click(within(screen.getByRole('table')).getByRole('button', { name: 'تأیید' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('سرویس در دسترس نیست');
  });

  it('generates an AI summary for an alert and shows it in the table', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          return alertsBody();
        }
        if (
          request.method === 'POST' &&
          request.url.pathname === `/api/v1/ai/incidents/${sampleAlert.id}/summary`
        ) {
          return {
            body: {
              alert_id: sampleAlert.id,
              summary: 'خلاصه تولیدشده توسط مدل',
              provider: 'openai',
              model: 'gpt-4o-mini',
              cached: false,
              events_considered: 3,
              generated_at: '2026-12-16T09:05:00Z',
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/alerts');

    const table = await screen.findByRole('table');
    await user.click(within(table).getByRole('button', { name: 'خلاصه AI' }));
    expect(await within(table).findByText('خلاصه AI: خلاصه تولیدشده توسط مدل')).toBeInTheDocument();
    const summaryCall = fetchMock.calls.find((call) =>
      call.url.pathname.includes('/ai/incidents/'),
    );
    expect(summaryCall?.body).toEqual({ force: false });
  });

  it('applies severity and acknowledgement filters', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          return alertsBody([], 0, 25, 0);
        }
        return undefined;
      }),
    );
    renderApp('/alerts');

    expect(await screen.findByText('هشداری با این فیلترها یافت نشد')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('شدت'), 'critical');
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?severity=critical&limit=25&offset=0');
    });

    await user.selectOptions(screen.getByLabelText('وضعیت تأیید'), 'false');
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?severity=critical&acknowledged=false&limit=25&offset=0');
    });

    await user.selectOptions(screen.getByLabelText('وضعیت تأیید'), 'true');
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?severity=critical&acknowledged=true&limit=25&offset=0');
    });
  });

  it('paginates and shows an error banner on load failure', async () => {
    const user = userEvent.setup();
    seedAuth();
    let fail = false;
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/alerts') {
          if (fail) return { status: 500, body: { detail: 'خطای هشدارها' } };
          const offset = Number(request.url.searchParams.get('offset') ?? '0');
          return offset === 0
            ? alertsBody([sampleAlert], 30, 25, 0)
            : alertsBody([], 30, 25, offset);
        }
        return undefined;
      }),
    );
    renderApp('/alerts');

    await screen.findByText('SUSPICIOUS_PROC');
    await user.click(screen.getByRole('button', { name: 'صفحه بعد' }));
    expect(await screen.findByText('هشداری با این فیلترها یافت نشد')).toBeInTheDocument();
    const nextCall = fetchMock.calls[fetchMock.calls.length - 1];
    expect(nextCall.url.search).toBe('?limit=25&offset=25');
    expect(
      screen.getByText(
        `نمایش ${formatNumber(26)} تا ${formatNumber(30)} از ${formatNumber(30)} هشدار`,
      ),
    ).toBeInTheDocument();

    fail = true;
    await user.click(screen.getByRole('button', { name: 'بروزرسانی' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('خطای هشدارها');
  });
});
