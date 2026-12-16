import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { formatNumber } from '../lib/format';
import { mockFetch, renderApp, sampleEvent, seedAuth, withMe } from '../test/helpers';

function eventsBody(items = [sampleEvent], total = 1, limit = 50, offset = 0) {
  return { body: { items, total, limit, offset } };
}

describe('EventsPage', () => {
  it('lists events and paginates through the API', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/events') {
          const offset = Number(request.url.searchParams.get('offset') ?? '0');
          if (offset === 0) return eventsBody([sampleEvent], 120, 50, 0);
          return eventsBody([], 120, 50, offset);
        }
        return undefined;
      }),
    );
    renderApp('/events');

    expect(await screen.findByText('process.suspicious')).toBeInTheDocument();
    expect(
      screen.getByText(
        `نمایش ${formatNumber(1)} تا ${formatNumber(50)} از ${formatNumber(120)} رویداد`,
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'PC-OFFICE-01' })).toHaveAttribute(
      'href',
      '/agents/PC-OFFICE-01',
    );
    expect(screen.getByText(/"pid":42/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'صفحه قبل' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'صفحه بعد' }));
    expect(await screen.findByText('رویدادی با این فیلترها یافت نشد')).toBeInTheDocument();
    const last = fetchMock.calls[fetchMock.calls.length - 1];
    expect(last.url.search).toBe('?limit=50&offset=50');
    expect(
      screen.getByText(
        `نمایش ${formatNumber(51)} تا ${formatNumber(100)} از ${formatNumber(120)} رویداد`,
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'صفحه قبل' })).toBeEnabled();

    await user.click(screen.getByRole('button', { name: 'صفحه قبل' }));
    expect(await screen.findByText('process.suspicious')).toBeInTheDocument();
    expect(fetchMock.calls[fetchMock.calls.length - 1].url.search).toBe('?limit=50&offset=0');
  });

  it('filters by host id and event type and resets filters', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/events') {
          return eventsBody([], 0, 50, 0);
        }
        return undefined;
      }),
    );
    renderApp('/events');

    expect(await screen.findByText('رویدادی با این فیلترها یافت نشد')).toBeInTheDocument();
    expect(screen.getByText('نمایش ۰ تا ۰ از ۰ رویداد')).toBeInTheDocument();

    await user.type(screen.getByLabelText('شناسه Agent (Host ID)'), ' PC-1 ');
    await user.click(screen.getByRole('button', { name: 'اعمال فیلتر' }));
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?host_id=PC-1&limit=50&offset=0');
    });

    await user.selectOptions(screen.getByLabelText('نوع رویداد'), 'fim.event');
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?host_id=PC-1&type=fim.event&limit=50&offset=0');
    });

    await user.click(screen.getByRole('button', { name: 'پاک کردن' }));
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?limit=50&offset=0');
    });
    expect(screen.getByLabelText('شناسه Agent (Host ID)')).toHaveValue('');
    expect(screen.getByLabelText('نوع رویداد')).toHaveValue('');
  });

  it('shows the error banner when loading fails', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/events') {
          return { status: 500, body: { detail: 'خطا در خواندن رویدادها' } };
        }
        return undefined;
      }),
    );
    renderApp('/events');

    expect(await screen.findByRole('alert')).toHaveTextContent('خطا در خواندن رویدادها');
  });
});
