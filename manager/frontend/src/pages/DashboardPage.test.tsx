import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { formatNumber } from '../lib/format';
import { mockFetch, renderApp, sampleStats, seedAuth, withMe } from '../test/helpers';

describe('DashboardPage', () => {
  it('renders overview counters, severity breakdown and timeline', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: sampleStats };
        }
        return undefined;
      }),
    );
    renderApp('/');

    expect(await screen.findByRole('heading', { name: 'داشبورد' })).toBeInTheDocument();
    expect(await screen.findByText('Agentهای آنلاین')).toBeInTheDocument();
    expect(screen.getByText(`از ${formatNumber(3)} Agent ثبت‌شده`)).toBeInTheDocument();
    expect(
      screen.getByText(`بحرانی: ${formatNumber(1)} — بالا: ${formatNumber(2)}`),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('img', { name: 'نمودار زمانی رویدادها و هشدارها' }),
    ).toBeInTheDocument();
    expect(screen.getByText(`مجموع کل: ${formatNumber(900)}`)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'مشاهده هشدارها' })).toHaveAttribute('href', '/alerts');
    expect(screen.getByRole('link', { name: 'مدیریت Agentها' })).toHaveAttribute('href', '/agents');
    const main = screen.getByRole('main');
    expect(within(main).getByRole('link', { name: 'رویدادها' })).toHaveAttribute('href', '/events');
  });

  it('shows an error banner and allows retrying', async () => {
    const user = userEvent.setup();
    seedAuth();
    let attempts = 0;
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          attempts += 1;
          if (attempts === 1) {
            return { status: 500, body: { detail: 'خطای پایگاه داده' } };
          }
          return { body: sampleStats };
        }
        return undefined;
      }),
    );
    renderApp('/');

    expect(await screen.findByRole('alert')).toHaveTextContent('خطای پایگاه داده');
    await user.click(screen.getByRole('button', { name: 'بروزرسانی' }));
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
    expect(await screen.findByText('Agentهای آنلاین')).toBeInTheDocument();
    expect(attempts).toBe(2);
  });

  it('shows an empty state when the timeline has no points', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/stats/overview') {
          return { body: { ...sampleStats, timeline: [] } };
        }
        return undefined;
      }),
    );
    renderApp('/');

    expect(
      await screen.findByText('داده‌ای برای نمایش در ۲۴ ساعت گذشته وجود ندارد'),
    ).toBeInTheDocument();
  });
});
