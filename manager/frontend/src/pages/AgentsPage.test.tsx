import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { formatNumber } from '../lib/format';
import { mockFetch, renderApp, sampleAgent, seedAuth, withMe } from '../test/helpers';

describe('AgentsPage', () => {
  it('lists agents with presence, counts and a link to the detail page', async () => {
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents') {
          return { body: { items: [sampleAgent], total: 1 } };
        }
        return undefined;
      }),
    );
    renderApp('/agents');

    expect(await screen.findByText('PC-OFFICE-01')).toBeInTheDocument();
    expect(screen.getByText('OFFICE-PC')).toBeInTheDocument();
    expect(screen.getByText('windows 10.0.22631')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.10')).toBeInTheDocument();
    const row = (await screen.findByText('PC-OFFICE-01')).closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLTableRowElement).getByText('آنلاین')).toBeInTheDocument();
    expect(within(row as HTMLTableRowElement).getByText('هم‌اکنون')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'PC-OFFICE-01' })).toHaveAttribute(
      'href',
      '/agents/PC-OFFICE-01',
    );
    expect(screen.getByText(`${formatNumber(1)} Agent ثبت‌شده در سامانه`)).toBeInTheDocument();
    expect(fetchMock.calls.some((call) => call.url.pathname === '/api/v1/agents')).toBe(true);
  });

  it('applies status and search filters through the API query', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents') {
          return { body: { items: [], total: 0 } };
        }
        return undefined;
      }),
    );
    renderApp('/agents');

    expect(await screen.findByText('هیچ Agentی با این فیلترها یافت نشد')).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText('وضعیت اتصال'), 'offline');
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?status=offline');
    });

    await user.type(screen.getByLabelText(/جستجو/), '  PC-1  ');
    await user.click(screen.getByRole('button', { name: 'جستجو' }));
    await waitFor(() => {
      const last = fetchMock.calls[fetchMock.calls.length - 1];
      expect(last.url.search).toBe('?status=offline&search=PC-1');
    });
  });

  it('renders offline presence and empty fields safely', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents') {
          return {
            body: {
              items: [
                {
                  ...sampleAgent,
                  id: 'PC-OFF-02',
                  machine: '',
                  os: '',
                  os_ver: '',
                  ip: '',
                  user: null,
                  online: false,
                  seconds_since_seen: 600,
                  open_alerts: 0,
                },
              ],
              total: 1,
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/agents');

    const row = (await screen.findByText('PC-OFF-02')).closest('tr');
    expect(row).not.toBeNull();
    const scoped = within(row as HTMLTableRowElement);
    expect(scoped.getByText('آفلاین')).toBeInTheDocument();
    expect(scoped.getByText(`${formatNumber(10)} دقیقه پیش`)).toBeInTheDocument();
    expect(scoped.getAllByText('—').length).toBeGreaterThanOrEqual(4);
  });

  it('shows an error banner when loading agents fails', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/agents') {
          return { status: 500, body: { detail: 'خطای سرور' } };
        }
        return undefined;
      }),
    );
    renderApp('/agents');

    expect(await screen.findByRole('alert')).toHaveTextContent('خطای سرور');
  });
});
