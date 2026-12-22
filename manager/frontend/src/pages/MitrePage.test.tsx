import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import { formatNumber } from '../lib/format';
import type { MitreMapping, MitreSummary } from '../types';

const catalog: MitreMapping[] = [
  {
    key: 'SUSPICIOUS_PROC',
    techniques: [
      {
        id: 'T1059',
        name: 'Command and Scripting Interpreter',
        tactic: 'execution',
        description: 'اجرای اسکریپت توسط مهاجم',
      },
      {
        id: 'T1204',
        name: 'User Execution',
        tactic: 'execution',
        description: 'اجرای فایل توسط کاربر',
      },
    ],
  },
  {
    key: 'PORT_SCAN',
    techniques: [
      {
        id: 'T1046',
        name: 'Network Service Discovery',
        tactic: 'discovery',
        description: 'کشف سرویس‌های شبکه',
      },
    ],
  },
];

const summary: MitreSummary = {
  total_alerts: 25,
  mapped_alerts: 15,
  coverage_percent: 60,
  tactics: { execution: 9, discovery: 6 },
  techniques: [
    {
      id: 'T1059',
      name: 'Command and Scripting Interpreter',
      tactic: 'execution',
      description: 'اجرای اسکریپت توسط مهاجم',
      count: 5,
    },
    {
      id: 'T1046',
      name: 'Network Service Discovery',
      tactic: 'discovery',
      description: 'کشف سرویس‌های شبکه',
      count: 10,
    },
  ],
  catalog,
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('MitrePage', () => {
  it('renders coverage metrics, tactics, mapped techniques and the catalog', async () => {
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/summary') {
          return { body: summary };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/catalog') {
          return { body: catalog };
        }
        return undefined;
      }),
    );
    renderApp('/mitre');

    expect(await screen.findByRole('heading', { name: 'نگاشت MITRE ATT&CK' })).toBeInTheDocument();
    const paths = fetchMock.calls.map((call) => call.url.pathname);
    expect(paths).toContain('/api/v1/mitre/summary');
    expect(paths).toContain('/api/v1/mitre/catalog');

    const metrics = await screen.findByRole('region', { name: 'شاخص‌های MITRE' });
    expect(within(metrics).getByText(formatNumber(25))).toBeInTheDocument();
    expect(within(metrics).getByText(formatNumber(15))).toBeInTheDocument();
    expect(within(metrics).getByText(`${formatNumber(60)}٪`)).toBeInTheDocument();
    expect(within(metrics).getByText(formatNumber(2))).toBeInTheDocument();
    expect(within(metrics).getByText('کل هشدارها')).toBeInTheDocument();
    expect(within(metrics).getByText('درصد پوشش')).toBeInTheDocument();

    const tactics = screen.getByRole('region', { name: 'تاکتیک‌های MITRE' });
    expect(within(tactics).getByText('execution')).toBeInTheDocument();
    expect(within(tactics).getByText('discovery')).toBeInTheDocument();
    expect(within(tactics).getByText(formatNumber(9))).toBeInTheDocument();
    expect(within(tactics).getByText(formatNumber(6))).toBeInTheDocument();

    const techniquesTable = screen.getByRole('table', { name: 'جدول تکنیک‌های MITRE' });
    expect(within(techniquesTable).getByText('T1059')).toBeInTheDocument();
    expect(
      within(techniquesTable).getByText('Command and Scripting Interpreter'),
    ).toBeInTheDocument();
    expect(within(techniquesTable).getByText(formatNumber(5))).toBeInTheDocument();
    expect(within(techniquesTable).getByText('اجرای اسکریپت توسط مهاجم')).toBeInTheDocument();
    expect(within(techniquesTable).getByText('T1046')).toBeInTheDocument();
    expect(within(techniquesTable).getByText('Network Service Discovery')).toBeInTheDocument();
    expect(within(techniquesTable).getByText('discovery')).toBeInTheDocument();
    expect(within(techniquesTable).getByText(formatNumber(10))).toBeInTheDocument();
    expect(within(techniquesTable).getAllByText('execution').length).toBeGreaterThanOrEqual(1);

    const catalogTable = screen.getByRole('table', { name: 'جدول کاتالوگ MITRE' });
    expect(within(catalogTable).getByText('SUSPICIOUS_PROC')).toBeInTheDocument();
    expect(within(catalogTable).getByText('PORT_SCAN')).toBeInTheDocument();
    expect(within(catalogTable).getByText('T1059')).toBeInTheDocument();
    expect(within(catalogTable).getByText('T1204')).toBeInTheDocument();
    expect(within(catalogTable).getByText('User Execution')).toBeInTheDocument();
    expect(within(catalogTable).getByText('T1046')).toBeInTheDocument();
    expect(within(catalogTable).getByTitle('اجرای فایل توسط کاربر')).toBeInTheDocument();
    expect(within(catalogTable).getByTitle('کشف سرویس‌های شبکه')).toBeInTheDocument();
  });

  it('shows empty states for tactics, techniques and the catalog', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/summary') {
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
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/catalog') {
          return { body: [] };
        }
        return undefined;
      }),
    );
    renderApp('/mitre');

    expect(await screen.findByText('هیچ تاکتیکی در هشدارها مشاهده نشده است')).toBeInTheDocument();
    expect(screen.getByText('هیچ تکنیکی در هشدارها مشاهده نشده است')).toBeInTheDocument();
    expect(screen.getByText('کاتالوگ نگاشت خالی است')).toBeInTheDocument();
    const metrics = screen.getByRole('region', { name: 'شاخص‌های MITRE' });
    expect(within(metrics).getAllByText(formatNumber(0)).length).toBeGreaterThanOrEqual(3);
    expect(within(metrics).getByText(`${formatNumber(0)}٪`)).toBeInTheDocument();
  });

  it('reports API failures and recovers after refresh', async () => {
    const user = userEvent.setup();
    seedAuth();
    let fail = true;
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/summary') {
          if (fail) return { status: 403, body: { detail: 'دسترسی لازم (mitre.read) وجود ندارد' } };
          return { body: summary };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/mitre/catalog') {
          return { body: catalog };
        }
        return undefined;
      }),
    );
    renderApp('/mitre');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'دسترسی لازم (mitre.read) وجود ندارد',
    );
    expect(screen.queryByText('آمار MITRE ATT&CK در دسترس نیست')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'بروزرسانی' })).toBeEnabled();

    fail = false;
    await user.click(screen.getByRole('button', { name: 'بروزرسانی' }));
    expect(await screen.findByText(`${formatNumber(60)}٪`)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
    expect(
      fetchMock.calls.filter((call) => call.url.pathname === '/api/v1/mitre/summary').length,
    ).toBe(2);
  });
});
