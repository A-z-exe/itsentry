import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import { formatNumber } from '../lib/format';
import type { ComplianceFrameworkItem, ComplianceSummary } from '../types';

const originalCreateObjectURL = URL.createObjectURL;
const originalRevokeObjectURL = URL.revokeObjectURL;

const frameworks: ComplianceFrameworkItem[] = [
  {
    id: 'iso27001',
    name: 'ISO/IEC 27001',
    description: 'استاندارد سیستم مدیریت امنیت اطلاعات',
    controls_count: 3,
  },
  {
    id: 'gdpr',
    name: 'GDPR',
    description: 'مقررات عمومی حفاظت از داده‌ها',
    controls_count: 1,
  },
];

const isoSummary: ComplianceSummary = {
  framework: 'iso27001',
  framework_name: 'ISO/IEC 27001',
  organization: 'Sentinel Security',
  generated_at: '2026-12-16T10:00:00Z',
  controls: [
    {
      id: 'A.5.1',
      title: 'سیاست‌های امنیت اطلاعات',
      status: 'implemented',
      evidence: 'خط‌مشی مستند و تصویب‌شده',
    },
    {
      id: 'A.8.15',
      title: 'ثبت رویدادها',
      status: 'partial',
      evidence: '',
    },
    {
      id: 'A.9.2',
      title: 'دسترسی کاربران',
      status: 'not_applicable',
      evidence: 'خارج از دامنه',
    },
  ],
  metrics: {
    agents: 3,
    events: 150,
    alerts: 9,
    open_alerts: 4,
    audit_events: 21,
    rules: 10,
    yara_rules: 2,
    users: 5,
  },
  compliance_score: 72,
};

const gdprSummary: ComplianceSummary = {
  ...isoSummary,
  framework: 'gdpr',
  framework_name: 'GDPR',
  controls: [
    {
      id: 'Art.32',
      title: 'امنیت پردازش',
      status: 'partial',
      evidence: 'رمزنگاری در حال استقرار',
    },
  ],
  compliance_score: 50,
};

function setUrlMock(create?: ReturnType<typeof vi.fn>, revoke?: ReturnType<typeof vi.fn>) {
  Object.defineProperty(URL, 'createObjectURL', {
    value: create,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(URL, 'revokeObjectURL', {
    value: revoke,
    configurable: true,
    writable: true,
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  if (originalCreateObjectURL === undefined) {
    Reflect.deleteProperty(URL, 'createObjectURL');
  } else {
    Object.defineProperty(URL, 'createObjectURL', {
      value: originalCreateObjectURL,
      configurable: true,
    });
  }
  if (originalRevokeObjectURL === undefined) {
    Reflect.deleteProperty(URL, 'revokeObjectURL');
  } else {
    Object.defineProperty(URL, 'revokeObjectURL', {
      value: originalRevokeObjectURL,
      configurable: true,
    });
  }
});

describe('CompliancePage', () => {
  it('loads frameworks and displays the compliance summary, metrics and controls', async () => {
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { body: frameworks };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          return { body: isoSummary };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    expect(await screen.findByRole('heading', { name: 'گزارش‌های انطباق' })).toBeInTheDocument();
    expect(await screen.findByText(`${formatNumber(72)}٪`)).toBeInTheDocument();
    const summaryCall = fetchMock.calls.find(
      (call) => call.url.pathname === '/api/v1/compliance/summary',
    );
    expect(summaryCall?.url.searchParams.get('framework')).toBe('iso27001');
    expect(screen.getByText(/استاندارد سیستم مدیریت امنیت اطلاعات — ۳ کنترل/)).toBeInTheDocument();

    const metricsSection = screen.getByRole('region', { name: 'شاخص‌های کمی' });
    expect(within(metricsSection).getByText('Agentها')).toBeInTheDocument();
    expect(within(metricsSection).getByText('قواعد YARA')).toBeInTheDocument();
    expect(within(metricsSection).getAllByText(formatNumber(3)).length).toBeGreaterThan(0);

    const controlsTable = screen.getByRole('table', { name: 'جدول کنترل‌های انطباق' });
    expect(within(controlsTable).getByText('A.5.1')).toBeInTheDocument();
    expect(within(controlsTable).getByText('سیاست‌های امنیت اطلاعات')).toBeInTheDocument();
    expect(within(controlsTable).getByText('پیاده‌سازی‌شده')).toBeInTheDocument();
    expect(within(controlsTable).getByText('ناقص')).toBeInTheDocument();
    expect(within(controlsTable).getByText('نامرتبط')).toBeInTheDocument();
    expect(within(controlsTable).getByText('خط‌مشی مستند و تصویب‌شده')).toBeInTheDocument();
    expect(within(controlsTable).getByText('—')).toBeInTheDocument();
    expect(screen.getByText(/زمان تولید:/)).toBeInTheDocument();
    expect(screen.getByText(/کنترل ارزیابی‌شده/)).toBeInTheDocument();
  });

  it('switches frameworks, applies and clears a time range', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { body: frameworks };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          const framework = request.url.searchParams.get('framework');
          return { body: framework === 'gdpr' ? gdprSummary : isoSummary };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    await screen.findByText(`${formatNumber(72)}٪`);
    await user.selectOptions(screen.getByLabelText('چارچوب انطباق'), 'gdpr');

    expect(await screen.findByText(`${formatNumber(50)}٪`)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'کنترل‌های GDPR' })).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'جدول کنترل‌های انطباق' })).toHaveTextContent(
      'Art.32',
    );

    const sinceInput = screen.getByLabelText('از تاریخ');
    const untilInput = screen.getByLabelText('تا تاریخ');
    fireEvent.change(sinceInput, { target: { value: '2026-12-01T00:00' } });
    fireEvent.change(untilInput, { target: { value: '2026-12-10T12:30' } });
    await user.click(screen.getByRole('button', { name: 'اعمال بازه' }));

    const expectedSince = new Date('2026-12-01T00:00').toISOString();
    const expectedUntil = new Date('2026-12-10T12:30').toISOString();
    await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) =>
          item.url.pathname === '/api/v1/compliance/summary' &&
          item.url.searchParams.get('since') === expectedSince,
      );
      expect(call).toBeTruthy();
      expect(call?.url.searchParams.get('framework')).toBe('gdpr');
      expect(call?.url.searchParams.get('until')).toBe(expectedUntil);
    });

    await user.click(screen.getByRole('button', { name: 'حذف بازه' }));
    await waitFor(() => {
      const calls = fetchMock.calls.filter(
        (item) => item.url.pathname === '/api/v1/compliance/summary',
      );
      const last = calls[calls.length - 1];
      expect(last.url.searchParams.get('since')).toBeNull();
      expect(last.url.searchParams.get('until')).toBeNull();
      expect(last.url.searchParams.get('framework')).toBe('gdpr');
    });
    expect(sinceInput).toHaveValue('');
    expect(untilInput).toHaveValue('');
  });

  it('downloads the PDF report through a blob link', async () => {
    const user = userEvent.setup();
    seedAuth();
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:sentinel-report');
    const revokeObjectURL = vi.fn();
    setUrlMock(createObjectURL, revokeObjectURL);
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { body: frameworks };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          return { body: isoSummary };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/compliance/report') {
          return { rawBody: '%PDF-1.4 mock', contentType: 'application/pdf' };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    await screen.findByText(`${formatNumber(72)}٪`);
    await user.click(screen.getByRole('button', { name: 'دانلود گزارش PDF' }));

    expect(await screen.findByRole('status')).toHaveTextContent('گزارش ISO/IEC 27001 دانلود شد');
    const reportCall = fetchMock.calls.find(
      (call) => call.method === 'POST' && call.url.pathname === '/api/v1/compliance/report',
    );
    expect(reportCall?.body).toEqual({ framework: 'iso27001' });
    expect(reportCall?.headers.get('Authorization')).toBe('Bearer test-token');
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(createObjectURL.mock.calls[0][0]).toEqual(
      expect.objectContaining({ size: expect.any(Number), type: expect.any(String) }),
    );
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:sentinel-report');
  });

  it('falls back to an inline notice when blob URLs are unavailable', async () => {
    const user = userEvent.setup();
    seedAuth();
    setUrlMock();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { status: 500, body: { detail: 'frameworks unavailable' } };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          return { body: isoSummary };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/compliance/report') {
          return { rawBody: '%PDF-1.4 mock', contentType: 'application/pdf' };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    await screen.findByText(`${formatNumber(72)}٪`);
    expect(screen.getByRole('option', { name: 'GDPR' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'دانلود گزارش PDF' }));

    expect(await screen.findByRole('status')).toHaveTextContent(
      'گزارش ISO/IEC 27001 تولید شد (13 B)',
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows the summary error and hides the download action when the summary is unavailable', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { body: frameworks };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          return { status: 403, body: { detail: 'دسترسی لازم (compliance.read) وجود ندارد' } };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'دسترسی لازم (compliance.read) وجود ندارد',
    );
    expect(screen.queryByText('خلاصه انطباق در دسترس نیست')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'دانلود گزارش PDF' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'اعمال بازه' })).toBeInTheDocument();
  });

  it('surfaces PDF report errors without hiding the form', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/frameworks') {
          return { body: frameworks };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/compliance/summary') {
          return { body: isoSummary };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/compliance/report') {
          return { status: 403, body: { detail: 'فقط نقش‌های مجاز می‌توانند گزارش تولید کنند' } };
        }
        return undefined;
      }),
    );
    renderApp('/compliance');

    await screen.findByText(`${formatNumber(72)}٪`);
    await user.click(screen.getByRole('button', { name: 'دانلود گزارش PDF' }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'فقط نقش‌های مجاز می‌توانند گزارش تولید کنند',
      );
    });
    expect(screen.getByRole('button', { name: 'دانلود گزارش PDF' })).toBeEnabled();
  });
});
