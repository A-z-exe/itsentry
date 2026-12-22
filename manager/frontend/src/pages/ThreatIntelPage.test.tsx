import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import { formatNumber } from '../lib/format';
import type { ThreatIntelCacheEntry, ThreatIntelLookupResponse, ThreatIntelStatus } from '../types';

const statusFixture: ThreatIntelStatus = {
  enabled: true,
  configured_sources: ['abuseipdb', 'virustotal'],
  available: true,
  cache_ttl_sec: 3600,
  cache_entries: 2,
};

const cacheFixtures: ThreatIntelCacheEntry[] = [
  {
    indicator: '185.220.101.1',
    source: 'abuseipdb',
    indicator_type: 'ip',
    verdict: 'malicious',
    score: 100,
    malicious_count: 42,
    total_count: 42,
    checked_at: '2026-12-16T09:00:00Z',
  },
  {
    indicator: '185.220.101.1',
    source: 'virustotal',
    indicator_type: 'ip',
    verdict: 'clean',
    score: 0,
    malicious_count: 0,
    total_count: 80,
    checked_at: '2026-12-16T09:00:01Z',
  },
];

const lookupFixture: ThreatIntelLookupResponse = {
  indicator: '185.220.101.1',
  indicator_type: 'ip',
  configured: true,
  verdict: 'malicious',
  score: 100,
  summary: 'منبع AbuseIPDB اندیکاتور را مخرب تشخیص داد',
  results: [
    {
      source: 'abuseipdb',
      status: 'ok',
      verdict: 'malicious',
      score: 100,
      malicious: 42,
      total: 42,
      detail: '42 گزارش مخرب',
      cached: false,
    },
    {
      source: 'virustotal',
      status: 'error',
      verdict: 'unknown',
      score: 0,
      malicious: 0,
      total: 0,
      detail: 'سهمیه تمام شد',
      cached: true,
    },
  ],
  checked_at: '2026-12-16T09:05:00Z',
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ThreatIntelPage', () => {
  it('shows service status, configured sources and cached results', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/status') {
          return { body: statusFixture };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/cache') {
          return { body: { items: cacheFixtures, total: 2 } };
        }
        return undefined;
      }),
    );
    renderApp('/threat-intel');

    expect(await screen.findByRole('heading', { name: 'هوش تهدید سایبری' })).toBeInTheDocument();
    const statusSection = await screen.findByRole('region', { name: 'وضعیت هوش تهدید' });
    expect(within(statusSection).getByText('فعال')).toBeInTheDocument();
    expect(within(statusSection).getByText('بله')).toBeInTheDocument();
    expect(within(statusSection).getByText('AbuseIPDB, VirusTotal')).toBeInTheDocument();
    expect(within(statusSection).getByText(formatNumber(3600))).toBeInTheDocument();
    expect(within(statusSection).getByText(formatNumber(2))).toBeInTheDocument();

    const cacheTable = await screen.findByRole('table', { name: 'جدول کش هوش تهدید' });
    expect(within(cacheTable).getAllByText('185.220.101.1')).toHaveLength(2);
    expect(within(cacheTable).getAllByText('مخرب').length).toBeGreaterThanOrEqual(1);
    expect(within(cacheTable).getByText('پاک')).toBeInTheDocument();
    expect(
      within(cacheTable).getByText(`${formatNumber(42)} / ${formatNumber(42)}`),
    ).toBeInTheDocument();
    expect(
      within(cacheTable).getByText(`${formatNumber(0)} / ${formatNumber(80)}`),
    ).toBeInTheDocument();
  });

  it('looks up an indicator with selected sources, force flag and shows per-source results', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/status') {
          return { body: statusFixture };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/cache') {
          return { body: { items: cacheFixtures, total: 2 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/threat-intel/lookup') {
          return { body: lookupFixture };
        }
        return undefined;
      }),
    );
    renderApp('/threat-intel');

    await screen.findByRole('table', { name: 'جدول کش هوش تهدید' });
    await user.type(screen.getByLabelText('اندیکاتور (IP، دامنه، هش یا URL)'), '  185.220.101.1  ');
    await user.click(screen.getByLabelText('AbuseIPDB'));
    await user.click(screen.getByLabelText('نادیده‌گرفتن کش (force)'));
    await user.click(screen.getByRole('button', { name: 'جستجو' }));

    const lookupCall = await waitFor(() => {
      const call = fetchMock.calls.find((item) => item.url.pathname.endsWith('/lookup'));
      expect(call).toBeTruthy();
      return call;
    });
    expect(lookupCall?.body).toEqual({
      indicator: '185.220.101.1',
      sources: ['abuseipdb'],
      force: true,
    });

    const result = await screen.findByLabelText('نتیجه جستجوی هوش تهدید');
    expect(within(result).getByText('185.220.101.1')).toBeInTheDocument();
    expect(within(result).getByText('ip')).toBeInTheDocument();
    expect(within(result).getAllByText('مخرب').length).toBeGreaterThan(0);
    expect(within(result).getByText('نامشخص')).toBeInTheDocument();
    expect(within(result).getByText('42 گزارش مخرب')).toBeInTheDocument();
    expect(within(result).getByText('سهمیه تمام شد')).toBeInTheDocument();
    expect(within(result).getAllByText('بله').length).toBeGreaterThan(0);
    expect(
      within(result).getByText(`${formatNumber(42)} / ${formatNumber(42)}`),
    ).toBeInTheDocument();
    expect(await screen.findByRole('status')).toHaveTextContent('جستجوی «185.220.101.1» انجام شد');
  });

  it('omits sources when none are checked and ignores empty indicators', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/status') {
          return { body: statusFixture };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/cache') {
          return { body: { items: [], total: 0 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/threat-intel/lookup') {
          return { body: { ...lookupFixture, results: [] } };
        }
        return undefined;
      }),
    );
    renderApp('/threat-intel');

    expect(await screen.findByText('هیچ نتیجه‌ای در کش هوش تهدید وجود ندارد')).toBeInTheDocument();
    const clear = screen.getByRole('button', { name: 'پاک‌سازی کش' });
    expect(clear).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'جستجو' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('اندیکاتور را وارد کنید');
    expect(fetchMock.calls.some((call) => call.url.pathname.endsWith('/lookup'))).toBe(false);

    await user.type(screen.getByLabelText('اندیکاتور (IP، دامنه، هش یا URL)'), 'evil.example');
    await user.click(screen.getByRole('button', { name: 'جستجو' }));
    await waitFor(() => {
      const call = fetchMock.calls.find((item) => item.url.pathname.endsWith('/lookup'));
      expect(call?.body).toEqual({ indicator: 'evil.example', force: false });
    });
  });

  it('clears the cache after confirmation and keeps lookup results if the cache refresh fails', async () => {
    const user = userEvent.setup();
    seedAuth();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let cacheCalls = 0;
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/status') {
          return { body: statusFixture };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/cache') {
          cacheCalls += 1;
          if (cacheCalls === 1) return { body: { items: cacheFixtures, total: 2 } };
          if (cacheCalls === 2) return { status: 503, body: { detail: 'کش در دسترس نیست' } };
          return { body: { items: [], total: 0 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/threat-intel/lookup') {
          return { body: lookupFixture };
        }
        if (request.method === 'DELETE' && request.url.pathname === '/api/v1/threat-intel/cache') {
          return { body: { deleted: 2 } };
        }
        return undefined;
      }),
    );
    renderApp('/threat-intel');

    await screen.findByRole('table', { name: 'جدول کش هوش تهدید' });
    await user.type(screen.getByLabelText('اندیکاتور (IP، دامنه، هش یا URL)'), '185.220.101.1');
    await user.click(screen.getByRole('button', { name: 'جستجو' }));
    expect(await screen.findByLabelText('نتیجه جستجوی هوش تهدید')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    confirmSpy.mockReturnValue(false);
    await user.click(screen.getByRole('button', { name: 'پاک‌سازی کش' }));
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(false);

    confirmSpy.mockReturnValue(true);
    await user.click(screen.getByRole('button', { name: 'پاک‌سازی کش' }));
    expect(await screen.findByRole('status')).toHaveTextContent(
      `کش هوش تهدید پاک شد (${formatNumber(2)} مورد)`,
    );
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(true);
    expect(await screen.findByText('هیچ نتیجه‌ای در کش هوش تهدید وجود ندارد')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'پاک‌سازی کش' })).toBeDisabled();
  });

  it('surfaces API errors on load and lookup failures', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/status') {
          return { body: { ...statusFixture, enabled: false, available: false } };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/threat-intel/cache') {
          return { status: 503, body: { detail: 'سرویس هوش تهدید در دسترس نیست' } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/threat-intel/lookup') {
          return { status: 502, body: { detail: 'منبع پاسخ نداد' } };
        }
        return undefined;
      }),
    );
    renderApp('/threat-intel');

    expect(await screen.findByRole('alert')).toHaveTextContent('سرویس هوش تهدید در دسترس نیست');

    await user.type(screen.getByLabelText('اندیکاتور (IP، دامنه، هش یا URL)'), '1.2.3.4');
    fireEvent.submit(screen.getByRole('button', { name: 'جستجو' }).closest('form') as Element);
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('منبع پاسخ نداد');
    });
  });
});
