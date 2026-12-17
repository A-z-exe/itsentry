import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import type { AIStatus, AnomalyItem, DailyReport } from '../types';

const enabledStatus: AIStatus = {
  provider: 'openai',
  enabled: true,
  model: 'gpt-4o-mini',
  base_url: 'https://api.openai.com/v1',
  api_key_configured: true,
  anomaly: { enabled: true, method: 'hybrid', interval_sec: 60, min_samples: 12, threshold: 3.5 },
  daily_report: { enabled: true, hour_utc: 7 },
};

const disabledStatus: AIStatus = {
  ...enabledStatus,
  provider: 'disabled',
  enabled: false,
  model: null,
  base_url: null,
  api_key_configured: false,
};

const sampleAnomaly: AnomalyItem = {
  id: 7,
  event_id: 42,
  host_id: 'PC-AI-01',
  ts: '2026-12-16T09:00:00Z',
  detected_at: '2026-12-16T09:01:00Z',
  method: 'hybrid',
  score: 9.75,
  features: {
    bytes_sent_delta: 900000,
    bytes_recv_delta: 50000,
    total_conns: 300,
    listening_ports: 3,
  },
  reasons: ['bytes_sent_delta is 12.4σ above baseline'],
  alert_id: 'ALT-20261216-TRAFIC',
};

const sampleReport: DailyReport = {
  date: '2026-12-16',
  generated_at: '2026-12-17T07:00:00Z',
  provider: 'openai',
  model: 'gpt-4o-mini',
  narrative: 'روز آرامی بود؛ یک هشدار بحرانی بررسی شد.',
  stats: {
    date: '2026-12-16',
    events: {
      total: 120,
      active_hosts: 3,
      by_type: { 'network.sample': 80 },
      by_host: { 'PC-AI-01': 120 },
      timeline: [],
    },
    alerts: {
      total: 4,
      open: 2,
      acknowledged: 2,
      by_severity: { critical: 1, high: 3 },
      by_category: { TRAFFIC_ANOMALY: 4 },
    },
    anomalies: { total: 1, by_host: { 'PC-AI-01': 1 } },
    agents: { total: 3 },
  },
};

describe('AssistantPage', () => {
  it('shows provider status and disables chat when AI is disabled', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          return { body: disabledStatus };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    expect(await screen.findByRole('heading', { name: 'دستیار هوش مصنوعی' })).toBeInTheDocument();
    const notice = await screen.findByRole('status');
    expect(notice).toHaveTextContent('دستیار هوش مصنوعی غیرفعال است');
    expect(screen.getByLabelText('پیام شما')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'ارسال' })).toBeDisabled();
    expect(screen.getByRole('tab', { name: 'گفتگو با دستیار' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(screen.getByRole('tab', { name: 'گزارش روزانه' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'ناهنجاری‌های ترافیک' })).toBeInTheDocument();
  });

  it('sends chat messages with history and clears the conversation', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          return { body: enabledStatus };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/ai/chat') {
          const body = request.body as { message: string };
          const first = body.message === 'وضعیت چیست؟';
          return {
            body: {
              reply: first ? 'همه چیز آرام است.' : 'یک هشدار باز است.',
              provider: 'openai',
              model: 'gpt-4o-mini',
              used_context: true,
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    const textarea = await screen.findByLabelText('پیام شما');
    expect(screen.getByText(/سؤالی بپرسید/)).toBeInTheDocument();
    await user.type(textarea, 'وضعیت چیست؟');
    await user.click(screen.getByRole('button', { name: 'ارسال' }));
    expect(await screen.findByText('همه چیز آرام است.')).toBeInTheDocument();
    expect(screen.getByText(/مدل: gpt-4o-mini · زمینه پلتفرم: استفاده شد/)).toBeInTheDocument();
    expect(textarea).toHaveValue('');

    await user.type(textarea, 'چند هشدار باز داریم؟');
    await user.click(screen.getByRole('button', { name: 'ارسال' }));
    expect(await screen.findByText('یک هشدار باز است.')).toBeInTheDocument();

    const chatCalls = fetchMock.calls.filter((call) => call.url.pathname === '/api/v1/ai/chat');
    expect(chatCalls).toHaveLength(2);
    expect(chatCalls[0].body).toEqual({
      message: 'وضعیت چیست؟',
      history: [],
      use_context: true,
    });
    expect(chatCalls[1].body).toEqual({
      message: 'چند هشدار باز داریم؟',
      history: [
        { role: 'user', content: 'وضعیت چیست؟' },
        { role: 'assistant', content: 'همه چیز آرام است.' },
      ],
      use_context: true,
    });

    await user.click(screen.getByRole('button', { name: 'پاک کردن گفتگو' }));
    expect(screen.getByText(/سؤالی بپرسید/)).toBeInTheDocument();
  });

  it('shows chat errors and sends use_context=false when unchecked', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          return { body: enabledStatus };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/ai/chat') {
          return {
            status: 502,
            body: { detail: 'ارتباط با ارائه‌دهنده هوش مصنوعی ناموفق بود: timeout' },
          };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    const textarea = await screen.findByLabelText('پیام شما');
    await user.click(screen.getByLabelText('استفاده از زمینه پلتفرم'));
    await user.type(textarea, 'سلام');
    await user.click(screen.getByRole('button', { name: 'ارسال' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'ارتباط با ارائه‌دهنده هوش مصنوعی ناموفق بود: timeout',
    );
    expect(screen.getByLabelText('پیام شما')).toHaveValue('سلام');
    const chatCall = fetchMock.calls.find((call) => call.url.pathname === '/api/v1/ai/chat');
    expect(chatCall?.body).toMatchObject({ message: 'سلام', use_context: false });
  });

  it('renders the daily report tab and requests a specific date', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          return { body: enabledStatus };
        }
        if (request.url.pathname === '/api/v1/ai/reports/daily') {
          return { body: sampleReport };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    await screen.findByLabelText('پیام شما');
    expect(fetchMock.calls.some((call) => call.url.pathname === '/api/v1/ai/reports/daily')).toBe(
      false,
    );
    await user.click(screen.getByRole('tab', { name: 'گزارش روزانه' }));

    expect(await screen.findByText('روز آرامی بود؛ یک هشدار بحرانی بررسی شد.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '2026-12-16' })).toBeInTheDocument();
    expect(screen.getByText(/ارائه‌دهنده: OpenAI/)).toBeInTheDocument();
    const severityTable = screen.getByRole('region', { name: 'هشدارها بر اساس شدت' });
    expect(within(severityTable).getByText('بحرانی')).toBeInTheDocument();
    expect(within(severityTable).getByText('بالا')).toBeInTheDocument();
    const typeTable = screen.getByRole('region', { name: 'رویدادها بر اساس نوع' });
    expect(within(typeTable).getByText('network.sample')).toBeInTheDocument();
    expect(screen.getByText('هشدارهای باز').nextElementSibling).toHaveTextContent('۲');

    fireEvent.change(screen.getByLabelText('تاریخ گزارش (UTC)'), {
      target: { value: '2026-12-15' },
    });
    await user.click(screen.getByRole('button', { name: 'دریافت گزارش' }));
    await waitFor(() => {
      const calls = fetchMock.calls.filter(
        (call) => call.url.pathname === '/api/v1/ai/reports/daily',
      );
      expect(calls[calls.length - 1].url.search).toBe('?date=2026-12-15');
    });
    const reportCalls = fetchMock.calls.filter(
      (call) => call.url.pathname === '/api/v1/ai/reports/daily',
    );
    expect(reportCalls[0].url.search).toBe('');
  });

  it('lists anomalies and runs a scan from the anomalies tab', async () => {
    const user = userEvent.setup();
    seedAuth();
    let scans = 0;
    const newAnomaly: AnomalyItem = {
      ...sampleAnomaly,
      id: 8,
      event_id: 43,
      host_id: 'PC-AI-02',
      score: 12.5,
      alert_id: 'ALT-20261216-SECOND',
    };
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          return { body: enabledStatus };
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/ai/anomalies') {
          return scans === 0
            ? { body: { items: [sampleAnomaly], total: 1, limit: 50, offset: 0 } }
            : { body: { items: [newAnomaly, sampleAnomaly], total: 2, limit: 50, offset: 0 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/ai/anomalies/scan') {
          scans += 1;
          return {
            body: { hosts_scanned: 1, scanned_events: 15, anomalies_created: 1, alerts_created: 1 },
          };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    await screen.findByLabelText('پیام شما');
    await user.click(screen.getByRole('tab', { name: 'ناهنجاری‌های ترافیک' }));

    expect(await screen.findByText('PC-AI-01')).toBeInTheDocument();
    expect(screen.getByText('ترکیبی (Z-score + Isolation Forest)')).toBeInTheDocument();
    expect(screen.getByText('9.75')).toBeInTheDocument();
    expect(screen.getByText('bytes_sent_delta is 12.4σ above baseline')).toBeInTheDocument();
    expect(screen.getByText('ALT-20261216-TRAFIC')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'اسکن ناهنجاری‌ها' }));
    expect(await screen.findByText('PC-AI-02')).toBeInTheDocument();
    expect(await screen.findByRole('status')).toHaveTextContent(
      'اسکن انجام شد: ۱ ناهنجاری و ۱ هشدار جدید از ۱۵ نمونه در ۱ سیستم',
    );
    expect(scans).toBe(1);
  });

  it('shows a status load error and retries', async () => {
    const user = userEvent.setup();
    seedAuth();
    let fail = true;
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/ai/status') {
          if (fail) return { status: 500, body: { detail: 'خطای وضعیت AI' } };
          return { body: enabledStatus };
        }
        return undefined;
      }),
    );
    renderApp('/assistant');

    expect(await screen.findByRole('alert')).toHaveTextContent('خطای وضعیت AI');
    expect(screen.queryByLabelText('پیام شما')).not.toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole('button', { name: 'تلاش مجدد' }));
    expect(await screen.findByLabelText('پیام شما')).toBeEnabled();
  });
});
