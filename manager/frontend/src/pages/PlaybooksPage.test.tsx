import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  mockFetch,
  renderApp,
  sampleAgent,
  sampleCompletedAction,
  samplePlaybook,
  samplePlaybookRun,
  seedAuth,
  withMe,
} from '../test/helpers';
import type { MockRequest } from '../test/helpers';
import type { PlaybookItem, PlaybookRun } from '../types';

function playbookRoutes(state: { playbooks?: PlaybookItem[]; runs?: PlaybookRun[] }) {
  return (request: MockRequest) => {
    if (request.method === 'GET' && request.url.pathname === '/api/v1/playbooks') {
      const items = state.playbooks ?? [samplePlaybook];
      return { body: { items, total: items.length } };
    }
    if (request.method === 'GET' && request.url.pathname === '/api/v1/playbooks/runs') {
      const items = state.runs ?? [samplePlaybookRun];
      return { body: { items, total: items.length, limit: 50, offset: 0 } };
    }
    if (request.method === 'GET' && request.url.pathname === '/api/v1/agents') {
      return { body: { items: [sampleAgent], total: 1 } };
    }
    if (
      request.method === 'PATCH' &&
      request.url.pathname === '/api/v1/playbooks/auto-isolate-critical'
    ) {
      const patch = request.body as { enabled?: boolean };
      const current = (state.playbooks ?? [samplePlaybook])[0];
      return { body: { ...current, enabled: Boolean(patch.enabled) } };
    }
    if (
      request.method === 'POST' &&
      request.url.pathname === '/api/v1/playbooks/auto-isolate-critical/run'
    ) {
      return {
        body: {
          run: { ...samplePlaybookRun, id: 8 },
          actions: [sampleCompletedAction],
        },
      };
    }
    if (request.method === 'GET' && request.url.pathname === '/api/v1/playbooks/export') {
      return {
        body: {
          format: request.url.searchParams.get('format'),
          content: 'playbooks:\n  - id: auto-isolate-critical\n',
          count: 1,
        },
      };
    }
    if (request.method === 'POST' && request.url.pathname === '/api/v1/playbooks/import') {
      return { body: { imported: 1, ids: ['custom-rule'] } };
    }
    if (request.method === 'POST' && request.url.pathname === '/api/v1/playbooks/reset') {
      return { body: { restored: 2 } };
    }
    return undefined;
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('PlaybooksPage', () => {
  it('lists playbooks and runs, then toggles a built-in playbook', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(withMe(playbookRoutes({})));
    renderApp('/playbooks');

    expect(await screen.findByRole('heading', { name: 'پلی‌بوک‌های پاسخ' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'فهرست پلی‌بوک‌ها' });
    expect(within(table).getByText('ایزوله خودکار هشدارهای بحرانی')).toBeInTheDocument();
    expect(within(table).getByText('auto-isolate-critical')).toBeInTheDocument();
    expect(within(table).getByText('داخلی')).toBeInTheDocument();
    expect(within(table).getByText('تأیید خودکار')).toBeInTheDocument();
    expect(within(table).getByText('غیرفعال')).toBeInTheDocument();
    expect(within(table).getByText('SUSPICIOUS_PROC')).toBeInTheDocument();

    const runsTable = await screen.findByRole('table', { name: 'تاریخچه اجرای پلی‌بوک' });
    expect(within(runsTable).getByText('تکمیل‌شده')).toBeInTheDocument();
    expect(within(runsTable).getByText('PC-OFFICE-01')).toBeInTheDocument();

    await user.click(within(table).getByRole('button', { name: 'فعال‌سازی' }));
    expect(await within(table).findByText('فعال')).toBeInTheDocument();
    await waitFor(() => {
      const patch = fetchMock.calls.find((call) => call.method === 'PATCH');
      expect(patch?.body).toEqual({ enabled: true });
    });
  });

  it('runs a playbook manually against a host and reports the notice', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(withMe(playbookRoutes({})));
    renderApp('/playbooks');

    const runSection = await screen.findByRole('region', { name: 'اجرای دستی پلی‌بوک' });
    await screen.findAllByRole('option', { name: /PC-OFFICE-01/ });
    await user.type(within(runSection).getByLabelText('شناسه هشدار (اختیاری)'), 'ALT-1');
    const runButton = within(runSection).getByRole('button', { name: 'اجرا' });
    await waitFor(() => expect(runButton).toBeEnabled());
    await user.click(runButton);

    expect(await screen.findByText(/اجرای پلی‌بوک ثبت شد/)).toBeInTheDocument();
    const runCall = fetchMock.calls.find(
      (call) =>
        call.method === 'POST' &&
        call.url.pathname === '/api/v1/playbooks/auto-isolate-critical/run',
    );
    expect(runCall?.body).toEqual({ host_id: 'PC-OFFICE-01', alert_id: 'ALT-1' });
  });

  it('exports, imports and resets playbooks for admins', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(withMe(playbookRoutes({})));
    renderApp('/playbooks');

    const transfer = await screen.findByRole('region', { name: 'انتقال پلی‌بوک' });
    await user.selectOptions(within(transfer).getByLabelText('قالب برون‌بری'), 'json');
    await user.click(within(transfer).getByRole('button', { name: 'برون‌بری' }));
    const exported = await within(transfer).findByLabelText('محتوای برون‌بری پلی‌بوک');
    expect(exported).toHaveValue('playbooks:\n  - id: auto-isolate-critical\n');
    const exportCall = fetchMock.calls.find(
      (call) => call.url.pathname === '/api/v1/playbooks/export',
    );
    expect(exportCall?.url.searchParams.get('format')).toBe('json');

    const importArea = within(transfer).getByLabelText('محتوای درون‌ریزی پلی‌بوک');
    await user.click(importArea);
    await user.paste('playbooks: []');
    await user.click(within(transfer).getByRole('checkbox'));
    await user.click(within(transfer).getByRole('button', { name: 'درون‌ریزی' }));
    expect(await screen.findByText(/پلی‌بوک درون‌ریزی شد/)).toBeInTheDocument();
    const importCall = fetchMock.calls.find(
      (call) => call.url.pathname === '/api/v1/playbooks/import',
    );
    expect(importCall?.body).toEqual({
      content: 'playbooks: []',
      format: 'auto',
      overwrite: true,
    });

    await user.click(within(transfer).getByRole('button', { name: 'بازگردانی پلی‌بوک‌های داخلی' }));
    expect(await screen.findByText(/پلی‌بوک داخلی به حالت اولیه بازگشت/)).toBeInTheDocument();
    const resetCall = fetchMock.calls.find(
      (call) => call.method === 'POST' && call.url.pathname === '/api/v1/playbooks/reset',
    );
    expect(resetCall).toBeTruthy();
  });

  it('filters run history by status and hides admin controls from analysts', async () => {
    const analyst = { id: 2, username: 'sara', role: 'analyst', is_active: true };
    seedAuth('tok', analyst);
    const fetchMock = mockFetch(withMe(playbookRoutes({}), analyst));
    renderApp('/playbooks');

    await screen.findByRole('table', { name: 'فهرست پلی‌بوک‌ها' });
    expect(screen.queryByRole('region', { name: 'اجرای دستی پلی‌بوک' })).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'انتقال پلی‌بوک' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'فعال‌سازی' })).not.toBeInTheDocument();

    await userEvent.setup().selectOptions(screen.getByLabelText('وضعیت اجرا'), 'failed');
    await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) =>
          item.url.pathname === '/api/v1/playbooks/runs' &&
          item.url.searchParams.get('status') === 'failed',
      );
      expect(call).toBeTruthy();
    });
  });
});
