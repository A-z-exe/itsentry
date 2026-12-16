import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  mockFetch,
  renderApp,
  sampleRule,
  sampleThresholdRule,
  seedAuth,
  withMe,
} from '../test/helpers';
import type { RuleItem } from '../types';

function rulesBody(items: RuleItem[] = [sampleRule, sampleThresholdRule]) {
  return { body: { items, total: items.length } };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('RulesPage', () => {
  it('lists rules with kind labels, builtin tag and toggles', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    expect(await screen.findByRole('heading', { name: 'قوانین تشخیص' })).toBeInTheDocument();
    const table = await screen.findByRole('table');
    expect(within(table).getByText('sensitive-file-change')).toBeInTheDocument();
    expect(within(table).getByText('port-scan')).toBeInTheDocument();
    expect(within(table).getAllByText('پیش‌فرض')).toHaveLength(2);
    expect(within(table).getByText('تطبیق شرط')).toBeInTheDocument();
    expect(within(table).getByText('آستانه پنجره‌ای')).toBeInTheDocument();
    expect(within(table).getByText('بحرانی')).toBeInTheDocument();
    expect(within(table).getByText('بالا')).toBeInTheDocument();
    expect(screen.getByText('۲ قانون')).toBeInTheDocument();
  });

  it('sends enabled/severity filters to the API and searches locally', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    await screen.findByRole('table');
    await user.selectOptions(screen.getByLabelText('وضعیت'), 'true');
    await waitFor(() => {
      const calls = fetchMock.calls.filter((call) => call.url.pathname === '/api/v1/rules');
      expect(calls[calls.length - 1].url.search).toBe('?enabled=true');
    });

    await user.selectOptions(screen.getByLabelText('شدت'), 'high');
    await waitFor(() => {
      const calls = fetchMock.calls.filter((call) => call.url.pathname === '/api/v1/rules');
      expect(calls[calls.length - 1].url.search).toBe('?enabled=true&severity=high');
    });

    await user.type(screen.getByLabelText('جستجو'), 'port');
    expect(screen.getByText('port-scan')).toBeInTheDocument();
    expect(screen.queryByText('sensitive-file-change')).not.toBeInTheDocument();
    expect(screen.getByText('۱ قانون')).toBeInTheDocument();
  });

  it('toggles a rule through PATCH and reports failures', async () => {
    const user = userEvent.setup();
    seedAuth();
    const disabled = { ...sampleRule, enabled: false };
    let failToggle = false;
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        if (
          request.method === 'PATCH' &&
          request.url.pathname === '/api/v1/rules/sensitive-file-change'
        ) {
          if (failToggle) return { status: 502, body: { detail: 'خطای ذخیره قانون' } };
          return { body: disabled };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    const table = await screen.findByRole('table');
    const toggle = within(table).getByRole('button', {
      name: 'غیرفعال‌سازی sensitive-file-change',
    });
    await user.click(toggle);
    await waitFor(() => {
      expect(
        within(table).getByRole('button', { name: 'فعال‌سازی sensitive-file-change' }),
      ).toHaveTextContent('غیرفعال');
    });
    const patchCall = fetchMock.calls.find((call) => call.method === 'PATCH');
    expect(patchCall?.body).toEqual({ enabled: false });
    expect(screen.getByRole('status')).toHaveTextContent('غیرفعال شد');

    failToggle = true;
    await user.click(
      within(table).getByRole('button', { name: 'فعال‌سازی sensitive-file-change' }),
    );
    expect(await screen.findByRole('alert')).toHaveTextContent('خطای ذخیره قانون');
  });

  it('creates a match rule with a validated payload', async () => {
    const user = userEvent.setup();
    seedAuth();
    const created: RuleItem = {
      ...sampleRule,
      id: 'my-custom-rule',
      name: 'قانون سفارشی',
      description: '',
      category: 'CUSTOM_CATEGORY',
      severity: 'medium',
      priority: 5,
      is_builtin: false,
      conditions: [{ field: 'sensitive', operator: 'equals', value: true, case_sensitive: false }],
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/rules') {
          return { status: 201, body: created };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    await screen.findByRole('table');
    await user.click(screen.getByRole('button', { name: 'قانون جدید' }));
    const form = screen.getByRole('form', { name: 'ایجاد قانون جدید' });

    await user.click(within(form).getByRole('button', { name: 'ایجاد قانون' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(
      'شناسه باید با حرف کوچک شروع شود',
    );

    await user.type(within(form).getByLabelText('شناسه (id)'), 'my-custom-rule');
    await user.type(within(form).getByLabelText('نام قانون'), 'قانون سفارشی');
    await user.type(within(form).getByLabelText('دسته‌بندی'), 'CUSTOM_CATEGORY');
    await user.selectOptions(within(form).getByLabelText('شدت'), 'medium');
    await user.clear(within(form).getByLabelText('اولویت'));
    await user.type(within(form).getByLabelText('اولویت'), '5');
    await user.click(within(form).getByRole('button', { name: 'افزودن شرط' }));
    await user.type(within(form).getByLabelText('فیلد شرط 1'), 'sensitive');
    await user.type(within(form).getByLabelText('مقدار شرط 1'), 'true');
    await user.click(within(form).getByRole('button', { name: 'ایجاد قانون' }));

    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.method === 'POST')).toBe(true);
    });
    const postCall = fetchMock.calls.find((call) => call.method === 'POST');
    expect(postCall?.url.pathname).toBe('/api/v1/rules');
    expect(postCall?.body).toEqual({
      id: 'my-custom-rule',
      name: 'قانون سفارشی',
      description: '',
      enabled: true,
      event_type: 'fim.event',
      category: 'CUSTOM_CATEGORY',
      severity: 'medium',
      kind: 'match',
      priority: 5,
      conditions: [{ field: 'sensitive', operator: 'equals', value: true, case_sensitive: false }],
      cooldown_sec: null,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('قانون «my-custom-rule» ایجاد شد');
    expect(screen.queryByRole('form', { name: 'ایجاد قانون جدید' })).not.toBeInTheDocument();
  });

  it('shows a server error inside the form (duplicate id) and allows cancelling', async () => {
    const user = userEvent.setup();
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/rules') {
          return { status: 409, body: { detail: 'قانونی با شناسه «port-scan» از قبل وجود دارد' } };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    await screen.findByRole('table');
    await user.click(screen.getByRole('button', { name: 'قانون جدید' }));
    const form = screen.getByRole('form', { name: 'ایجاد قانون جدید' });
    await user.type(within(form).getByLabelText('شناسه (id)'), 'port-scan');
    await user.type(within(form).getByLabelText('نام قانون'), 'تکراری');
    await user.type(within(form).getByLabelText('دسته‌بندی'), 'PORT_SCAN');
    await user.click(within(form).getByRole('button', { name: 'ایجاد قانون' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(
      'قانونی با شناسه «port-scan» از قبل وجود دارد',
    );

    await user.click(within(form).getByRole('button', { name: 'انصراف' }));
    expect(screen.queryByRole('form', { name: 'ایجاد قانون جدید' })).not.toBeInTheDocument();
  });

  it('edits a threshold rule (prefilled) and sends PUT with threshold settings', async () => {
    const user = userEvent.setup();
    seedAuth();
    const updated = {
      ...sampleThresholdRule,
      definition: { ...sampleThresholdRule.definition, threshold: 12 },
    };
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        if (request.method === 'PUT' && request.url.pathname === '/api/v1/rules/port-scan') {
          return { body: updated };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    const table = await screen.findByRole('table');
    await user.click(within(table).getByRole('button', { name: 'ویرایش port-scan' }));
    const form = screen.getByRole('form', { name: 'ویرایش قانون' });
    expect(within(form).getByLabelText('شناسه (id)')).toBeDisabled();
    expect(within(form).getByLabelText('شناسه (id)')).toHaveValue('port-scan');
    expect(within(form).getByLabelText('نوع قانون')).toHaveValue('threshold');
    expect(within(form).getByLabelText('فیلد تجمیع')).toHaveValue('port');
    expect(within(form).getByLabelText('گروه‌بندی بر اساس (اختیاری)')).toHaveValue('source_ip');
    expect(within(form).getByLabelText('آستانه')).toHaveValue('10');
    expect(within(form).getByLabelText('پنجره زمانی (ثانیه)')).toHaveValue('5');

    await user.clear(within(form).getByLabelText('آستانه'));
    await user.type(within(form).getByLabelText('آستانه'), '12');
    await user.click(within(form).getByRole('button', { name: 'ذخیره تغییرات' }));

    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.method === 'PUT')).toBe(true);
    });
    const putCall = fetchMock.calls.find((call) => call.method === 'PUT');
    expect(putCall?.url.pathname).toBe('/api/v1/rules/port-scan');
    expect(putCall?.body).toEqual({
      id: 'port-scan',
      name: 'اسکن پورت',
      description: 'بیش از ۱۰ پورت متمایز در ۵ ثانیه',
      enabled: true,
      event_type: 'network.connection',
      category: 'PORT_SCAN',
      severity: 'high',
      kind: 'threshold',
      priority: 25,
      conditions: [],
      cooldown_sec: null,
      aggregate: 'distinct',
      field: 'port',
      group_by: 'source_ip',
      operator: 'gt',
      threshold: 12,
      window_sec: 5,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('قانون «port-scan» به‌روزرسانی شد');
  });

  it('deletes a rule after confirmation and resets defaults', async () => {
    const user = userEvent.setup();
    seedAuth();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
    let items = [sampleRule, sampleThresholdRule];
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody(items);
        }
        if (request.method === 'DELETE' && request.url.pathname === '/api/v1/rules/port-scan') {
          items = [sampleRule];
          return { status: 204 };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/rules/reset') {
          items = [sampleRule, sampleThresholdRule];
          return { body: { ok: true, rules: items } };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    let table = await screen.findByRole('table');
    await user.click(within(table).getByRole('button', { name: 'حذف port-scan' }));
    expect(confirmSpy).toHaveBeenCalled();
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(false);

    confirmSpy.mockReturnValue(true);
    await user.click(within(table).getByRole('button', { name: 'حذف port-scan' }));
    await waitFor(() => {
      expect(screen.queryByText('port-scan')).not.toBeInTheDocument();
    });
    const deleteCall = fetchMock.calls.find((call) => call.method === 'DELETE');
    expect(deleteCall?.url.pathname).toBe('/api/v1/rules/port-scan');
    expect(screen.getByRole('status')).toHaveTextContent('قانون «port-scan» حذف شد');

    await user.click(screen.getByRole('button', { name: 'بازنشانی پیش‌فرض‌ها' }));
    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.url.pathname === '/api/v1/rules/reset')).toBe(
        true,
      );
    });
    table = await screen.findByRole('table');
    expect(within(table).getByText('port-scan')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('قوانین پیش‌فرض بازگردانی شد');
  });

  it('exports rules as YAML/JSON and imports a rule document', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules') {
          return rulesBody();
        }
        if (request.method === 'GET' && request.url.pathname === '/api/v1/rules/export') {
          return {
            body: {
              format: request.url.searchParams.get('format'),
              content: 'rules:\n  - id: exported-rule\n',
            },
          };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/rules/import') {
          return { body: { imported: 1, rules: [sampleRule] } };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    await screen.findByRole('table');
    await user.selectOptions(screen.getByLabelText('قالب خروجی'), 'json');
    await user.click(screen.getByRole('button', { name: 'دریافت خروجی' }));
    await waitFor(() => {
      expect(screen.getByLabelText('محتوای خروجی')).toHaveValue('rules:\n  - id: exported-rule\n');
    });
    const exportCall = fetchMock.calls.find((call) => call.url.pathname === '/api/v1/rules/export');
    expect(exportCall?.url.search).toBe('?format=json');

    await user.click(screen.getByRole('button', { name: 'انتقال به بخش ورود' }));
    expect(screen.getByLabelText('محتوای ورود قوانین')).toHaveValue(
      'rules:\n  - id: exported-rule\n',
    );

    await user.selectOptions(screen.getByLabelText('قالب ورودی'), 'yaml');
    await user.click(screen.getByLabelText('جایگزینی کامل قوانین موجود'));
    const listCallsBefore = fetchMock.calls.filter(
      (call) => call.method === 'GET' && call.url.pathname === '/api/v1/rules',
    ).length;
    await user.click(screen.getByRole('button', { name: 'ورود قوانین' }));

    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.method === 'POST')).toBe(true);
    });
    const importCall = fetchMock.calls.find((call) => call.method === 'POST');
    expect(importCall?.url.pathname).toBe('/api/v1/rules/import');
    expect(importCall?.body).toEqual({
      content: 'rules:\n  - id: exported-rule\n',
      format: 'yaml',
      replace: true,
    });
    await waitFor(() => {
      const listCallsAfter = fetchMock.calls.filter(
        (call) => call.method === 'GET' && call.url.pathname === '/api/v1/rules',
      ).length;
      expect(listCallsAfter).toBe(listCallsBefore + 1);
    });
    expect(
      screen
        .getAllByRole('status')
        .map((node) => node.textContent)
        .join(' '),
    ).toContain('قانون وارد شد');
  });

  it('shows an error banner when loading rules fails', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.url.pathname === '/api/v1/rules') {
          return { status: 500, body: { detail: 'خطای بارگذاری قوانین' } };
        }
        return undefined;
      }),
    );
    renderApp('/rules');

    expect(await screen.findByRole('alert')).toHaveTextContent('خطای بارگذاری قوانین');
  });
});
