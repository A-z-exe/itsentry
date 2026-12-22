import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import type { YaraRuleItem, YaraScanResponse } from '../types';

const demoRule: YaraRuleItem = {
  id: 'demo-rule',
  name: 'قاعده نمونه',
  description: 'شناسایی رشته آزمایشی',
  source: 'rule demo { strings: $a = "malware" condition: $a }',
  enabled: true,
  severity: 'high',
  tags: ['ransomware', 'windows'],
  is_builtin: false,
  rule_names: ['demo'],
  created_at: '2026-12-16T08:00:00Z',
  updated_at: '2026-12-16T08:00:00Z',
};

const builtinRule: YaraRuleItem = {
  id: 'eicar',
  name: 'EICAR',
  description: '',
  source: 'rule eicar { strings: $a = "EICAR" condition: $a }',
  enabled: true,
  severity: 'critical',
  tags: [],
  is_builtin: true,
  rule_names: ['eicar_test'],
  created_at: '2026-12-16T08:00:00Z',
  updated_at: '2026-12-16T08:00:00Z',
};

const scanFixture: YaraScanResponse = {
  scanned_bytes: 1536,
  rules_evaluated: 2,
  matched: [
    {
      rule_id: 'demo-rule',
      rule: 'demo',
      tags: ['ransomware'],
      severity: 'high',
      meta: { author: 'x' },
      matched_strings: ['$a'],
    },
    {
      rule_id: 'eicar',
      rule: 'eicar_test',
      tags: [],
      severity: 'low',
      meta: {},
      matched_strings: [],
    },
  ],
  matches_count: 2,
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('YaraPage', () => {
  it('lists YARA rules with severity, tags, builtin badge and toggle state', async () => {
    seedAuth();
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items: [demoRule, builtinRule], total: 2 } };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    expect(await screen.findByRole('heading', { name: 'اسکنر YARA' })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'جدول قواعد YARA' });
    expect(within(table).getByText('demo-rule')).toBeInTheDocument();
    expect(within(table).getByText('قاعده نمونه')).toBeInTheDocument();
    expect(within(table).getByText('شناسایی رشته آزمایشی')).toBeInTheDocument();
    expect(within(table).getByText('بالا')).toBeInTheDocument();
    expect(within(table).getByText('بحرانی')).toBeInTheDocument();
    expect(within(table).getByText('ransomware, windows')).toBeInTheDocument();
    expect(within(table).getByText('demo')).toBeInTheDocument();
    expect(within(table).getByText('eicar_test')).toBeInTheDocument();
    expect(within(table).getByText('سفارشی')).toBeInTheDocument();
    expect(within(table).getByText('پیش‌فرض')).toBeInTheDocument();
    expect(within(table).getAllByText('فعال').length).toBeGreaterThanOrEqual(2);
    expect(
      within(table).getByRole('button', { name: 'غیرفعال‌سازی demo-rule' }),
    ).toBeInTheDocument();
  });

  it('creates a new rule and posts the trimmed payload', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items: [demoRule], total: 1 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/yara/rules') {
          return {
            status: 201,
            body: {
              ...demoRule,
              id: 'new-rule',
              name: 'قاعده جدید',
              severity: 'critical',
              tags: ['botnet', 'linux'],
            },
          };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    await screen.findByRole('table', { name: 'جدول قواعد YARA' });
    await user.click(screen.getByRole('button', { name: 'قاعده جدید' }));
    expect(screen.getByRole('region', { name: 'ایجاد قاعده YARA' })).toBeInTheDocument();

    await user.type(screen.getByLabelText('شناسه قاعده'), 'new-rule');
    await user.type(screen.getByLabelText('نام'), 'قاعده جدید');
    await user.selectOptions(screen.getByLabelText('شدت'), 'critical');
    await user.type(screen.getByLabelText('برچسب‌ها (با کاما جدا کنید)'), 'botnet, linux ,');
    await user.type(screen.getByLabelText('توضیحات'), 'توضیح کوتاه');
    fireEvent.change(screen.getByLabelText('سورس YARA'), {
      target: { value: 'rule fresh { strings: $a = "bot" condition: $a }' },
    });
    await user.click(screen.getByRole('button', { name: 'ایجاد قاعده' }));

    await waitFor(() => {
      const post = fetchMock.calls.find(
        (call) => call.method === 'POST' && call.url.pathname === '/api/v1/yara/rules',
      );
      expect(post?.body).toEqual({
        id: 'new-rule',
        name: 'قاعده جدید',
        description: 'توضیح کوتاه',
        source: 'rule fresh { strings: $a = "bot" condition: $a }',
        enabled: true,
        severity: 'critical',
        tags: ['botnet', 'linux'],
      });
    });
    expect(await screen.findByRole('status')).toHaveTextContent('قاعده YARA «new-rule» ایجاد شد');
    expect(screen.queryByRole('region', { name: 'ایجاد قاعده YARA' })).not.toBeInTheDocument();
  });

  it('edits an existing rule with a fixed id', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items: [demoRule], total: 1 } };
        }
        if (request.method === 'PUT' && request.url.pathname === '/api/v1/yara/rules/demo-rule') {
          return { body: { ...demoRule, name: 'نام تازه', enabled: false, tags: [] } };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    await screen.findByRole('table', { name: 'جدول قواعد YARA' });
    await user.click(screen.getByRole('button', { name: 'ویرایش demo-rule' }));
    expect(screen.getByRole('heading', { name: 'ویرایش قاعده «demo-rule»' })).toBeInTheDocument();
    const idInput = screen.getByLabelText('شناسه قاعده');
    expect(idInput).toBeDisabled();
    expect(screen.getByLabelText('برچسب‌ها (با کاما جدا کنید)')).toHaveValue('ransomware, windows');

    const nameInput = screen.getByLabelText('نام');
    await user.clear(nameInput);
    await user.type(nameInput, 'نام تازه');
    await user.clear(screen.getByLabelText('برچسب‌ها (با کاما جدا کنید)'));
    await user.click(screen.getByLabelText('قاعده فعال باشد'));
    await user.click(screen.getByRole('button', { name: 'ذخیره تغییرات' }));

    await waitFor(() => {
      const put = fetchMock.calls.find((call) => call.method === 'PUT');
      expect(put?.body).toEqual({
        id: 'demo-rule',
        name: 'نام تازه',
        description: 'شناسایی رشته آزمایشی',
        source: demoRule.source,
        enabled: false,
        severity: 'high',
        tags: [],
      });
    });
    expect(await screen.findByRole('status')).toHaveTextContent(
      'قاعده YARA «demo-rule» به‌روزرسانی شد',
    );
    expect(screen.queryByRole('region', { name: 'ویرایش قاعده YARA' })).not.toBeInTheDocument();
  });

  it('toggles and deletes a rule with confirmation', async () => {
    const user = userEvent.setup();
    seedAuth();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let items: YaraRuleItem[] = [demoRule, builtinRule];
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items, total: items.length } };
        }
        if (request.method === 'PATCH' && request.url.pathname === '/api/v1/yara/rules/demo-rule') {
          const updated = { ...demoRule, enabled: false };
          items = items.map((item) => (item.id === demoRule.id ? updated : item));
          return { body: updated };
        }
        if (
          request.method === 'DELETE' &&
          request.url.pathname === '/api/v1/yara/rules/demo-rule'
        ) {
          items = items.filter((item) => item.id !== demoRule.id);
          return { status: 204 };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    await screen.findByRole('table', { name: 'جدول قواعد YARA' });
    await user.click(screen.getByRole('button', { name: 'غیرفعال‌سازی demo-rule' }));

    await waitFor(() => {
      const patch = fetchMock.calls.find((call) => call.method === 'PATCH');
      expect(patch?.body).toEqual({ enabled: false });
    });
    expect(await screen.findByRole('status')).toHaveTextContent(
      'قاعده YARA «demo-rule» غیرفعال شد',
    );
    expect(await screen.findByRole('button', { name: 'فعال‌سازی demo-rule' })).toBeInTheDocument();

    confirmSpy.mockReturnValue(false);
    await user.click(screen.getByRole('button', { name: 'حذف demo-rule' }));
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(false);

    confirmSpy.mockReturnValue(true);
    await user.click(screen.getByRole('button', { name: 'حذف demo-rule' }));
    await waitFor(() => {
      expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(true);
    });
    expect(await screen.findByRole('status')).toHaveTextContent('قاعده YARA «demo-rule» حذف شد');
    expect(screen.queryByTestId('yara-row-demo-rule')).not.toBeInTheDocument();
    expect(screen.getByTestId('yara-row-eicar')).toBeInTheDocument();
  });

  it('scans utf-8 and base64 content with selected rules and renders matches', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items: [demoRule], total: 1 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/yara/scan') {
          return { body: scanFixture };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    await screen.findByRole('table', { name: 'جدول قواعد YARA' });
    const content = screen.getByLabelText('محتوای مورد اسکن');
    await user.type(content, 'malware sample');
    await user.selectOptions(screen.getByLabelText('کدگذاری'), 'base64');
    await user.type(
      screen.getByLabelText('شناسه قواعد (اختیاری، با کاما جدا کنید)'),
      'demo-rule, eicar',
    );
    await user.click(screen.getByRole('button', { name: 'اسکن' }));

    await waitFor(() => {
      const post = fetchMock.calls.find(
        (call) => call.method === 'POST' && call.url.pathname === '/api/v1/yara/scan',
      );
      expect(post?.body).toEqual({
        content: 'malware sample',
        encoding: 'base64',
        rule_ids: ['demo-rule', 'eicar'],
      });
    });
    expect(await screen.findByRole('status')).toHaveTextContent(
      'اسکن YARA کامل شد: ۲ تطبیق در ۲ قاعده',
    );
    const result = screen.getByLabelText('نتیجه اسکن YARA');
    expect(within(result).getByText('1.5 KB')).toBeInTheDocument();
    const table = within(result).getByRole('table', { name: 'جدول تطبیق‌های YARA' });
    expect(within(table).getByText('demo-rule')).toBeInTheDocument();
    expect(within(table).getByText('demo')).toBeInTheDocument();
    expect(within(table).getByText('eicar')).toBeInTheDocument();
    expect(within(table).getByText('eicar_test')).toBeInTheDocument();
    expect(within(table).getByText('بالا')).toBeInTheDocument();
    expect(within(table).getByText('کم')).toBeInTheDocument();
    expect(within(table).getByText('ransomware')).toBeInTheDocument();
    expect(within(table).getByText('$a')).toBeInTheDocument();
    expect(within(table).getByText('{"author":"x"}')).toBeInTheDocument();
    expect(within(table).getAllByText('—').length).toBeGreaterThanOrEqual(2);
  });

  it('validates empty scan content, omits empty rule filters and handles no matches', async () => {
    const user = userEvent.setup();
    seedAuth();
    const fetchMock = mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          return { body: { items: [], total: 0 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/yara/scan') {
          return {
            body: { scanned_bytes: 10, rules_evaluated: 3, matched: [], matches_count: 0 },
          };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    expect(await screen.findByText('هیچ قاعده YARA تعریف نشده است')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'اسکن' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('محتوای مورد اسکن را وارد کنید');
    expect(fetchMock.calls.some((call) => call.url.pathname === '/api/v1/yara/scan')).toBe(false);

    await user.type(screen.getByLabelText('محتوای مورد اسکن'), 'clean text');
    await user.click(screen.getByRole('button', { name: 'اسکن' }));
    await waitFor(() => {
      const post = fetchMock.calls.find((call) => call.url.pathname === '/api/v1/yara/scan');
      expect(post?.body).toEqual({ content: 'clean text', encoding: 'utf-8', rule_ids: null });
    });
    expect(
      await screen.findByText('هیچ قاعده‌ای با محتوای ارسالی تطبیق نداشت'),
    ).toBeInTheDocument();
  });

  it('shows API errors for load, save, scan and delete failures', async () => {
    const user = userEvent.setup();
    seedAuth();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    let failLoad = true;
    mockFetch(
      withMe((request) => {
        if (request.method === 'GET' && request.url.pathname === '/api/v1/yara/rules') {
          if (failLoad)
            return { status: 403, body: { detail: 'دسترسی لازم (yara.read) وجود ندارد' } };
          return { body: { items: [demoRule], total: 1 } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/yara/rules') {
          return { status: 422, body: { detail: 'سورس YARA نامعتبر است: missing condition' } };
        }
        if (request.method === 'POST' && request.url.pathname === '/api/v1/yara/scan') {
          return { status: 422, body: { detail: 'محتوای base64 نامعتبر است' } };
        }
        if (
          request.method === 'DELETE' &&
          request.url.pathname === '/api/v1/yara/rules/demo-rule'
        ) {
          return { status: 409, body: { detail: 'قاعده پیش‌فرض قابل حذف نیست' } };
        }
        return undefined;
      }),
    );
    renderApp('/yara');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'دسترسی لازم (yara.read) وجود ندارد',
    );

    failLoad = false;
    await user.click(screen.getByRole('button', { name: 'بروزرسانی' }));
    await screen.findByTestId('yara-row-demo-rule');

    await user.click(screen.getByRole('button', { name: 'قاعده جدید' }));
    await user.type(screen.getByLabelText('شناسه قاعده'), 'bad');
    await user.type(screen.getByLabelText('نام'), 'بد');
    await user.type(screen.getByLabelText('سورس YARA'), 'rule bad');
    await user.click(screen.getByRole('button', { name: 'ایجاد قاعده' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'سورس YARA نامعتبر است: missing condition',
    );
    expect(screen.getByRole('region', { name: 'ایجاد قاعده YARA' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'انصراف' }));
    await user.type(screen.getByLabelText('محتوای مورد اسکن'), '!!!');
    fireEvent.submit(screen.getByRole('button', { name: 'اسکن' }).closest('form') as Element);
    expect(await screen.findByRole('alert')).toHaveTextContent('محتوای base64 نامعتبر است');

    await user.click(screen.getByRole('button', { name: 'حذف demo-rule' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('قاعده پیش‌فرض قابل حذف نیست');
  });
});
