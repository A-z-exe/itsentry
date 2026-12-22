import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp, seedAuth, withMe } from '../test/helpers';
import type { MockRequest, MockResult } from '../test/helpers';
import { permissionLabel } from '../lib/advanced';
import { ROLE_LABELS } from '../lib/response';
import { EMPTY_VALUE, formatNumber } from '../lib/format';
import type { RbacMatrix, RoleInfo, TenantItem, User } from '../types';

const permissions = ['agents.read', 'events.read', 'rbac.manage', 'audit.read'];

const roles: RoleInfo[] = [
  {
    role: 'admin',
    description: 'دسترسی کامل به تمام قابلیت‌ها',
    permissions: ['agents.read', 'events.read', 'rbac.manage', 'audit.read'],
  },
  {
    role: 'analyst',
    description: 'تحلیل رویدادها و پاسخ به هشدارها',
    permissions: ['agents.read', 'events.read'],
  },
  {
    role: 'auditor',
    description: 'ممیزی و گزارش‌گیری انطباق',
    permissions: ['agents.read', 'audit.read'],
  },
  {
    role: 'viewer',
    description: 'مشاهده داشبورد و هشدارها',
    permissions: ['events.read'],
  },
];

const matrixFixture: RbacMatrix = {
  roles,
  permissions,
  current_role: 'admin',
  current_permissions: permissions,
};

const userFixtures: User[] = [
  { id: 1, username: 'admin', role: 'admin', tenant_id: 'default', is_active: true },
  { id: 2, username: 'sara', role: 'analyst', tenant_id: 'default', is_active: true },
  { id: 3, username: 'reza', role: 'viewer', tenant_id: 'acme', is_active: false },
];

const tenantFixtures: TenantItem[] = [
  {
    id: 'default',
    name: 'مستأجر پیش‌فرض',
    description: 'مستأجر پیش‌فرض سامانه',
    is_active: true,
    created_at: '2026-12-16T08:00:00Z',
    agents_count: 3,
    users_count: 2,
  },
  {
    id: 'acme',
    name: 'شرکت آکمه',
    description: '',
    is_active: false,
    created_at: '2026-12-16T09:00:00Z',
    agents_count: 0,
    users_count: 1,
  },
];

interface TestState {
  users: User[];
  tenants: TenantItem[];
}

function baseHandler(
  state: TestState,
  intercept?: (request: MockRequest) => MockResult | undefined,
) {
  return withMe((request) => {
    const overridden = intercept?.(request);
    if (overridden) return overridden;
    const path = request.url.pathname;
    const method = request.method;
    const body = (request.body ?? {}) as Record<string, unknown>;

    if (method === 'GET' && path === '/api/v1/rbac/permissions') {
      return { body: matrixFixture };
    }
    if (method === 'GET' && path === '/api/v1/rbac/users') {
      return { body: { items: state.users, total: state.users.length } };
    }
    if (method === 'GET' && path === '/api/v1/tenants') {
      return { body: { items: state.tenants, total: state.tenants.length } };
    }
    if (method === 'POST' && path === '/api/v1/rbac/users') {
      const created: User = {
        id: Math.max(0, ...state.users.map((item) => item.id)) + 1,
        username: String(body.username ?? ''),
        role: String(body.role ?? 'analyst'),
        tenant_id: String(body.tenant_id ?? 'default'),
        is_active: body.is_active !== false,
      };
      state.users.push(created);
      return { status: 201, body: created };
    }
    if (method === 'PATCH' && path.startsWith('/api/v1/rbac/users/')) {
      const id = Number(path.slice('/api/v1/rbac/users/'.length));
      const index = state.users.findIndex((item) => item.id === id);
      const updated: User = { ...state.users[index], ...(body as Partial<User>) };
      state.users[index] = updated;
      return { body: updated };
    }
    if (method === 'DELETE' && path.startsWith('/api/v1/rbac/users/')) {
      const id = Number(path.slice('/api/v1/rbac/users/'.length));
      state.users = state.users.filter((item) => item.id !== id);
      return { status: 204 };
    }
    if (method === 'POST' && path === '/api/v1/tenants') {
      const created: TenantItem = {
        id: String(body.id ?? ''),
        name: String(body.name ?? ''),
        description: String(body.description ?? ''),
        is_active: body.is_active !== false,
        created_at: '2026-12-16T10:00:00Z',
        agents_count: 0,
        users_count: 0,
      };
      state.tenants.push(created);
      return { status: 201, body: created };
    }
    if (method === 'PATCH' && path.startsWith('/api/v1/tenants/')) {
      const id = decodeURIComponent(path.slice('/api/v1/tenants/'.length));
      const index = state.tenants.findIndex((item) => item.id === id);
      const updated: TenantItem = { ...state.tenants[index], ...(body as Partial<TenantItem>) };
      state.tenants[index] = updated;
      return { body: updated };
    }
    if (method === 'DELETE' && path.startsWith('/api/v1/tenants/')) {
      const id = decodeURIComponent(path.slice('/api/v1/tenants/'.length));
      state.tenants = state.tenants.filter((item) => item.id !== id);
      return { status: 204 };
    }
    return undefined;
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('AccessControlPage', () => {
  it('loads the RBAC matrix, users and tenants in parallel', async () => {
    seedAuth();
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    expect(
      await screen.findByRole('heading', { name: 'کنترل دسترسی (RBAC) و چندمستأجری' }),
    ).toBeInTheDocument();
    const matrixSection = await screen.findByRole('region', { name: 'ماتریس نقش‌ها و مجوزها' });
    const paths = fetchMock.calls.map((call) => call.url.pathname);
    expect(paths).toEqual([
      '/api/v1/auth/me',
      '/api/v1/rbac/permissions',
      '/api/v1/rbac/users',
      '/api/v1/tenants',
    ]);

    expect(matrixSection).toHaveTextContent(
      `نقش فعلی شما: ${ROLE_LABELS.admin} — ${formatNumber(4)} مجوز فعال`,
    );
    expect(within(matrixSection).getByText('دسترسی کامل به تمام قابلیت‌ها')).toBeInTheDocument();
    expect(within(matrixSection).getByText('تحلیل رویدادها و پاسخ به هشدارها')).toBeInTheDocument();
    expect(within(matrixSection).getByText('ممیزی و گزارش‌گیری انطباق')).toBeInTheDocument();
    expect(within(matrixSection).getByText('مشاهده داشبورد و هشدارها')).toBeInTheDocument();
    expect(within(matrixSection).getAllByText(`${formatNumber(2)} مجوز`)).toHaveLength(2);
    expect(within(matrixSection).getByText(`${formatNumber(1)} مجوز`)).toBeInTheDocument();

    const matrixTable = within(matrixSection).getByRole('table', {
      name: 'جدول ماتریس دسترسی',
    });
    for (const permission of permissions) {
      expect(within(matrixTable).getByText(permission)).toBeInTheDocument();
      expect(within(matrixTable).getByText(permissionLabel(permission))).toBeInTheDocument();
    }
    expect(within(matrixTable).getAllByText('✓')).toHaveLength(9);
    expect(within(matrixTable).getAllByText('—')).toHaveLength(7);

    const usersSection = screen.getByRole('region', { name: 'فهرست کاربران' });
    expect(usersSection).toHaveTextContent(`${formatNumber(3)} کاربر ثبت‌شده`);
    const usersTable = within(usersSection).getByRole('table', { name: 'جدول کاربران' });
    expect(within(usersTable).getByText('sara')).toBeInTheDocument();
    expect(within(usersTable).getByText('reza')).toBeInTheDocument();
    expect(within(usersTable).getByLabelText('نقش کاربر sara')).toHaveValue('analyst');
    expect(within(usersTable).getByLabelText('نقش کاربر reza')).toHaveValue('viewer');
    expect(within(usersTable).getAllByText('acme').length).toBeGreaterThanOrEqual(1);
    expect(
      within(usersTable).getByRole('button', { name: 'غیرفعال‌سازی کاربر sara' }),
    ).toHaveTextContent('فعال');
    expect(
      within(usersTable).getByRole('button', { name: 'فعال‌سازی کاربر reza' }),
    ).toHaveTextContent('غیرفعال');
    expect(within(usersTable).getByRole('button', { name: 'حذف کاربر admin' })).toBeInTheDocument();

    const tenantsSection = screen.getByRole('region', { name: 'فهرست مستأجرها' });
    expect(tenantsSection).toHaveTextContent(`${formatNumber(2)} مستأجر ثبت‌شده`);
    const tenantsTable = within(tenantsSection).getByRole('table', { name: 'جدول مستأجرها' });
    expect(within(tenantsTable).getByText('default')).toBeInTheDocument();
    expect(within(tenantsTable).getByText('مستأجر پیش‌فرض')).toBeInTheDocument();
    expect(within(tenantsTable).getByText('شرکت آکمه')).toBeInTheDocument();
    expect(within(tenantsTable).getByText(EMPTY_VALUE)).toBeInTheDocument();
    expect(
      within(tenantsTable).getByRole('button', { name: 'غیرفعال‌سازی مستأجر default' }),
    ).toHaveTextContent('فعال');
    expect(
      within(tenantsTable).getByRole('button', { name: 'فعال‌سازی مستأجر acme' }),
    ).toHaveTextContent('غیرفعال');
    expect(within(tenantsTable).getByText(formatNumber(3))).toBeInTheDocument();
    expect(within(tenantsTable).getByText(formatNumber(2))).toBeInTheDocument();
    expect(within(tenantsTable).getByText(formatNumber(0))).toBeInTheDocument();
    expect(within(tenantsTable).getByText(formatNumber(1))).toBeInTheDocument();
  });

  it('creates a user with trimmed values, resets the form and reloads the lists', async () => {
    const user = userEvent.setup();
    seedAuth();
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    await screen.findByRole('table', { name: 'جدول کاربران' });
    await user.type(screen.getByLabelText('نام کاربری'), '  nima  ');
    await user.type(screen.getByLabelText('رمز عبور'), 'Str0ngPass!');
    await user.selectOptions(screen.getByLabelText('نقش'), 'auditor');
    const tenantInput = screen.getByLabelText('مستأجر');
    await user.clear(tenantInput);
    await user.type(tenantInput, '  acme  ');
    await user.click(screen.getByLabelText('حساب فعال باشد'));
    await user.click(screen.getByRole('button', { name: 'ایجاد کاربر' }));

    const postCall = await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) => item.method === 'POST' && item.url.pathname === '/api/v1/rbac/users',
      );
      expect(call).toBeTruthy();
      return call as MockRequest;
    });
    expect(postCall.body).toEqual({
      username: 'nima',
      password: 'Str0ngPass!',
      role: 'auditor',
      tenant_id: 'acme',
      is_active: false,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('کاربر «nima» ایجاد شد');
    await waitFor(() => {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
    expect(screen.getByLabelText('نام کاربری')).toHaveValue('');
    expect(screen.getByLabelText('رمز عبور')).toHaveValue('');
    expect(screen.getByLabelText('نقش')).toHaveValue('analyst');
    expect(screen.getByLabelText('مستأجر')).toHaveValue('default');
    expect(screen.getByLabelText('حساب فعال باشد')).toBeChecked();

    const usersTable = await screen.findByRole('table', { name: 'جدول کاربران' });
    expect(await within(usersTable).findByText('nima')).toBeInTheDocument();
    const userListCalls = fetchMock.calls.filter(
      (item) => item.method === 'GET' && item.url.pathname === '/api/v1/rbac/users',
    );
    expect(userListCalls).toHaveLength(2);
  });

  it('falls back to the default tenant and active flag when creating a user', async () => {
    const user = userEvent.setup();
    seedAuth();
    const state: TestState = { users: [], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    await screen.findByText('هیچ کاربری یافت نشد');
    await user.type(screen.getByLabelText('نام کاربری'), 'viewer1');
    await user.type(screen.getByLabelText('رمز عبور'), 'Passw0rd!');
    await user.clear(screen.getByLabelText('مستأجر'));
    await user.click(screen.getByRole('button', { name: 'ایجاد کاربر' }));

    const postCall = await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) => item.method === 'POST' && item.url.pathname === '/api/v1/rbac/users',
      );
      expect(call).toBeTruthy();
      return call as MockRequest;
    });
    expect(postCall.body).toEqual({
      username: 'viewer1',
      password: 'Passw0rd!',
      role: 'analyst',
      tenant_id: 'default',
      is_active: true,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('کاربر «viewer1» ایجاد شد');
    expect(await screen.findByRole('table', { name: 'جدول کاربران' })).toBeInTheDocument();
  });

  it('surfaces user creation errors without clearing the form', async () => {
    const user = userEvent.setup();
    seedAuth();
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(
      baseHandler(state, (request) => {
        if (request.method === 'POST' && request.url.pathname === '/api/v1/rbac/users') {
          return { status: 409, body: { detail: 'کاربر با این نام کاربری از قبل وجود دارد' } };
        }
        return undefined;
      }),
    );
    renderApp('/access');

    await screen.findByRole('table', { name: 'جدول کاربران' });
    await user.type(screen.getByLabelText('نام کاربری'), 'sara');
    await user.type(screen.getByLabelText('رمز عبور'), 'Passw0rd!');
    await user.click(screen.getByRole('button', { name: 'ایجاد کاربر' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'کاربر با این نام کاربری از قبل وجود دارد',
    );
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(screen.getByLabelText('نام کاربری')).toHaveValue('sara');
    expect(screen.getByLabelText('رمز عبور')).toHaveValue('Passw0rd!');
    const userListCalls = fetchMock.calls.filter(
      (item) => item.method === 'GET' && item.url.pathname === '/api/v1/rbac/users',
    );
    expect(userListCalls).toHaveLength(1);
  });

  it('toggles user activation and changes a user role', async () => {
    const user = userEvent.setup();
    seedAuth();
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    const usersTable = await screen.findByRole('table', { name: 'جدول کاربران' });
    await user.click(within(usersTable).getByRole('button', { name: 'غیرفعال‌سازی کاربر sara' }));
    expect(await screen.findByRole('status')).toHaveTextContent('کاربر «sara» غیرفعال شد');
    await waitFor(() => {
      expect(
        within(usersTable).getByRole('button', { name: 'فعال‌سازی کاربر sara' }),
      ).toHaveTextContent('غیرفعال');
    });

    await user.click(within(usersTable).getByRole('button', { name: 'فعال‌سازی کاربر sara' }));
    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent('کاربر «sara» فعال شد');
      expect(
        within(usersTable).getByRole('button', { name: 'غیرفعال‌سازی کاربر sara' }),
      ).toHaveTextContent('فعال');
    });

    await user.selectOptions(within(usersTable).getByLabelText('نقش کاربر sara'), 'auditor');
    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent(
        `نقش کاربر «sara» به ${ROLE_LABELS.auditor} تغییر کرد`,
      );
    });
    expect(within(usersTable).getByLabelText('نقش کاربر sara')).toHaveValue('auditor');

    const patchCalls = fetchMock.calls.filter((item) => item.method === 'PATCH');
    expect(patchCalls.map((call) => call.url.pathname)).toEqual([
      '/api/v1/rbac/users/2',
      '/api/v1/rbac/users/2',
      '/api/v1/rbac/users/2',
    ]);
    expect(patchCalls.map((call) => call.body)).toEqual([
      { is_active: false },
      { is_active: true },
      { role: 'auditor' },
    ]);
  });

  it('deletes a user only after confirmation', async () => {
    const user = userEvent.setup();
    seedAuth();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    const usersTable = await screen.findByRole('table', { name: 'جدول کاربران' });
    await user.click(within(usersTable).getByRole('button', { name: 'حذف کاربر sara' }));
    expect(confirmSpy).toHaveBeenCalledWith('کاربر «sara» حذف شود؟');
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(false);
    expect(within(usersTable).getByText('sara')).toBeInTheDocument();

    confirmSpy.mockReturnValue(true);
    await user.click(within(usersTable).getByRole('button', { name: 'حذف کاربر sara' }));
    expect(await screen.findByRole('status')).toHaveTextContent('کاربر «sara» حذف شد');
    await waitFor(() => {
      expect(within(usersTable).queryByText('sara')).not.toBeInTheDocument();
    });
    expect(
      within(usersTable).queryByRole('button', { name: 'حذف کاربر sara' }),
    ).not.toBeInTheDocument();
    const deleteCalls = fetchMock.calls.filter((call) => call.method === 'DELETE');
    expect(deleteCalls).toHaveLength(1);
    expect(deleteCalls[0].url.pathname).toBe('/api/v1/rbac/users/2');
  });

  it('creates, toggles and deletes tenants with confirmation', async () => {
    const user = userEvent.setup();
    seedAuth();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    const fetchMock = mockFetch(baseHandler(state));
    renderApp('/access');

    await screen.findByRole('table', { name: 'جدول مستأجرها' });
    await user.type(screen.getByLabelText('شناسه مستأجر'), '  globex ');
    await user.type(screen.getByLabelText('نام مستأجر'), ' شرکت گلوبکس ');
    await user.type(screen.getByLabelText('توضیحات مستأجر'), 'واحد امنیت');
    await user.click(screen.getByRole('button', { name: 'ایجاد مستأجر' }));

    const postCall = await waitFor(() => {
      const call = fetchMock.calls.find(
        (item) => item.method === 'POST' && item.url.pathname === '/api/v1/tenants',
      );
      expect(call).toBeTruthy();
      return call as MockRequest;
    });
    expect(postCall.body).toEqual({
      id: 'globex',
      name: 'شرکت گلوبکس',
      description: 'واحد امنیت',
      is_active: true,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('مستأجر «شرکت گلوبکس» ایجاد شد');
    expect(screen.getByLabelText('شناسه مستأجر')).toHaveValue('');
    expect(screen.getByLabelText('نام مستأجر')).toHaveValue('');
    expect(screen.getByLabelText('توضیحات مستأجر')).toHaveValue('');
    expect(screen.getByLabelText('مستأجر فعال باشد')).toBeChecked();

    const tenantsTable = await screen.findByRole('table', { name: 'جدول مستأجرها' });
    expect(await within(tenantsTable).findByText('globex')).toBeInTheDocument();

    await user.click(within(tenantsTable).getByRole('button', { name: 'فعال‌سازی مستأجر acme' }));
    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent('مستأجر «acme» فعال شد');
      expect(
        within(tenantsTable).getByRole('button', { name: 'غیرفعال‌سازی مستأجر acme' }),
      ).toHaveTextContent('فعال');
    });

    confirmSpy.mockReturnValue(false);
    await user.click(within(tenantsTable).getByRole('button', { name: 'حذف مستأجر acme' }));
    expect(confirmSpy).toHaveBeenCalledWith('مستأجر «acme» حذف شود؟');
    expect(fetchMock.calls.some((call) => call.method === 'DELETE')).toBe(false);
    expect(within(tenantsTable).getByText('acme')).toBeInTheDocument();

    confirmSpy.mockReturnValue(true);
    await user.click(within(tenantsTable).getByRole('button', { name: 'حذف مستأجر acme' }));
    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent('مستأجر «acme» حذف شد');
      expect(within(tenantsTable).queryByText('acme')).not.toBeInTheDocument();
    });
    const deleteCalls = fetchMock.calls.filter((call) => call.method === 'DELETE');
    expect(deleteCalls).toHaveLength(1);
    expect(deleteCalls[0].url.pathname).toBe('/api/v1/tenants/acme');

    const patchTenantCalls = fetchMock.calls.filter(
      (call) => call.method === 'PATCH' && call.url.pathname.startsWith('/api/v1/tenants/'),
    );
    expect(patchTenantCalls).toHaveLength(1);
    expect(patchTenantCalls[0].url.pathname).toBe('/api/v1/tenants/acme');
    expect(patchTenantCalls[0].body).toEqual({ is_active: true });
  });

  it('shows empty states when there are no users or tenants', async () => {
    seedAuth();
    const state: TestState = { users: [], tenants: [] };
    mockFetch(baseHandler(state));
    renderApp('/access');

    expect(await screen.findByText('هیچ کاربری یافت نشد')).toBeInTheDocument();
    expect(screen.getByText('هیچ مستأجری یافت نشد')).toBeInTheDocument();
    expect(screen.getByText(`${formatNumber(0)} کاربر ثبت‌شده`)).toBeInTheDocument();
    expect(screen.getByText(`${formatNumber(0)} مستأجر ثبت‌شده`)).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'جدول ماتریس دسترسی' })).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'جدول کاربران' })).not.toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'جدول مستأجرها' })).not.toBeInTheDocument();
  });

  it('reports load failures and recovers on refresh', async () => {
    const user = userEvent.setup();
    seedAuth();
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    let fail = true;
    const fetchMock = mockFetch(
      baseHandler(state, (request) => {
        if (
          fail &&
          request.method === 'GET' &&
          request.url.pathname === '/api/v1/rbac/permissions'
        ) {
          return { status: 403, body: { detail: 'دسترسی لازم (rbac.read) وجود ندارد' } };
        }
        return undefined;
      }),
    );
    renderApp('/access');

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'دسترسی لازم (rbac.read) وجود ندارد',
    );
    expect(await screen.findByText('ماتریس نقش‌ها در دسترس نیست')).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'جدول ماتریس دسترسی' })).not.toBeInTheDocument();
    expect(screen.getByText('هیچ کاربری یافت نشد')).toBeInTheDocument();
    expect(screen.getByText('هیچ مستأجری یافت نشد')).toBeInTheDocument();

    fail = false;
    await user.click(screen.getByRole('button', { name: 'بروزرسانی' }));
    expect(await screen.findByRole('table', { name: 'جدول ماتریس دسترسی' })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    });
    expect(await screen.findByRole('table', { name: 'جدول کاربران' })).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'جدول مستأجرها' })).toBeInTheDocument();
    const matrixCalls = fetchMock.calls.filter(
      (call) => call.url.pathname === '/api/v1/rbac/permissions',
    );
    expect(matrixCalls).toHaveLength(2);
  });

  it('surfaces tenant creation and deletion errors from the API', async () => {
    const user = userEvent.setup();
    seedAuth();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const state: TestState = { users: [...userFixtures], tenants: [...tenantFixtures] };
    mockFetch(
      baseHandler(state, (request) => {
        if (request.method === 'POST' && request.url.pathname === '/api/v1/tenants') {
          return { status: 409, body: { detail: 'مستأجری با این شناسه از قبل وجود دارد' } };
        }
        if (request.method === 'DELETE' && request.url.pathname === '/api/v1/tenants/default') {
          return { status: 409, body: { detail: 'مستأجر پیش‌فرض قابل حذف نیست' } };
        }
        return undefined;
      }),
    );
    renderApp('/access');

    const tenantsTable = await screen.findByRole('table', { name: 'جدول مستأجرها' });
    await user.type(screen.getByLabelText('شناسه مستأجر'), 'acme');
    await user.type(screen.getByLabelText('نام مستأجر'), 'تکراری');
    await user.click(screen.getByRole('button', { name: 'ایجاد مستأجر' }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('مستأجری با این شناسه از قبل وجود دارد');
    });
    expect(screen.getByLabelText('شناسه مستأجر')).toHaveValue('acme');
    expect(screen.getByLabelText('نام مستأجر')).toHaveValue('تکراری');

    await user.click(within(tenantsTable).getByRole('button', { name: 'حذف مستأجر default' }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('مستأجر پیش‌فرض قابل حذف نیست');
    });
    expect(within(tenantsTable).getByText('default')).toBeInTheDocument();
  });
});
