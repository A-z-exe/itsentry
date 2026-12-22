import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { permissionLabel, ROLE_OPTIONS } from '../lib/advanced';
import { EMPTY_VALUE, formatDateTime, formatNumber } from '../lib/format';
import { ROLE_LABELS } from '../lib/response';
import type { RbacMatrix, RoleName, TenantItem, User } from '../types';

interface UserFormState {
  username: string;
  password: string;
  role: RoleName;
  tenantId: string;
  isActive: boolean;
}

interface TenantFormState {
  id: string;
  name: string;
  description: string;
  isActive: boolean;
}

const EMPTY_USER_FORM: UserFormState = {
  username: '',
  password: '',
  role: 'analyst',
  tenantId: 'default',
  isActive: true,
};

const EMPTY_TENANT_FORM: TenantFormState = {
  id: '',
  name: '',
  description: '',
  isActive: true,
};

export function AccessControlPage() {
  const [matrix, setMatrix] = useState<RbacMatrix | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [userForm, setUserForm] = useState<UserFormState>(EMPTY_USER_FORM);
  const [tenantForm, setTenantForm] = useState<TenantFormState>(EMPTY_TENANT_FORM);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [matrixResponse, usersResponse, tenantsResponse] = await Promise.all([
        api.rbacMatrix(),
        api.listUsers(),
        api.listTenants(),
      ]);
      setMatrix(matrixResponse);
      setUsers(usersResponse.items);
      setTenants(tenantsResponse.items);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const updateUserForm = <K extends keyof UserFormState>(key: K, value: UserFormState[K]) => {
    setUserForm((current) => ({ ...current, [key]: value }));
  };

  const updateTenantForm = <K extends keyof TenantFormState>(key: K, value: TenantFormState[K]) => {
    setTenantForm((current) => ({ ...current, [key]: value }));
  };

  const handleCreateUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy('create-user');
    setError(null);
    setNotice(null);
    try {
      const created = await api.createUser({
        username: userForm.username.trim(),
        password: userForm.password,
        role: userForm.role,
        tenant_id: userForm.tenantId.trim() || 'default',
        is_active: userForm.isActive,
      });
      setNotice(`کاربر «${created.username}» ایجاد شد`);
      setUserForm(EMPTY_USER_FORM);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleToggleUser = async (account: User) => {
    const key = `user-${account.id}`;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.patchUser(account.id, { is_active: !account.is_active });
      setUsers((current) =>
        current.map((item) => (item.id === updated.id ? { ...item, ...updated } : item)),
      );
      setNotice(`کاربر «${account.username}» ${updated.is_active ? 'فعال' : 'غیرفعال'} شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleChangeRole = async (account: User, role: RoleName) => {
    const key = `user-${account.id}`;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.patchUser(account.id, { role });
      setUsers((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(
        `نقش کاربر «${account.username}» به ${ROLE_LABELS[updated.role] ?? updated.role} تغییر کرد`,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteUser = async (account: User) => {
    if (!window.confirm(`کاربر «${account.username}» حذف شود؟`)) return;
    const key = `user-${account.id}`;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      await api.deleteUser(account.id);
      setUsers((current) => current.filter((item) => item.id !== account.id));
      setNotice(`کاربر «${account.username}» حذف شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleCreateTenant = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy('create-tenant');
    setError(null);
    setNotice(null);
    try {
      const created = await api.createTenant({
        id: tenantForm.id.trim(),
        name: tenantForm.name.trim(),
        description: tenantForm.description.trim(),
        is_active: tenantForm.isActive,
      });
      setNotice(`مستأجر «${created.name}» ایجاد شد`);
      setTenantForm(EMPTY_TENANT_FORM);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleToggleTenant = async (tenant: TenantItem) => {
    const key = `tenant-${tenant.id}`;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.patchTenant(tenant.id, { is_active: !tenant.is_active });
      setTenants((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(`مستأجر «${tenant.id}» ${updated.is_active ? 'فعال' : 'غیرفعال'} شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleDeleteTenant = async (tenant: TenantItem) => {
    if (!window.confirm(`مستأجر «${tenant.id}» حذف شود؟`)) return;
    const key = `tenant-${tenant.id}`;
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      await api.deleteTenant(tenant.id);
      setTenants((current) => current.filter((item) => item.id !== tenant.id));
      setNotice(`مستأجر «${tenant.id}» حذف شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const roleOptions = matrix ? matrix.roles.map((item) => item.role) : [...ROLE_OPTIONS];

  return (
    <div>
      <PageHeader
        title="کنترل دسترسی (RBAC) و چندمستأجری"
        subtitle="ماتریس نقش‌ها و مجوزها، مدیریت کاربران و مستأجرهای جداگانه"
        actions={
          <button
            type="button"
            className="btn-ghost btn-small"
            onClick={() => void load()}
            disabled={loading}
          >
            بروزرسانی
          </button>
        }
      />

      {error ? <ErrorBanner message={error} /> : null}
      {notice ? (
        <div
          role="status"
          className="mb-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
        >
          {notice}
        </div>
      ) : null}

      {loading && matrix === null ? (
        <LoadingBlock />
      ) : (
        <div className="space-y-6">
          <section className="card overflow-hidden" aria-label="ماتریس نقش‌ها و مجوزها">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">ماتریس نقش‌ها و مجوزها</h2>
              {matrix ? (
                <p className="mt-1 text-xs text-slate-400">
                  نقش فعلی شما: {ROLE_LABELS[matrix.current_role] ?? matrix.current_role} —{' '}
                  {formatNumber(matrix.current_permissions.length)} مجوز فعال
                </p>
              ) : null}
            </div>
            {matrix === null ? (
              <EmptyState message="ماتریس نقش‌ها در دسترس نیست" />
            ) : (
              <>
                <div className="grid gap-3 border-b border-slate-800 px-5 py-4 sm:grid-cols-2 lg:grid-cols-4">
                  {matrix.roles.map((role) => (
                    <div
                      key={role.role}
                      className="rounded-xl border border-slate-700/80 bg-slate-950/50 p-4"
                    >
                      <div className="text-sm font-semibold text-slate-100">
                        {ROLE_LABELS[role.role] ?? role.role}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500" dir="ltr">
                        {role.role}
                      </div>
                      <p className="mt-2 text-xs leading-5 text-slate-400">{role.description}</p>
                      <div className="mt-2 text-xs text-slate-300">
                        {formatNumber(role.permissions.length)} مجوز
                      </div>
                    </div>
                  ))}
                </div>
                <div className="overflow-x-auto">
                  <table className="table-base" aria-label="جدول ماتریس دسترسی">
                    <thead>
                      <tr>
                        <th>مجوز</th>
                        {matrix.roles.map((role) => (
                          <th key={role.role} className="text-center">
                            {ROLE_LABELS[role.role] ?? role.role}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {matrix.permissions.map((permission) => (
                        <tr key={permission}>
                          <td>
                            <div className="text-xs font-medium text-slate-100">
                              {permissionLabel(permission)}
                            </div>
                            <div className="font-mono text-[11px] text-slate-500" dir="ltr">
                              {permission}
                            </div>
                          </td>
                          {matrix.roles.map((role) => {
                            const allowed = role.permissions.includes(permission);
                            const isCurrentRole = role.role === matrix.current_role;
                            return (
                              <td
                                key={role.role}
                                className={`text-center ${isCurrentRole ? 'bg-blue-500/5' : ''}`}
                              >
                                <span
                                  className={
                                    allowed ? 'font-bold text-emerald-300' : 'text-slate-600'
                                  }
                                >
                                  {allowed ? '✓' : '—'}
                                </span>
                              </td>
                            );
                          })}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>

          <section className="card p-5" aria-label="ایجاد کاربر">
            <h2 className="mb-4 text-sm font-semibold text-slate-200">کاربر جدید</h2>
            <form onSubmit={(event) => void handleCreateUser(event)} className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label htmlFor="user-username" className="label">
                    نام کاربری
                  </label>
                  <input
                    id="user-username"
                    className="input"
                    dir="ltr"
                    value={userForm.username}
                    placeholder="sara"
                    onChange={(event) => updateUserForm('username', event.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="user-password" className="label">
                    رمز عبور
                  </label>
                  <input
                    id="user-password"
                    type="password"
                    className="input"
                    dir="ltr"
                    value={userForm.password}
                    autoComplete="new-password"
                    onChange={(event) => updateUserForm('password', event.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="user-role" className="label">
                    نقش
                  </label>
                  <select
                    id="user-role"
                    className="input"
                    value={userForm.role}
                    onChange={(event) => updateUserForm('role', event.target.value as RoleName)}
                  >
                    {roleOptions.map((role) => (
                      <option key={role} value={role}>
                        {ROLE_LABELS[role] ?? role}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="user-tenant" className="label">
                    مستأجر
                  </label>
                  <input
                    id="user-tenant"
                    className="input"
                    dir="ltr"
                    value={userForm.tenantId}
                    onChange={(event) => updateUserForm('tenantId', event.target.value)}
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-sm text-slate-300">
                  <input
                    type="checkbox"
                    checked={userForm.isActive}
                    onChange={(event) => updateUserForm('isActive', event.target.checked)}
                  />
                  حساب فعال باشد
                </label>
                <button
                  type="submit"
                  className="btn-primary btn-small"
                  disabled={busy === 'create-user'}
                >
                  {busy === 'create-user' ? 'در حال ایجاد…' : 'ایجاد کاربر'}
                </button>
              </div>
            </form>
          </section>

          <section className="card overflow-hidden" aria-label="فهرست کاربران">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">کاربران</h2>
              <p className="mt-1 text-xs text-slate-400">
                {formatNumber(users.length)} کاربر ثبت‌شده
              </p>
            </div>
            {users.length === 0 ? (
              <EmptyState message="هیچ کاربری یافت نشد" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول کاربران">
                  <thead>
                    <tr>
                      <th>شناسه</th>
                      <th>نام کاربری</th>
                      <th>نقش</th>
                      <th>مستأجر</th>
                      <th>وضعیت</th>
                      <th>عملیات</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((account) => (
                      <tr key={account.id}>
                        <td>{formatNumber(account.id)}</td>
                        <td dir="ltr" className="font-medium text-slate-100">
                          {account.username}
                        </td>
                        <td>
                          <select
                            aria-label={`نقش کاربر ${account.username}`}
                            className="input !py-1 text-xs"
                            value={account.role}
                            disabled={busy === `user-${account.id}`}
                            onChange={(event) =>
                              void handleChangeRole(account, event.target.value as RoleName)
                            }
                          >
                            {roleOptions.map((role) => (
                              <option key={role} value={role}>
                                {ROLE_LABELS[role] ?? role}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td dir="ltr" className="text-xs text-slate-300">
                          {account.tenant_id ?? 'default'}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            aria-label={`${account.is_active ? 'غیرفعال‌سازی' : 'فعال‌سازی'} کاربر ${
                              account.username
                            }`}
                            disabled={busy === `user-${account.id}`}
                            onClick={() => void handleToggleUser(account)}
                          >
                            {account.is_active ? 'فعال' : 'غیرفعال'}
                          </button>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            aria-label={`حذف کاربر ${account.username}`}
                            disabled={busy === `user-${account.id}`}
                            onClick={() => void handleDeleteUser(account)}
                          >
                            حذف
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card p-5" aria-label="ایجاد مستأجر">
            <h2 className="mb-4 text-sm font-semibold text-slate-200">مستأجر جدید</h2>
            <form onSubmit={(event) => void handleCreateTenant(event)} className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <label htmlFor="tenant-id" className="label">
                    شناسه مستأجر
                  </label>
                  <input
                    id="tenant-id"
                    className="input"
                    dir="ltr"
                    value={tenantForm.id}
                    placeholder="acme"
                    onChange={(event) => updateTenantForm('id', event.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="tenant-name" className="label">
                    نام مستأجر
                  </label>
                  <input
                    id="tenant-name"
                    className="input"
                    value={tenantForm.name}
                    placeholder="شرکت آکمه"
                    onChange={(event) => updateTenantForm('name', event.target.value)}
                  />
                </div>
                <div>
                  <label htmlFor="tenant-description" className="label">
                    توضیحات مستأجر
                  </label>
                  <input
                    id="tenant-description"
                    className="input"
                    value={tenantForm.description}
                    onChange={(event) => updateTenantForm('description', event.target.value)}
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-sm text-slate-300">
                  <input
                    type="checkbox"
                    checked={tenantForm.isActive}
                    onChange={(event) => updateTenantForm('isActive', event.target.checked)}
                  />
                  مستأجر فعال باشد
                </label>
                <button
                  type="submit"
                  className="btn-primary btn-small"
                  disabled={busy === 'create-tenant'}
                >
                  {busy === 'create-tenant' ? 'در حال ایجاد…' : 'ایجاد مستأجر'}
                </button>
              </div>
            </form>
          </section>

          <section className="card overflow-hidden" aria-label="فهرست مستأجرها">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">مستأجرها</h2>
              <p className="mt-1 text-xs text-slate-400">
                {formatNumber(tenants.length)} مستأجر ثبت‌شده
              </p>
            </div>
            {tenants.length === 0 ? (
              <EmptyState message="هیچ مستأجری یافت نشد" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول مستأجرها">
                  <thead>
                    <tr>
                      <th>شناسه</th>
                      <th>نام</th>
                      <th>توضیحات</th>
                      <th>وضعیت</th>
                      <th>Agentها</th>
                      <th>کاربران</th>
                      <th>تاریخ ایجاد</th>
                      <th>عملیات</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tenants.map((tenant) => (
                      <tr key={tenant.id}>
                        <td dir="ltr" className="font-mono text-xs text-slate-100">
                          {tenant.id}
                        </td>
                        <td>{tenant.name}</td>
                        <td className="max-w-xs break-words text-xs text-slate-400">
                          {tenant.description || EMPTY_VALUE}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            aria-label={`${tenant.is_active ? 'غیرفعال‌سازی' : 'فعال‌سازی'} مستأجر ${
                              tenant.id
                            }`}
                            disabled={busy === `tenant-${tenant.id}`}
                            onClick={() => void handleToggleTenant(tenant)}
                          >
                            {tenant.is_active ? 'فعال' : 'غیرفعال'}
                          </button>
                        </td>
                        <td>{formatNumber(tenant.agents_count)}</td>
                        <td>{formatNumber(tenant.users_count)}</td>
                        <td className="whitespace-nowrap text-xs">
                          {formatDateTime(tenant.created_at)}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            aria-label={`حذف مستأجر ${tenant.id}`}
                            disabled={busy === `tenant-${tenant.id}`}
                            onClick={() => void handleDeleteTenant(tenant)}
                          >
                            حذف
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
