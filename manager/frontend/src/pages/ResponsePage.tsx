import { useCallback, useEffect, useState } from 'react';
import { ActionCreator, type HostOption } from '../components/ActionCreator';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { useAuth } from '../context/AuthContext';
import { api, errorMessage } from '../lib/api';
import { EMPTY_VALUE, formatDateTime, formatNumber, truncateJson } from '../lib/format';
import {
  ACTION_STATUS_LABELS,
  ROLE_LABELS,
  actionKindLabel,
  actionStatusClass,
  actionStatusLabel,
} from '../lib/response';
import type { ActionCreateResponse, ActionItem } from '../types';

interface PendingConfirmation {
  actionId: string;
  token: string;
  expiresAt: string | null;
}

function resultSummary(action: ActionItem): string {
  if (action.error) return action.error;
  if (!action.result) return EMPTY_VALUE;
  const result = { ...action.result };
  if (typeof result.image_base64 === 'string') {
    const image = result.image_base64;
    delete result.image_base64;
    result.image_summary = `[base64 ${formatNumber(image.length)} chars]`;
  }
  return truncateJson(result);
}

export function ResponsePage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [total, setTotal] = useState(0);
  const [hosts, setHosts] = useState<HostOption[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<PendingConfirmation | null>(null);
  const [rowTokens, setRowTokens] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listActions({
        status: statusFilter || undefined,
        limit: 100,
      });
      setActions(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    let cancelled = false;
    api
      .listAgents({ limit: 200 })
      .then((response) => {
        if (!cancelled)
          setHosts(response.items.map((item) => ({ id: item.id, machine: item.machine })));
      })
      .catch(() => {
        // The host list is only needed for the creation form; the list itself still renders.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const replaceAction = (updated: ActionItem) => {
    setActions((current) => current.map((item) => (item.id === updated.id ? updated : item)));
  };

  const handleCreated = async (response: ActionCreateResponse) => {
    setError(null);
    if (response.confirmation_token) {
      setConfirmation({
        actionId: response.action.id,
        token: response.confirmation_token,
        expiresAt: response.confirmation_expires_at,
      });
      setNotice('اقدام حساس ثبت شد و تا تأیید مرحله دوم برای Agent ارسال نمی‌شود');
    } else {
      setConfirmation(null);
      setNotice('اقدام در صف ارسال به Agent قرار گرفت');
    }
    await load();
  };

  const handleConfirm = async (actionId: string, token: string) => {
    setError(null);
    setNotice(null);
    if (!token.trim()) {
      setError('توکن تأیید را وارد کنید');
      return;
    }
    setBusyId(actionId);
    try {
      const updated = await api.confirmAction(actionId, token.trim());
      replaceAction(updated);
      setConfirmation((current) => (current?.actionId === actionId ? null : current));
      setRowTokens((current) => ({ ...current, [actionId]: '' }));
      setNotice('تأیید انجام شد و اقدام برای Agent ارسال شد');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleReissue = async (actionId: string) => {
    setError(null);
    setNotice(null);
    setBusyId(actionId);
    try {
      const response = await api.reissueActionToken(actionId);
      replaceAction(response.action);
      setConfirmation({
        actionId,
        token: response.confirmation_token,
        expiresAt: response.confirmation_expires_at,
      });
      setNotice('توکن تأیید جدید صادر شد؛ توکن قبلی باطل است');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleCancel = async (actionId: string) => {
    setError(null);
    setNotice(null);
    setBusyId(actionId);
    try {
      const updated = await api.cancelAction(actionId);
      replaceAction(updated);
      setConfirmation((current) => (current?.actionId === actionId ? null : current));
      setNotice('اقدام لغو شد');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <PageHeader
        title="پاسخ و اقدامات از راه دور"
        subtitle="قرنطینه فایل، بستن پروسه، تصویر صفحه و ایزوله شبکه روی Agentها"
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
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

      {confirmation ? (
        <section
          aria-label="تأیید دو مرحله‌ای"
          className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4"
        >
          <h2 className="text-sm font-bold text-amber-200">تأیید دو مرحله‌ای اقدام حساس</h2>
          <p className="mt-1 text-xs text-amber-100/80">
            شناسه اقدام: <span dir="ltr">{confirmation.actionId}</span>
            {confirmation.expiresAt
              ? ` — مهلت تأیید تا ${formatDateTime(confirmation.expiresAt)}`
              : null}
          </p>
          {isAdmin ? (
            <>
              <p className="mt-3 text-xs text-amber-100/80">
                توکن تأیید (فقط یک بار نمایش داده می‌شود؛ آن را کپی و در مرحله دوم وارد کنید):
              </p>
              <code
                data-testid="confirmation-token"
                className="mt-1 block break-all rounded-lg bg-slate-950/70 px-3 py-2 text-xs text-amber-200"
                dir="ltr"
              >
                {confirmation.token}
              </code>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <input
                  aria-label="توکن تأیید را وارد کنید"
                  className="input max-w-md"
                  dir="ltr"
                  value={rowTokens[confirmation.actionId] ?? ''}
                  onChange={(event) =>
                    setRowTokens((current) => ({
                      ...current,
                      [confirmation.actionId]: event.target.value,
                    }))
                  }
                />
                <button
                  type="button"
                  className="btn-primary btn-small"
                  disabled={busyId === confirmation.actionId}
                  onClick={() =>
                    void handleConfirm(
                      confirmation.actionId,
                      rowTokens[confirmation.actionId] ?? '',
                    )
                  }
                >
                  تأیید و ارسال
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-small"
                  disabled={busyId === confirmation.actionId}
                  onClick={() => void handleCancel(confirmation.actionId)}
                >
                  لغو اقدام
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-small"
                  onClick={() =>
                    setRowTokens((current) => ({
                      ...current,
                      [confirmation.actionId]: confirmation.token,
                    }))
                  }
                >
                  درج توکن در ورودی
                </button>
              </div>
            </>
          ) : (
            <p className="mt-2 text-xs text-amber-100/80">
              تأیید اقدامات حساس فقط توسط مدیر امکان‌پذیر است.
            </p>
          )}
        </section>
      ) : null}

      {isAdmin ? (
        <div className="mb-6">
          <ActionCreator hosts={hosts} onCreated={handleCreated} />
        </div>
      ) : (
        <p className="mb-6 rounded-xl border border-slate-700 bg-slate-900/60 px-4 py-3 text-xs text-slate-300">
          فقط مدیران می‌توانند اقدام از راه دور ثبت یا تأیید کنند؛ شما می‌توانید وضعیت اقدامات را
          مشاهده کنید.
        </p>
      )}

      <section className="card overflow-hidden">
        <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">فهرست اقدامات</h2>
            <p className="mt-1 text-xs text-slate-400">{formatNumber(total)} اقدام</p>
          </div>
          <div className="w-48">
            <label htmlFor="action-status-filter" className="label">
              وضعیت اقدام
            </label>
            <select
              id="action-status-filter"
              className="input"
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              <option value="">همه وضعیت‌ها</option>
              {Object.entries(ACTION_STATUS_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading && actions.length === 0 ? (
          <LoadingBlock />
        ) : actions.length === 0 ? (
          <EmptyState message="اقدامی ثبت نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base" aria-label="فهرست اقدامات">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>Agent</th>
                  <th>نوع</th>
                  <th>پارامترها</th>
                  <th>وضعیت</th>
                  <th>درخواست‌کننده</th>
                  <th>نتیجه / خطا</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {actions.map((action) => (
                  <tr key={action.id}>
                    <td className="whitespace-nowrap">{formatDateTime(action.created_at)}</td>
                    <td dir="ltr">{action.host_id}</td>
                    <td>
                      <div className="font-medium text-slate-100">
                        {actionKindLabel(action.kind)}
                      </div>
                      <div className="text-xs text-slate-500" dir="ltr">
                        {action.kind}
                      </div>
                    </td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      {truncateJson(action.params)}
                    </td>
                    <td>
                      <span
                        className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${actionStatusClass(action.status)}`}
                      >
                        {actionStatusLabel(action.status)}
                      </span>
                      <div className="mt-1 text-[11px] text-slate-500" dir="ltr">
                        {action.id}
                      </div>
                    </td>
                    <td>
                      <div className="text-sm">{action.requested_by}</div>
                      <div className="text-xs text-slate-500">
                        {ROLE_LABELS[action.requested_role] ?? action.requested_role}
                        {action.confirmed_by ? ` — تأیید: ${action.confirmed_by}` : ''}
                      </div>
                    </td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      {resultSummary(action)}
                    </td>
                    <td>
                      {isAdmin && action.status === 'pending_confirmation' ? (
                        <div className="flex flex-col gap-1">
                          <input
                            aria-label={`توکن تأیید ${action.id}`}
                            className="input min-w-[10rem] text-xs"
                            dir="ltr"
                            placeholder="توکن تأیید"
                            value={rowTokens[action.id] ?? ''}
                            onChange={(event) =>
                              setRowTokens((current) => ({
                                ...current,
                                [action.id]: event.target.value,
                              }))
                            }
                          />
                          <div className="flex flex-wrap gap-1">
                            <button
                              type="button"
                              className="btn-primary btn-small"
                              disabled={busyId === action.id}
                              onClick={() =>
                                void handleConfirm(action.id, rowTokens[action.id] ?? '')
                              }
                            >
                              تأیید
                            </button>
                            <button
                              type="button"
                              className="btn-ghost btn-small"
                              disabled={busyId === action.id}
                              onClick={() => void handleReissue(action.id)}
                            >
                              توکن جدید
                            </button>
                            <button
                              type="button"
                              className="btn-ghost btn-small"
                              disabled={busyId === action.id}
                              onClick={() => void handleCancel(action.id)}
                            >
                              لغو
                            </button>
                          </div>
                        </div>
                      ) : isAdmin && action.status === 'pending' ? (
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          disabled={busyId === action.id}
                          onClick={() => void handleCancel(action.id)}
                        >
                          لغو
                        </button>
                      ) : (
                        <span className="text-xs text-slate-500">{EMPTY_VALUE}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
