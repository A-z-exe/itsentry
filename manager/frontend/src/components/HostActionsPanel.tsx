import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { api, errorMessage } from '../lib/api';
import { EMPTY_VALUE, formatDateTime, formatNumber, truncateJson } from '../lib/format';
import { actionKindLabel, actionStatusClass, actionStatusLabel } from '../lib/response';
import type { ActionCreateResponse, ActionItem } from '../types';
import { ActionCreator } from './ActionCreator';
import { EmptyState, ErrorBanner, LoadingBlock } from './ui';

interface PendingConfirmation {
  actionId: string;
  token: string;
  expiresAt: string | null;
}

export function HostActionsPanel({ hostId }: { hostId: string }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [actions, setActions] = useState<ActionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<PendingConfirmation | null>(null);
  const [tokenInput, setTokenInput] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await api.listActions({ host_id: hostId, limit: 25 });
      setActions(response.items);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [hostId]);

  useEffect(() => {
    void load();
  }, [load]);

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
      setNotice('اقدام حساس در انتظار تأیید مرحله دوم است');
    } else {
      setNotice('اقدام در صف ارسال به Agent قرار گرفت');
    }
    await load();
  };

  const handleConfirm = async (actionId: string, token: string) => {
    if (!token.trim()) {
      setError('توکن تأیید را وارد کنید');
      return;
    }
    setBusyId(actionId);
    setError(null);
    setNotice(null);
    try {
      replaceAction(await api.confirmAction(actionId, token.trim()));
      setConfirmation((current) => (current?.actionId === actionId ? null : current));
      setTokenInput('');
      setNotice('تأیید انجام شد و اقدام برای Agent ارسال شد');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleCancel = async (actionId: string) => {
    setBusyId(actionId);
    setError(null);
    setNotice(null);
    try {
      replaceAction(await api.cancelAction(actionId));
      setConfirmation((current) => (current?.actionId === actionId ? null : current));
      setNotice('اقدام لغو شد');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="card mb-6 overflow-hidden" aria-label="اقدامات از راه دور Agent">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-200">اقدامات از راه دور</h2>
          <p className="mt-1 text-xs text-slate-400">
            {formatNumber(actions.length)} اقدام اخیر برای این Agent
          </p>
        </div>
        <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
          بروزرسانی
        </button>
      </div>

      {error ? (
        <div className="px-5 pt-4">
          <ErrorBanner message={error} />
        </div>
      ) : null}
      {notice ? (
        <div
          role="status"
          className="mx-5 mt-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
        >
          {notice}
        </div>
      ) : null}

      {confirmation ? (
        <div className="mx-5 mt-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
          <p className="text-xs font-bold text-amber-200">تأیید دو مرحله‌ای اقدام حساس</p>
          <p className="mt-1 text-xs text-amber-100/80">
            شناسه اقدام: <span dir="ltr">{confirmation.actionId}</span>
            {confirmation.expiresAt ? ` — مهلت تا ${formatDateTime(confirmation.expiresAt)}` : null}
          </p>
          <code
            data-testid="host-confirmation-token"
            className="mt-2 block break-all rounded-lg bg-slate-950/70 px-3 py-2 text-xs text-amber-200"
            dir="ltr"
          >
            {confirmation.token}
          </code>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <input
              aria-label="توکن تأیید اقدام"
              className="input max-w-md"
              dir="ltr"
              value={tokenInput}
              onChange={(event) => setTokenInput(event.target.value)}
            />
            <button
              type="button"
              className="btn-primary btn-small"
              disabled={busyId === confirmation.actionId}
              onClick={() => void handleConfirm(confirmation.actionId, tokenInput)}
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
          </div>
        </div>
      ) : null}

      {isAdmin ? (
        <div className="border-b border-slate-800 p-5">
          <ActionCreator hosts={[]} fixedHostId={hostId} onCreated={handleCreated} />
        </div>
      ) : null}

      {loading && actions.length === 0 ? (
        <LoadingBlock />
      ) : actions.length === 0 ? (
        <EmptyState message="اقدامی برای این Agent ثبت نشده است" />
      ) : (
        <div className="overflow-x-auto">
          <table className="table-base" aria-label="اقدامات Agent">
            <thead>
              <tr>
                <th>زمان</th>
                <th>نوع</th>
                <th>پارامترها</th>
                <th>وضعیت</th>
                <th>درخواست‌کننده</th>
                <th>نتیجه</th>
                <th>عملیات</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((action) => (
                <tr key={action.id}>
                  <td className="whitespace-nowrap">{formatDateTime(action.created_at)}</td>
                  <td>
                    <div className="text-sm text-slate-100">{actionKindLabel(action.kind)}</div>
                    <div dir="ltr" className="text-[11px] text-slate-500">
                      {action.id}
                    </div>
                  </td>
                  <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                    {truncateJson(action.params)}
                  </td>
                  <td>
                    <span
                      className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${actionStatusClass(
                        action.status,
                      )}`}
                    >
                      {actionStatusLabel(action.status)}
                    </span>
                  </td>
                  <td className="text-sm">{action.requested_by}</td>
                  <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                    {action.error ?? (action.result ? truncateJson(action.result) : EMPTY_VALUE)}
                  </td>
                  <td>
                    {isAdmin && action.status === 'pending_confirmation' ? (
                      <div className="flex flex-wrap gap-1">
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          onClick={() => {
                            setConfirmation({
                              actionId: action.id,
                              token: '',
                              expiresAt: action.confirmation_expires_at,
                            });
                            setNotice('برای دریافت توکن جدید دکمه «توکن جدید» را بزنید');
                          }}
                        >
                          تأیید
                        </button>
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          disabled={busyId === action.id}
                          onClick={async () => {
                            setBusyId(action.id);
                            setError(null);
                            try {
                              const response = await api.reissueActionToken(action.id);
                              replaceAction(response.action);
                              setConfirmation({
                                actionId: action.id,
                                token: response.confirmation_token,
                                expiresAt: response.confirmation_expires_at,
                              });
                              setNotice('توکن تأیید جدید صادر شد');
                            } catch (err) {
                              setError(errorMessage(err));
                            } finally {
                              setBusyId(null);
                            }
                          }}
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
  );
}
