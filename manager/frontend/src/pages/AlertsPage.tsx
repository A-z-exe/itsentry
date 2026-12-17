import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import {
  EMPTY_VALUE,
  SEVERITY_OPTIONS,
  formatDateTime,
  formatNumber,
  notificationLabel,
  truncateJson,
} from '../lib/format';
import type { AlertItem } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';

const PAGE_SIZE = 25;

type AckFilter = '' | 'false' | 'true';

export function AlertsPage() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [severity, setSeverity] = useState('');
  const [ackFilter, setAckFilter] = useState<AckFilter>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [ackingId, setAckingId] = useState<string | null>(null);
  const [summarizingId, setSummarizingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listAlerts({
        severity: severity || undefined,
        acknowledged: ackFilter === '' ? undefined : ackFilter === 'true',
        limit: PAGE_SIZE,
        offset,
      });
      setAlerts(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [severity, ackFilter, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAck = async (alertId: string) => {
    setAckingId(alertId);
    setActionError(null);
    try {
      const response = await api.ackAlert(alertId);
      setAlerts((current) =>
        current.map((alert) => (alert.id === response.alert.id ? response.alert : alert)),
      );
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setAckingId(null);
    }
  };

  const handleSummarize = async (alertId: string) => {
    setSummarizingId(alertId);
    setActionError(null);
    try {
      const response = await api.summarizeIncident(alertId);
      setAlerts((current) =>
        current.map((alert) =>
          alert.id === response.alert_id ? { ...alert, ai_summary: response.summary } : alert,
        ),
      );
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setSummarizingId(null);
    }
  };

  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + PAGE_SIZE, total);

  return (
    <div>
      <PageHeader
        title="هشدارها"
        subtitle="هشدارهای تولیدشده توسط موتور تشخیص Sentinel"
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
            بروزرسانی
          </button>
        }
      />

      <div className="card mb-5 p-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-44">
            <label htmlFor="alert-severity" className="label">
              شدت
            </label>
            <select
              id="alert-severity"
              className="input"
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">همه شدت‌ها</option>
              {SEVERITY_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>

          <div className="w-44">
            <label htmlFor="alert-ack" className="label">
              وضعیت تأیید
            </label>
            <select
              id="alert-ack"
              className="input"
              value={ackFilter}
              onChange={(event) => {
                setAckFilter(event.target.value as AckFilter);
                setOffset(0);
              }}
            >
              <option value="">همه</option>
              <option value="false">باز (تأیید نشده)</option>
              <option value="true">تأیید شده</option>
            </select>
          </div>
        </div>
      </div>

      {error ? <ErrorBanner message={error} /> : null}
      {actionError ? <ErrorBanner message={actionError} /> : null}

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
          <span>
            نمایش {formatNumber(rangeStart)} تا {formatNumber(rangeEnd)} از {formatNumber(total)}{' '}
            هشدار
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((current) => Math.max(0, current - PAGE_SIZE))}
            >
              صفحه قبل
            </button>
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset((current) => current + PAGE_SIZE)}
            >
              صفحه بعد
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingBlock />
        ) : alerts.length === 0 ? (
          <EmptyState message="هشداری با این فیلترها یافت نشد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>شدت</th>
                  <th>دسته‌بندی</th>
                  <th>Agent</th>
                  <th>کاربر</th>
                  <th>جزئیات</th>
                  <th>اطلاع‌رسانی</th>
                  <th>وضعیت</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td className="whitespace-nowrap">{formatDateTime(alert.ts)}</td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td dir="ltr" className="whitespace-nowrap font-medium text-slate-200">
                      {alert.category}
                    </td>
                    <td>
                      <Link
                        to={`/agents/${encodeURIComponent(alert.host_id)}`}
                        className="font-medium text-blue-300 hover:text-blue-200 hover:underline"
                        dir="ltr"
                      >
                        {alert.host_id}
                      </Link>
                    </td>
                    <td>{alert.user || EMPTY_VALUE}</td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      <span title={JSON.stringify(alert.detail)}>
                        {truncateJson(alert.detail, 120)}
                      </span>
                      {alert.ai_summary ? (
                        <div className="mt-1 text-[11px] text-violet-300" dir="rtl">
                          خلاصه AI: {alert.ai_summary}
                        </div>
                      ) : null}
                    </td>
                    <td className="whitespace-nowrap text-xs text-slate-300">
                      {notificationLabel(alert.notification_status)}
                    </td>
                    <td className="whitespace-nowrap">
                      {alert.acknowledged ? (
                        <span className="text-xs text-emerald-300">تأیید شده</span>
                      ) : (
                        <span className="text-xs text-amber-300">باز</span>
                      )}
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          className="btn-ghost btn-small whitespace-nowrap"
                          disabled={summarizingId === alert.id}
                          onClick={() => void handleSummarize(alert.id)}
                          title="تولید خلاصه هوشمند برای این هشدار"
                        >
                          {summarizingId === alert.id ? 'در حال تولید…' : 'خلاصه AI'}
                        </button>
                        {alert.acknowledged ? (
                          <span className="text-xs text-slate-500">{EMPTY_VALUE}</span>
                        ) : (
                          <button
                            type="button"
                            className="btn-primary btn-small whitespace-nowrap"
                            disabled={ackingId === alert.id}
                            onClick={() => void handleAck(alert.id)}
                          >
                            {ackingId === alert.id ? 'در حال ثبت…' : 'تأیید'}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
