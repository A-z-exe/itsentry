import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import {
  EMPTY_VALUE,
  formatDateTime,
  formatNumber,
  formatSecondsAgo,
  truncateJson,
} from '../lib/format';
import type { AgentDetail } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { HostActionsPanel } from '../components/HostActionsPanel';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';

function InfoItem({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs text-slate-400">{label}</dt>
      <dd className="mt-0.5 break-words text-sm text-slate-100">{value || EMPTY_VALUE}</dd>
    </div>
  );
}

export function AgentDetailPage() {
  const { hostId = '' } = useParams<{ hostId: string }>();
  const [agent, setAgent] = useState<AgentDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [ackingId, setAckingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setAgent(await api.getAgent(hostId));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [hostId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAck = async (alertId: string) => {
    setAckingId(alertId);
    setActionError(null);
    try {
      const response = await api.ackAlert(alertId);
      setAgent((current) =>
        current
          ? {
              ...current,
              open_alerts: Math.max(0, current.open_alerts - 1),
              active_alerts: current.active_alerts.map((alert) =>
                alert.id === response.alert.id ? response.alert : alert,
              ),
            }
          : current,
      );
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setAckingId(null);
    }
  };

  if (loading && !agent) {
    return (
      <div>
        <PageHeader title="جزئیات Agent" />
        <LoadingBlock />
      </div>
    );
  }

  if (error || !agent) {
    return (
      <div>
        <PageHeader
          title="جزئیات Agent"
          actions={
            <Link to="/agents" className="btn-ghost btn-small">
              بازگشت به فهرست
            </Link>
          }
        />
        <ErrorBanner message={error ?? 'Agent یافت نشد'} />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title={agent.machine || agent.id}
        subtitle={`شناسه Agent: ${agent.id}`}
        actions={
          <>
            <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
              بروزرسانی
            </button>
            <Link to="/agents" className="btn-ghost btn-small">
              بازگشت به فهرست
            </Link>
          </>
        }
      />

      {actionError ? <ErrorBanner message={actionError} /> : null}

      <section className="card mb-6 p-5">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset ${
              agent.online
                ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                : 'bg-slate-500/15 text-slate-300 ring-slate-500/40'
            }`}
          >
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 rounded-full ${agent.online ? 'bg-emerald-400' : 'bg-slate-400'}`}
            />
            {agent.online ? 'آنلاین' : 'آفلاین'}
          </span>
          <span className="text-xs text-slate-400">
            آخرین ارتباط: {agent.online ? 'هم‌اکنون' : formatSecondsAgo(agent.seconds_since_seen)}
          </span>
        </div>

        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <InfoItem label="شناسه (Host ID)" value={agent.id} />
          <InfoItem label="نام سیستم" value={agent.machine} />
          <InfoItem label="سیستم‌عامل" value={`${agent.os} ${agent.os_ver}`.trim()} />
          <InfoItem label="آدرس IP" value={agent.ip} />
          <InfoItem label="کاربر" value={agent.user ?? EMPTY_VALUE} />
          <InfoItem label="نسخه Agent" value={agent.agent_version} />
          <InfoItem label="اولین مشاهده" value={formatDateTime(agent.first_seen)} />
          <InfoItem label="آخرین مشاهده" value={formatDateTime(agent.last_seen)} />
          <InfoItem label="رویدادهای ۲۴ ساعت گذشته" value={formatNumber(agent.events_24h)} />
          <InfoItem label="هشدارهای باز" value={formatNumber(agent.open_alerts)} />
        </dl>
      </section>

      <HostActionsPanel hostId={agent.id} />

      <section className="card mb-6 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">هشدارهای باز این Agent</h2>
        </div>
        {agent.active_alerts.length === 0 ? (
          <EmptyState message="هشدار بازی برای این Agent وجود ندارد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>شدت</th>
                  <th>دسته‌بندی</th>
                  <th>کاربر</th>
                  <th>جزئیات</th>
                  <th>وضعیت</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {agent.active_alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td className="whitespace-nowrap">{formatDateTime(alert.ts)}</td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td dir="ltr">{alert.category}</td>
                    <td>{alert.user || EMPTY_VALUE}</td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      {truncateJson(alert.detail)}
                    </td>
                    <td className="whitespace-nowrap">
                      {alert.acknowledged ? (
                        <span className="text-xs text-emerald-300">تأیید شده</span>
                      ) : (
                        <span className="text-xs text-amber-300">باز</span>
                      )}
                    </td>
                    <td>
                      {alert.acknowledged ? (
                        <span className="text-xs text-slate-500">{EMPTY_VALUE}</span>
                      ) : (
                        <button
                          type="button"
                          className="btn-primary btn-small"
                          disabled={ackingId === alert.id}
                          onClick={() => void handleAck(alert.id)}
                        >
                          {ackingId === alert.id ? 'در حال ثبت…' : 'تأیید'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">آخرین رویدادها</h2>
        </div>
        {agent.recent_events.length === 0 ? (
          <EmptyState message="رویدادی برای این Agent ثبت نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>نوع رویداد</th>
                  <th>کاربر</th>
                  <th>Payload</th>
                </tr>
              </thead>
              <tbody>
                {agent.recent_events.map((event) => (
                  <tr key={event.id}>
                    <td className="whitespace-nowrap">{formatDateTime(event.ts)}</td>
                    <td dir="ltr" className="font-medium text-slate-200">
                      {event.type}
                    </td>
                    <td>{event.user || EMPTY_VALUE}</td>
                    <td className="max-w-md break-all text-xs text-slate-400" dir="ltr">
                      {truncateJson(event.payload)}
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
