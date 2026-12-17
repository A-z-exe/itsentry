import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, errorMessage } from '../lib/api';
import { providerLabel } from '../lib/ai';
import { EMPTY_VALUE, formatDateTime, formatNumber, severityLabel } from '../lib/format';
import type { DailyReport } from '../types';
import { EmptyState, ErrorBanner, LoadingBlock } from './ui';

function CountTable({
  title,
  counts,
  labelMap,
}: {
  title: string;
  counts: Record<string, number>;
  labelMap?: (key: string) => string;
}) {
  const entries = Object.entries(counts);
  return (
    <section aria-label={title} className="card overflow-hidden">
      <h3 className="border-b border-slate-800 px-4 py-2.5 text-sm font-bold text-white">
        {title}
      </h3>
      {entries.length === 0 ? (
        <EmptyState message="داده‌ای ثبت نشده" />
      ) : (
        <table className="table-base">
          <thead>
            <tr>
              <th>عنوان</th>
              <th>تعداد</th>
            </tr>
          </thead>
          <tbody>
            {entries.map(([key, value]) => (
              <tr key={key}>
                <td className="text-slate-200">
                  {labelMap ? labelMap(key) : <span dir="ltr">{key}</span>}
                </td>
                <td>{formatNumber(value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function StatCard({ label, value }: { label: string; value: number }) {
  return (
    <div className="card p-4">
      <div className="text-xs text-slate-400">{label}</div>
      <div className="mt-1 text-2xl font-bold text-white">{formatNumber(value)}</div>
    </div>
  );
}

export function DailyReportPanel() {
  const [report, setReport] = useState<DailyReport | null>(null);
  const [date, setDate] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (selectedDate: string) => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.dailyReport(selectedDate || undefined);
      setReport(response);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load('');
  }, [load]);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void load(date.trim());
  };

  return (
    <div className="space-y-5">
      <form className="card flex flex-wrap items-end gap-3 p-4" onSubmit={handleSubmit}>
        <div className="w-56">
          <label htmlFor="report-date" className="label">
            تاریخ گزارش (UTC)
          </label>
          <input
            id="report-date"
            type="date"
            className="input"
            value={date}
            onChange={(event) => setDate(event.target.value)}
          />
        </div>
        <button type="submit" className="btn-primary" disabled={loading}>
          دریافت گزارش
        </button>
        <span className="pb-2 text-xs text-slate-500">خالی = دیروز (UTC)</span>
      </form>

      {error ? <ErrorBanner message={error} /> : null}
      {loading ? (
        <LoadingBlock />
      ) : report ? (
        <>
          <section aria-label="متن گزارش روزانه" className="card p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <h2 className="text-base font-bold text-white" dir="ltr">
                {report.date}
              </h2>
              <div className="text-xs text-slate-400">
                ارائه‌دهنده: {providerLabel(report.provider)} · مدل:{' '}
                <span dir="ltr">{report.model || EMPTY_VALUE}</span> · تولید:{' '}
                {formatDateTime(report.generated_at)}
              </div>
            </div>
            <p className="text-sm leading-7 whitespace-pre-line text-slate-200">
              {report.narrative}
            </p>
          </section>

          <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <StatCard label="رویدادها" value={report.stats.events.total} />
            <StatCard label="سیستم‌های فعال" value={report.stats.events.active_hosts} />
            <StatCard label="هشدارها" value={report.stats.alerts.total} />
            <StatCard label="هشدارهای باز" value={report.stats.alerts.open} />
            <StatCard label="ناهنجاری‌ها" value={report.stats.anomalies.total} />
            <StatCard label="Agentها" value={report.stats.agents.total} />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <CountTable title="رویدادها بر اساس نوع" counts={report.stats.events.by_type} />
            <CountTable
              title="هشدارها بر اساس شدت"
              counts={report.stats.alerts.by_severity}
              labelMap={severityLabel}
            />
            <CountTable
              title="هشدارها بر اساس دسته‌بندی"
              counts={report.stats.alerts.by_category}
            />
            <CountTable title="رویدادها بر اساس Agent" counts={report.stats.events.by_host} />
            <CountTable title="ناهنجاری‌ها بر اساس Agent" counts={report.stats.anomalies.by_host} />
          </div>
        </>
      ) : null}
    </div>
  );
}
