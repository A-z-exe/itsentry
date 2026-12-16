import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import { formatDateTime, formatNumber } from '../lib/format';
import type { StatsOverview } from '../types';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';

interface TimelineChartProps {
  points: StatsOverview['timeline'];
}

function TimelineChart({ points }: TimelineChartProps) {
  const maxValue = Math.max(1, ...points.map((point) => Math.max(point.events, point.alerts)));
  if (points.length === 0) {
    return <EmptyState message="داده‌ای برای نمایش در ۲۴ ساعت گذشته وجود ندارد" />;
  }
  return (
    <div>
      <div
        className="flex h-44 items-end gap-1"
        role="img"
        aria-label="نمودار زمانی رویدادها و هشدارها"
      >
        {points.map((point) => {
          const eventHeight = Math.round((point.events / maxValue) * 100);
          const alertHeight = Math.round((point.alerts / maxValue) * 100);
          return (
            <div
              key={point.ts}
              className="group flex h-full flex-1 flex-col items-center justify-end gap-0.5"
              title={`${formatDateTime(point.ts)} — رویداد: ${formatNumber(
                point.events,
              )} / هشدار: ${formatNumber(point.alerts)}`}
            >
              <div className="flex h-full w-full items-end justify-center gap-0.5">
                <div
                  className="w-1/3 rounded-t bg-blue-500/70 transition group-hover:bg-blue-400"
                  style={{ height: `${eventHeight}%` }}
                />
                <div
                  className="w-1/3 rounded-t bg-red-500/70 transition group-hover:bg-red-400"
                  style={{ height: `${alertHeight}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
      <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
        <span>{formatDateTime(points[0]?.ts)}</span>
        <span className="flex items-center gap-4">
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rounded-sm bg-blue-500" /> رویداد
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rounded-sm bg-red-500" /> هشدار
          </span>
        </span>
        <span>{formatDateTime(points[points.length - 1]?.ts)}</span>
      </div>
    </div>
  );
}

function StatCard({
  label,
  value,
  hint,
  tone = 'default',
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: 'default' | 'good' | 'danger' | 'warn';
}) {
  const toneClass =
    tone === 'good'
      ? 'text-emerald-300'
      : tone === 'danger'
        ? 'text-red-300'
        : tone === 'warn'
          ? 'text-amber-300'
          : 'text-white';
  return (
    <div className="card p-4">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-1 text-2xl font-bold ${toneClass}`}>{value}</div>
      {hint ? <div className="mt-1 text-[11px] text-slate-500">{hint}</div> : null}
    </div>
  );
}

export function DashboardPage() {
  const [stats, setStats] = useState<StatsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setStats(await api.statsOverview());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div>
      <PageHeader
        title="داشبورد"
        subtitle="نمای کلی وضعیت Agentها، رویدادها و هشدارهای امنیتی"
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
            بروزرسانی
          </button>
        }
      />

      {error ? <ErrorBanner message={error} /> : null}
      {loading && !stats ? <LoadingBlock /> : null}

      {stats ? (
        <div className="space-y-6">
          <section aria-label="شاخص‌های اصلی" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard
              label="Agentهای آنلاین"
              value={formatNumber(stats.agents.online)}
              hint={`از ${formatNumber(stats.agents.total)} Agent ثبت‌شده`}
              tone="good"
            />
            <StatCard
              label="Agentهای آفلاین"
              value={formatNumber(stats.agents.offline)}
              hint="بدون heartbeat در بازه مجاز"
              tone={stats.agents.offline > 0 ? 'warn' : 'default'}
            />
            <StatCard
              label="رویدادهای ۲۴ ساعت گذشته"
              value={formatNumber(stats.events.last_24h)}
              hint={`مجموع کل: ${formatNumber(stats.events.total)}`}
            />
            <StatCard
              label="هشدارهای باز"
              value={formatNumber(stats.alerts.open)}
              hint={`بحرانی: ${formatNumber(stats.alerts.critical)} — بالا: ${formatNumber(
                stats.alerts.high,
              )}`}
              tone={stats.alerts.critical > 0 ? 'danger' : stats.alerts.open > 0 ? 'warn' : 'good'}
            />
          </section>

          <section className="grid gap-6 lg:grid-cols-3">
            <div className="card p-5 lg:col-span-2">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-200">
                  نمودار زمانی ۲۴ ساعت گذشته (ساعتی)
                </h2>
              </div>
              <TimelineChart points={stats.timeline} />
            </div>

            <div className="card p-5">
              <h2 className="mb-4 text-sm font-semibold text-slate-200">
                هشدارهای باز به تفکیک شدت
              </h2>
              <ul className="space-y-3 text-sm">
                <li className="flex items-center justify-between">
                  <span className="text-red-300">بحرانی</span>
                  <span className="font-semibold text-white">
                    {formatNumber(stats.alerts.critical)}
                  </span>
                </li>
                <li className="flex items-center justify-between">
                  <span className="text-orange-300">بالا</span>
                  <span className="font-semibold text-white">
                    {formatNumber(stats.alerts.high)}
                  </span>
                </li>
                <li className="flex items-center justify-between">
                  <span className="text-amber-300">متوسط</span>
                  <span className="font-semibold text-white">
                    {formatNumber(stats.alerts.medium)}
                  </span>
                </li>
                <li className="flex items-center justify-between">
                  <span className="text-blue-300">اخطار</span>
                  <span className="font-semibold text-white">
                    {formatNumber(stats.alerts.warning)}
                  </span>
                </li>
              </ul>
              <div className="mt-5 flex flex-wrap gap-2 border-t border-slate-800 pt-4">
                <Link to="/alerts" className="btn-ghost btn-small">
                  مشاهده هشدارها
                </Link>
                <Link to="/agents" className="btn-ghost btn-small">
                  مدیریت Agentها
                </Link>
                <Link to="/events" className="btn-ghost btn-small">
                  رویدادها
                </Link>
              </div>
            </div>
          </section>
        </div>
      ) : null}
    </div>
  );
}
