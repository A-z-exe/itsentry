import { useCallback, useEffect, useState } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { formatNumber } from '../lib/format';
import type { MitreMapping, MitreSummary } from '../types';

export function MitrePage() {
  const [summary, setSummary] = useState<MitreSummary | null>(null);
  const [catalog, setCatalog] = useState<MitreMapping[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [summaryResponse, catalogResponse] = await Promise.all([
        api.mitreSummary(),
        api.mitreCatalog(),
      ]);
      setSummary(summaryResponse);
      setCatalog(catalogResponse);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const tacticEntries = summary ? Object.entries(summary.tactics) : [];

  return (
    <div>
      <PageHeader
        title="نگاشت MITRE ATT&CK"
        subtitle="پوشش تکنیک‌های ATT&CK در هشدارهای شناسایی‌شده و کاتالوگ نگاشت دسته‌ها"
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

      {loading && summary === null ? (
        <LoadingBlock />
      ) : summary === null ? (
        !error ? (
          <EmptyState message="آمار MITRE ATT&CK در دسترس نیست" />
        ) : null
      ) : (
        <div className="space-y-6">
          <section aria-label="شاخص‌های MITRE" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card p-4">
              <div className="text-xs text-slate-400">کل هشدارها</div>
              <div className="mt-1 text-2xl font-bold text-slate-100">
                {formatNumber(summary.total_alerts)}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">هشدارهای نگاشت‌شده</div>
              <div className="mt-1 text-2xl font-bold text-slate-100">
                {formatNumber(summary.mapped_alerts)}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">درصد پوشش</div>
              <div className="mt-1 text-2xl font-bold text-emerald-300">
                {formatNumber(summary.coverage_percent)}٪
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">تکنیک‌های شناسایی‌شده</div>
              <div className="mt-1 text-2xl font-bold text-slate-100">
                {formatNumber(summary.techniques.length)}
              </div>
            </div>
          </section>

          <section className="card p-5" aria-label="تاکتیک‌های MITRE">
            <h2 className="mb-4 text-sm font-semibold text-slate-200">تاکتیک‌های مشاهده‌شده</h2>
            {tacticEntries.length === 0 ? (
              <EmptyState message="هیچ تاکتیکی در هشدارها مشاهده نشده است" />
            ) : (
              <div className="flex flex-wrap gap-3">
                {tacticEntries.map(([tactic, count]) => (
                  <div
                    key={tactic}
                    className="rounded-xl border border-slate-700/80 bg-slate-950/50 px-4 py-2"
                  >
                    <div className="text-xs text-slate-400" dir="ltr">
                      {tactic}
                    </div>
                    <div className="mt-0.5 text-lg font-semibold text-slate-100">
                      {formatNumber(count)}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card overflow-hidden" aria-label="تکنیک‌های MITRE">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">تکنیک‌های شناسایی‌شده</h2>
              <p className="mt-1 text-xs text-slate-400">تعداد هشدارهای نگاشت‌شده به هر تکنیک</p>
            </div>
            {summary.techniques.length === 0 ? (
              <EmptyState message="هیچ تکنیکی در هشدارها مشاهده نشده است" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول تکنیک‌های MITRE">
                  <thead>
                    <tr>
                      <th>شناسه</th>
                      <th>نام تکنیک</th>
                      <th>تاکتیک</th>
                      <th>تعداد</th>
                      <th>توضیحات</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.techniques.map((technique) => (
                      <tr key={technique.id}>
                        <td
                          dir="ltr"
                          className="whitespace-nowrap font-mono text-xs text-slate-100"
                        >
                          {technique.id}
                        </td>
                        <td dir="ltr" className="text-slate-100">
                          {technique.name}
                        </td>
                        <td dir="ltr" className="text-xs text-slate-300">
                          {technique.tactic}
                        </td>
                        <td>{formatNumber(technique.count)}</td>
                        <td className="max-w-md break-words text-xs text-slate-400">
                          {technique.description}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card overflow-hidden" aria-label="کاتالوگ نگاشت MITRE">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">کاتالوگ نگاشت رویدادها</h2>
              <p className="mt-1 text-xs text-slate-400">
                هر دسته هشدار یا نوع رویداد به کدام تکنیک‌های ATT&amp;CK نگاشت می‌شود
              </p>
            </div>
            {catalog.length === 0 ? (
              <EmptyState message="کاتالوگ نگاشت خالی است" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول کاتالوگ MITRE">
                  <thead>
                    <tr>
                      <th>دسته / نوع رویداد</th>
                      <th>تکنیک‌ها</th>
                    </tr>
                  </thead>
                  <tbody>
                    {catalog.map((mapping) => (
                      <tr key={mapping.key}>
                        <td
                          dir="ltr"
                          className="whitespace-nowrap font-mono text-xs text-slate-100"
                        >
                          {mapping.key}
                        </td>
                        <td>
                          <div className="flex flex-wrap gap-2">
                            {mapping.techniques.map((technique) => (
                              <span
                                key={technique.id}
                                className="inline-flex items-center gap-1 rounded-full bg-slate-700/60 px-2.5 py-0.5 text-xs text-slate-200"
                                title={technique.description}
                              >
                                <span dir="ltr" className="font-mono">
                                  {technique.id}
                                </span>
                                <span dir="ltr">{technique.name}</span>
                              </span>
                            ))}
                          </div>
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
