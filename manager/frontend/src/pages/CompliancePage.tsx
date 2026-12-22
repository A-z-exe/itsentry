import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { controlStatusClass, controlStatusLabel } from '../lib/advanced';
import { EMPTY_VALUE, formatBytes, formatDateTime, formatNumber } from '../lib/format';
import type { ComplianceFrameworkId, ComplianceFrameworkItem, ComplianceSummary } from '../types';

const FRAMEWORK_NAMES: Record<ComplianceFrameworkId, string> = {
  iso27001: 'ISO/IEC 27001',
  gdpr: 'GDPR',
};

function rangeToIso(value: string): string | undefined {
  if (!value) return undefined;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString();
}

export function CompliancePage() {
  const [frameworks, setFrameworks] = useState<ComplianceFrameworkItem[]>([]);
  const [framework, setFramework] = useState<ComplianceFrameworkId>('iso27001');
  const [sinceDraft, setSinceDraft] = useState('');
  const [untilDraft, setUntilDraft] = useState('');
  const [appliedSince, setAppliedSince] = useState('');
  const [appliedUntil, setAppliedUntil] = useState('');
  const [summary, setSummary] = useState<ComplianceSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .listComplianceFrameworks()
      .then((items) => {
        if (!cancelled) setFrameworks(items);
      })
      .catch(() => {
        // Framework descriptions are decorative; keep the static labels usable.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loadSummary = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.complianceSummary({
        framework,
        since: rangeToIso(appliedSince),
        until: rangeToIso(appliedUntil),
      });
      setSummary(response);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [framework, appliedSince, appliedUntil]);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  const handleApplyRange = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setAppliedSince(sinceDraft);
    setAppliedUntil(untilDraft);
  };

  const handleClearRange = () => {
    setSinceDraft('');
    setUntilDraft('');
    setAppliedSince('');
    setAppliedUntil('');
  };

  const handleDownload = async () => {
    setDownloading(true);
    setError(null);
    setNotice(null);
    const filename = `sentinel-${framework}-compliance.pdf`;
    try {
      const blob = await api.downloadComplianceReport({
        framework,
        since: rangeToIso(appliedSince),
        until: rangeToIso(appliedUntil),
      });
      if (typeof URL.createObjectURL === 'function') {
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = filename;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        if (typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(url);
        setNotice(`گزارش ${FRAMEWORK_NAMES[framework]} دانلود شد`);
      } else {
        setNotice(`گزارش ${FRAMEWORK_NAMES[framework]} تولید شد (${formatBytes(blob.size)})`);
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setDownloading(false);
    }
  };

  const selectedFramework = frameworks.find((item) => item.id === framework);

  return (
    <div>
      <PageHeader
        title="گزارش‌های انطباق"
        subtitle="ارزیابی کنترلی ISO/IEC 27001 و GDPR، مشاهده شاخص‌ها و دانلود گزارش رسمی PDF"
        actions={
          <button
            type="button"
            className="btn-ghost btn-small"
            onClick={() => void loadSummary()}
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

      <section className="card mb-6 p-5" aria-label="تنظیمات گزارش انطباق">
        <form onSubmit={handleApplyRange} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="compliance-framework" className="label">
                چارچوب انطباق
              </label>
              <select
                id="compliance-framework"
                className="input"
                value={framework}
                onChange={(event) => setFramework(event.target.value as ComplianceFrameworkId)}
              >
                {(Object.keys(FRAMEWORK_NAMES) as ComplianceFrameworkId[]).map((id) => (
                  <option key={id} value={id}>
                    {FRAMEWORK_NAMES[id]}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="compliance-since" className="label">
                از تاریخ
              </label>
              <input
                id="compliance-since"
                type="datetime-local"
                className="input"
                dir="ltr"
                value={sinceDraft}
                onChange={(event) => setSinceDraft(event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="compliance-until" className="label">
                تا تاریخ
              </label>
              <input
                id="compliance-until"
                type="datetime-local"
                className="input"
                dir="ltr"
                value={untilDraft}
                onChange={(event) => setUntilDraft(event.target.value)}
              />
            </div>
            <div className="flex items-end gap-2">
              <button type="submit" className="btn-primary btn-small">
                اعمال بازه
              </button>
              <button type="button" className="btn-ghost btn-small" onClick={handleClearRange}>
                حذف بازه
              </button>
            </div>
          </div>
          {selectedFramework ? (
            <p className="text-xs text-slate-400">
              {selectedFramework.description} — {formatNumber(selectedFramework.controls_count)}{' '}
              کنترل
            </p>
          ) : null}
        </form>
      </section>

      {loading && summary === null ? (
        <LoadingBlock />
      ) : summary === null ? (
        !error ? (
          <EmptyState message="خلاصه انطباق در دسترس نیست" />
        ) : null
      ) : (
        <div className="space-y-6">
          <section
            aria-label="شاخص‌های انطباق"
            className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
          >
            <div className="card p-4">
              <div className="text-xs text-slate-400">امتیاز انطباق</div>
              <div className="mt-1 text-2xl font-bold text-emerald-300">
                {formatNumber(summary.compliance_score)}٪
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">چارچوب</div>
              <div className="mt-1 text-lg font-semibold text-slate-100" dir="ltr">
                {summary.framework_name}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">سازمان</div>
              <div className="mt-1 text-sm font-medium text-slate-100">{summary.organization}</div>
              <div className="mt-1 text-xs text-slate-500">
                زمان تولید: {formatDateTime(summary.generated_at)}
              </div>
            </div>
            <div className="card flex flex-col justify-center p-4">
              <button
                type="button"
                className="btn-primary btn-small"
                onClick={() => void handleDownload()}
                disabled={downloading}
              >
                {downloading ? 'در حال تولید PDF…' : 'دانلود گزارش PDF'}
              </button>
            </div>
          </section>

          <section className="card p-5" aria-label="شاخص‌های کمی">
            <h2 className="mb-4 text-sm font-semibold text-slate-200">شاخص‌های کمی محیط</h2>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <div className="text-xs text-slate-400">Agentها</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.agents)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">رویدادها</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.events)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">هشدارها</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.alerts)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">هشدارهای باز</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.open_alerts)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">رویدادهای ممیزی</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.audit_events)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">قوانین تشخیص</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.rules)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">قواعد YARA</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.yara_rules)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-400">کاربران</div>
                <div className="text-lg font-semibold text-slate-100">
                  {formatNumber(summary.metrics.users)}
                </div>
              </div>
            </div>
          </section>

          <section className="card overflow-hidden" aria-label="کنترل‌های انطباق">
            <div className="border-b border-slate-800 px-5 py-4">
              <h2 className="text-sm font-semibold text-slate-200">
                کنترل‌های {summary.framework_name}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                {formatNumber(summary.controls.length)} کنترل ارزیابی‌شده
              </p>
            </div>
            {summary.controls.length === 0 ? (
              <EmptyState message="کنترلی برای این چارچوب ثبت نشده است" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول کنترل‌های انطباق">
                  <thead>
                    <tr>
                      <th>کد کنترل</th>
                      <th>عنوان</th>
                      <th>وضعیت</th>
                      <th>شواهد</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.controls.map((control) => (
                      <tr key={control.id}>
                        <td dir="ltr" className="whitespace-nowrap font-medium text-slate-100">
                          {control.id}
                        </td>
                        <td>{control.title}</td>
                        <td>
                          <span
                            className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${controlStatusClass(
                              control.status,
                            )}`}
                          >
                            {controlStatusLabel(control.status)}
                          </span>
                        </td>
                        <td className="max-w-md break-words text-xs text-slate-400">
                          {control.evidence || EMPTY_VALUE}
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
