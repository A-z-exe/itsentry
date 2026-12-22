import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import {
  threatSourceLabel,
  threatSourceStatusLabel,
  threatVerdictClass,
  threatVerdictLabel,
} from '../lib/advanced';
import { EMPTY_VALUE, formatDateTime, formatNumber } from '../lib/format';
import type {
  ThreatIntelCacheEntry,
  ThreatIntelLookupRequest,
  ThreatIntelLookupResponse,
  ThreatIntelSourceName,
  ThreatIntelStatus,
} from '../types';

const PAGE_SIZE = 50;
const SOURCE_OPTIONS: ThreatIntelSourceName[] = ['abuseipdb', 'virustotal'];

export function ThreatIntelPage() {
  const [status, setStatus] = useState<ThreatIntelStatus | null>(null);
  const [cacheItems, setCacheItems] = useState<ThreatIntelCacheEntry[]>([]);
  const [cacheTotal, setCacheTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [indicator, setIndicator] = useState('');
  const [sources, setSources] = useState<Record<ThreatIntelSourceName, boolean>>({
    abuseipdb: false,
    virustotal: false,
  });
  const [force, setForce] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [result, setResult] = useState<ThreatIntelLookupResponse | null>(null);

  const loadCache = useCallback(async () => {
    const cacheResponse = await api.listThreatIntelCache({ limit: PAGE_SIZE, offset: 0 });
    setCacheItems(cacheResponse.items);
    setCacheTotal(cacheResponse.total);
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusResponse, cacheResponse] = await Promise.all([
        api.threatIntelStatus(),
        api.listThreatIntelCache({ limit: PAGE_SIZE, offset: 0 }),
      ]);
      setStatus(statusResponse);
      setCacheItems(cacheResponse.items);
      setCacheTotal(cacheResponse.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const toggleSource = (source: ThreatIntelSourceName) => {
    setSources((current) => ({ ...current, [source]: !current[source] }));
  };

  const handleLookup = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = indicator.trim();
    if (!trimmed) {
      setError('اندیکاتور را وارد کنید');
      return;
    }
    setLookingUp(true);
    setError(null);
    setNotice(null);
    const selected = SOURCE_OPTIONS.filter((source) => sources[source]);
    const payload: ThreatIntelLookupRequest = { indicator: trimmed, force };
    if (selected.length > 0) payload.sources = selected;
    try {
      const response = await api.lookupThreatIntel(payload);
      setResult(response);
      setNotice(`جستجوی «${response.indicator}» انجام شد`);
      try {
        await loadCache();
      } catch {
        // The lookup succeeded; a stale cache list must not hide its result.
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLookingUp(false);
    }
  };

  const handleClearCache = async () => {
    if (!window.confirm('همه ورودی‌های کش هوش تهدید پاک شوند؟')) return;
    setClearing(true);
    setError(null);
    setNotice(null);
    try {
      const response = await api.clearThreatIntelCache();
      setNotice(`کش هوش تهدید پاک شد (${formatNumber(response.deleted)} مورد)`);
      await loadCache();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setClearing(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="هوش تهدید سایبری"
        subtitle="جستجوی اندیکاتورها در AbuseIPDB و VirusTotal، کش نتایج و وضعیت منابع"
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

      {loading && status === null ? (
        <LoadingBlock />
      ) : (
        <div className="space-y-6">
          <section
            aria-label="وضعیت هوش تهدید"
            className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5"
          >
            <div className="card p-4">
              <div className="text-xs text-slate-400">وضعیت سرویس</div>
              <div className="mt-1 text-lg font-semibold text-slate-100">
                {status?.enabled ? 'فعال' : 'غیرفعال'}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">آماده بهره‌برداری</div>
              <div className="mt-1 text-lg font-semibold text-slate-100">
                {status?.available ? 'بله' : 'خیر'}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">منابع پیکربندی‌شده</div>
              <div className="mt-1 text-sm font-medium text-slate-100" dir="ltr">
                {status && status.configured_sources.length > 0
                  ? status.configured_sources.map(threatSourceLabel).join(', ')
                  : EMPTY_VALUE}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">مدت کش (ثانیه)</div>
              <div className="mt-1 text-lg font-semibold text-slate-100">
                {status ? formatNumber(status.cache_ttl_sec) : EMPTY_VALUE}
              </div>
            </div>
            <div className="card p-4">
              <div className="text-xs text-slate-400">ورودی‌های کش</div>
              <div className="mt-1 text-lg font-semibold text-slate-100">
                {status ? formatNumber(status.cache_entries) : EMPTY_VALUE}
              </div>
            </div>
          </section>

          <section className="card p-5" aria-label="جستجوی هوش تهدید">
            <h2 className="mb-4 text-sm font-semibold text-slate-200">جستجوی اندیکاتور</h2>
            <form onSubmit={(event) => void handleLookup(event)} className="space-y-4">
              <div>
                <label htmlFor="threat-indicator" className="label">
                  اندیکاتور (IP، دامنه، هش یا URL)
                </label>
                <input
                  id="threat-indicator"
                  className="input"
                  dir="ltr"
                  value={indicator}
                  placeholder="185.220.101.1"
                  onChange={(event) => setIndicator(event.target.value)}
                />
              </div>
              <div className="flex flex-wrap items-center gap-5 text-sm text-slate-300">
                {SOURCE_OPTIONS.map((source) => (
                  <label key={source} className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={sources[source]}
                      onChange={() => toggleSource(source)}
                    />
                    <span dir="ltr">{threatSourceLabel(source)}</span>
                  </label>
                ))}
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={force}
                    onChange={(event) => setForce(event.target.checked)}
                  />
                  نادیده‌گرفتن کش (force)
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button type="submit" className="btn-primary btn-small" disabled={lookingUp}>
                  {lookingUp ? 'در حال جستجو…' : 'جستجو'}
                </button>
                <span className="text-xs text-slate-500">
                  اگر هیچ منبعی انتخاب نشود، همه منابع پیکربندی‌شده بررسی می‌شوند.
                </span>
              </div>
            </form>

            {result ? (
              <div
                className="mt-6 border-t border-slate-800 pt-5"
                aria-label="نتیجه جستجوی هوش تهدید"
              >
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-mono text-sm text-slate-100" dir="ltr">
                    {result.indicator}
                  </span>
                  <span
                    className="rounded-full bg-slate-700/60 px-2.5 py-0.5 text-xs text-slate-200"
                    dir="ltr"
                  >
                    {result.indicator_type}
                  </span>
                  <span
                    className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${threatVerdictClass(
                      result.verdict,
                    )}`}
                  >
                    {threatVerdictLabel(result.verdict)}
                  </span>
                  <span className="text-xs text-slate-400">
                    امتیاز: {formatNumber(result.score)}
                  </span>
                  <span className="text-xs text-slate-500">
                    {result.configured ? 'منبع پیکربندی‌شده' : 'منبعی پیکربندی نشده است'}
                  </span>
                </div>
                <p className="mt-3 text-sm text-slate-300">{result.summary}</p>
                <div className="mt-4 overflow-x-auto">
                  <table className="table-base" aria-label="جدول منابع هوش تهدید">
                    <thead>
                      <tr>
                        <th>منبع</th>
                        <th>وضعیت</th>
                        <th>حکم</th>
                        <th>امتیاز</th>
                        <th>مخرب / کل</th>
                        <th>جزئیات</th>
                        <th>کش</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.results.map((item) => (
                        <tr key={item.source}>
                          <td dir="ltr" className="font-medium">
                            {threatSourceLabel(item.source)}
                          </td>
                          <td>{threatSourceStatusLabel(item.status)}</td>
                          <td>
                            <span
                              className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${threatVerdictClass(
                                item.verdict,
                              )}`}
                            >
                              {threatVerdictLabel(item.verdict)}
                            </span>
                          </td>
                          <td>{formatNumber(item.score)}</td>
                          <td dir="ltr">
                            {formatNumber(item.malicious)} / {formatNumber(item.total)}
                          </td>
                          <td className="max-w-xs break-words text-xs text-slate-400">
                            {item.detail || EMPTY_VALUE}
                          </td>
                          <td>{item.cached ? 'بله' : 'خیر'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="mt-3 text-xs text-slate-500">
                  زمان بررسی: {formatDateTime(result.checked_at)}
                </p>
              </div>
            ) : null}
          </section>

          <section className="card overflow-hidden" aria-label="کش هوش تهدید">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-200">کش نتایج هوش تهدید</h2>
                <p className="mt-1 text-xs text-slate-400">
                  {formatNumber(cacheTotal)} ورودی ذخیره‌شده
                </p>
              </div>
              <button
                type="button"
                className="btn-ghost btn-small"
                onClick={() => void handleClearCache()}
                disabled={clearing || cacheTotal === 0}
              >
                پاک‌سازی کش
              </button>
            </div>
            {cacheItems.length === 0 ? (
              <EmptyState message="هیچ نتیجه‌ای در کش هوش تهدید وجود ندارد" />
            ) : (
              <div className="overflow-x-auto">
                <table className="table-base" aria-label="جدول کش هوش تهدید">
                  <thead>
                    <tr>
                      <th>اندیکاتور</th>
                      <th>نوع</th>
                      <th>منبع</th>
                      <th>حکم</th>
                      <th>امتیاز</th>
                      <th>مخرب / کل</th>
                      <th>زمان بررسی</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cacheItems.map((item) => (
                      <tr key={`${item.source}-${item.indicator}`}>
                        <td dir="ltr" className="break-all font-mono text-xs text-slate-100">
                          {item.indicator}
                        </td>
                        <td dir="ltr">{item.indicator_type}</td>
                        <td dir="ltr">{threatSourceLabel(item.source)}</td>
                        <td>
                          <span
                            className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${threatVerdictClass(
                              item.verdict,
                            )}`}
                          >
                            {threatVerdictLabel(item.verdict)}
                          </span>
                        </td>
                        <td>{formatNumber(item.score)}</td>
                        <td dir="ltr">
                          {formatNumber(item.malicious_count)} / {formatNumber(item.total_count)}
                        </td>
                        <td className="whitespace-nowrap">{formatDateTime(item.checked_at)}</td>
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
