import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import { anomalyMethodLabel, formatScore } from '../lib/ai';
import { EMPTY_VALUE, formatDateTime, formatNumber } from '../lib/format';
import type { AnomalyItem } from '../types';
import { EmptyState, ErrorBanner, LoadingBlock } from './ui';

const PAGE_LIMIT = 50;

export function AnomalyPanel() {
  const [items, setItems] = useState<AnomalyItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listAnomalies({ limit: PAGE_LIMIT, offset: 0 });
      setItems(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.scanAnomalies();
      setNotice(
        `اسکن انجام شد: ${formatNumber(result.anomalies_created)} ناهنجاری و ` +
          `${formatNumber(result.alerts_created)} هشدار جدید از ${formatNumber(result.scanned_events)} ` +
          `نمونه در ${formatNumber(result.hosts_scanned)} سیستم`,
      );
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-4">
      {error ? <ErrorBanner message={error} /> : null}
      {notice ? (
        <div
          role="status"
          className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
        >
          {notice}
        </div>
      ) : null}

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3">
          <span className="text-xs text-slate-400">{formatNumber(total)} ناهنجاری شناسایی‌شده</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={loading || scanning}
              onClick={() => void load()}
            >
              بروزرسانی
            </button>
            <button
              type="button"
              className="btn-primary btn-small"
              disabled={scanning}
              onClick={() => void handleScan()}
            >
              {scanning ? 'در حال اسکن…' : 'اسکن ناهنجاری‌ها'}
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingBlock />
        ) : items.length === 0 ? (
          <EmptyState message="ناهنجاری‌ای شناسایی نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>زمان تشخیص</th>
                  <th>Agent</th>
                  <th>زمان رویداد</th>
                  <th>روش</th>
                  <th>امتیاز</th>
                  <th>دلایل</th>
                  <th>هشدار</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item: AnomalyItem) => (
                  <tr key={item.id}>
                    <td className="whitespace-nowrap">{formatDateTime(item.detected_at)}</td>
                    <td>
                      <Link
                        to={`/agents/${encodeURIComponent(item.host_id)}`}
                        className="font-medium text-blue-300 hover:text-blue-200 hover:underline"
                        dir="ltr"
                      >
                        {item.host_id}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap">{formatDateTime(item.ts)}</td>
                    <td className="whitespace-nowrap text-xs text-slate-300">
                      {anomalyMethodLabel(item.method)}
                    </td>
                    <td className="whitespace-nowrap" dir="ltr">
                      {formatScore(item.score)}
                    </td>
                    <td className="max-w-xs text-xs text-slate-300">
                      {item.reasons.length > 0 ? item.reasons.join('؛ ') : EMPTY_VALUE}
                    </td>
                    <td className="whitespace-nowrap text-xs" dir="ltr">
                      {item.alert_id || EMPTY_VALUE}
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
