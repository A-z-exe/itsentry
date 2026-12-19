import { useCallback, useEffect, useState } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage, type AuditQuery } from '../lib/api';
import { EMPTY_VALUE, formatDateTime, formatNumber, truncateJson } from '../lib/format';
import { ROLE_LABELS, auditOutcomeLabel } from '../lib/response';
import type { AuditLogItem } from '../types';

const PAGE_SIZE = 50;

interface AuditFilters {
  actor: string;
  action: string;
  resourceType: string;
  hostId: string;
  outcome: string;
}

const EMPTY_FILTERS: AuditFilters = {
  actor: '',
  action: '',
  resourceType: '',
  hostId: '',
  outcome: '',
};

function outcomeClass(outcome: string): string {
  switch (outcome) {
    case 'success':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40';
    case 'denied':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/40';
    case 'failure':
      return 'bg-red-500/15 text-red-300 ring-red-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
  }
}

export function AuditPage() {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [draft, setDraft] = useState<AuditFilters>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<AuditFilters>(EMPTY_FILTERS);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (filters: AuditFilters, nextOffset: number) => {
    setLoading(true);
    setError(null);
    try {
      const query: AuditQuery = { limit: PAGE_SIZE, offset: nextOffset };
      if (filters.actor.trim()) query.actor = filters.actor.trim();
      if (filters.action.trim()) query.action = filters.action.trim();
      if (filters.resourceType.trim()) query.resource_type = filters.resourceType.trim();
      if (filters.hostId.trim()) query.host_id = filters.hostId.trim();
      if (filters.outcome) query.outcome = filters.outcome;
      const response = await api.listAudit(query);
      setItems(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(applied, offset);
  }, [load, applied, offset]);

  const handleApply = () => {
    setOffset(0);
    setApplied({ ...draft });
  };

  const handleClear = () => {
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setOffset(0);
  };

  const update = <K extends keyof AuditFilters>(key: K, value: AuditFilters[K]) => {
    setDraft((current) => ({ ...current, [key]: value }));
  };

  const pageStart = total === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + items.length, total);

  return (
    <div>
      <PageHeader
        title="گزارش ممیزی مدیران"
        subtitle="ثبت تمام اقدامات مدیریتی: پاسخ‌ها، قوانین، پلی‌بوک‌ها و ورودها"
        actions={
          <button
            type="button"
            className="btn-ghost btn-small"
            onClick={() => void load(applied, offset)}
          >
            بروزرسانی
          </button>
        }
      />

      {error ? <ErrorBanner message={error} /> : null}

      <section className="card mb-6 p-5" aria-label="فیلترهای ممیزی">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          <div>
            <label htmlFor="audit-actor" className="label">
              کاربر (actor)
            </label>
            <input
              id="audit-actor"
              className="input"
              dir="ltr"
              value={draft.actor}
              placeholder="admin"
              onChange={(event) => update('actor', event.target.value)}
            />
          </div>
          <div>
            <label htmlFor="audit-action" className="label">
              عمل (action)
            </label>
            <input
              id="audit-action"
              className="input"
              dir="ltr"
              value={draft.action}
              placeholder="action.create"
              onChange={(event) => update('action', event.target.value)}
            />
          </div>
          <div>
            <label htmlFor="audit-resource-type" className="label">
              نوع منبع
            </label>
            <input
              id="audit-resource-type"
              className="input"
              dir="ltr"
              value={draft.resourceType}
              placeholder="agent_action"
              onChange={(event) => update('resourceType', event.target.value)}
            />
          </div>
          <div>
            <label htmlFor="audit-host-id" className="label">
              شناسه Agent
            </label>
            <input
              id="audit-host-id"
              className="input"
              dir="ltr"
              value={draft.hostId}
              placeholder="PC-OFFICE-01"
              onChange={(event) => update('hostId', event.target.value)}
            />
          </div>
          <div>
            <label htmlFor="audit-outcome" className="label">
              نتیجه
            </label>
            <select
              id="audit-outcome"
              className="input"
              value={draft.outcome}
              onChange={(event) => update('outcome', event.target.value)}
            >
              <option value="">همه نتایج</option>
              <option value="success">موفق</option>
              <option value="failure">ناموفق</option>
              <option value="denied">ردشده</option>
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button type="button" className="btn-primary btn-small" onClick={handleApply}>
              اعمال فیلتر
            </button>
            <button type="button" className="btn-ghost btn-small" onClick={handleClear}>
              پاک‌سازی
            </button>
          </div>
        </div>
      </section>

      <section className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">رویدادهای ممیزی</h2>
            <p className="mt-1 text-xs text-slate-400">
              نمایش {formatNumber(pageStart)} تا {formatNumber(pageEnd)} از {formatNumber(total)}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={offset === 0 || loading}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
              صفحه قبل
            </button>
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              صفحه بعد
            </button>
          </div>
        </div>

        {loading && items.length === 0 ? (
          <LoadingBlock />
        ) : items.length === 0 ? (
          <EmptyState message="رکورد ممیزی با این فیلترها یافت نشد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base" aria-label="جدول گزارش ممیزی">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>کاربر</th>
                  <th>عمل</th>
                  <th>منبع</th>
                  <th>Agent</th>
                  <th>نتیجه</th>
                  <th>جزئیات</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td className="whitespace-nowrap">{formatDateTime(item.ts)}</td>
                    <td>
                      <div className="text-sm text-slate-100">{item.actor}</div>
                      <div className="text-xs text-slate-500">
                        {ROLE_LABELS[item.actor_role] ?? item.actor_role}
                      </div>
                    </td>
                    <td dir="ltr" className="font-medium text-slate-200">
                      {item.action}
                    </td>
                    <td>
                      <div dir="ltr" className="text-xs text-slate-300">
                        {item.resource_type}
                      </div>
                      <div dir="ltr" className="text-[11px] text-slate-500">
                        {item.resource_id ?? EMPTY_VALUE}
                      </div>
                    </td>
                    <td dir="ltr">{item.host_id ?? EMPTY_VALUE}</td>
                    <td>
                      <span
                        className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${outcomeClass(
                          item.outcome,
                        )}`}
                      >
                        {auditOutcomeLabel(item.outcome)}
                      </span>
                    </td>
                    <td
                      className="max-w-sm break-all text-xs text-slate-400"
                      dir="ltr"
                      title={JSON.stringify(item.detail)}
                    >
                      {truncateJson(item.detail, 200)}
                    </td>
                    <td dir="ltr" className="whitespace-nowrap text-xs text-slate-400">
                      {item.ip ?? EMPTY_VALUE}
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
