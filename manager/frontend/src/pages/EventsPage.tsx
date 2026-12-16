import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import {
  EMPTY_VALUE,
  EVENT_TYPE_OPTIONS,
  formatDateTime,
  formatNumber,
  truncateJson,
} from '../lib/format';
import type { EventItem } from '../types';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';

const PAGE_SIZE = 50;

export function EventsPage() {
  const [events, setEvents] = useState<EventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [hostInput, setHostInput] = useState('');
  const [hostId, setHostId] = useState('');
  const [type, setType] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listEvents({
        host_id: hostId || undefined,
        type: type || undefined,
        limit: PAGE_SIZE,
        offset,
      });
      setEvents(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [hostId, type, offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleFilter = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setOffset(0);
    setHostId(hostInput.trim());
  };

  const resetFilters = () => {
    setHostInput('');
    setHostId('');
    setType('');
    setOffset(0);
  };

  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + PAGE_SIZE, total);

  return (
    <div>
      <PageHeader
        title="رویدادها"
        subtitle="تیلمتری خام ارسال‌شده توسط Agentها"
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
            بروزرسانی
          </button>
        }
      />

      <form onSubmit={handleFilter} className="card mb-5 p-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-[200px] flex-1">
            <label htmlFor="event-host" className="label">
              شناسه Agent (Host ID)
            </label>
            <input
              id="event-host"
              type="text"
              className="input"
              dir="ltr"
              placeholder="PC-OFFICE-01"
              value={hostInput}
              onChange={(event) => setHostInput(event.target.value)}
            />
          </div>
          <div className="min-w-[220px] flex-1">
            <label htmlFor="event-type" className="label">
              نوع رویداد
            </label>
            <select
              id="event-type"
              className="input"
              value={type}
              onChange={(event) => {
                setType(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">همه انواع</option>
              {EVENT_TYPE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <button type="submit" className="btn-primary">
              اعمال فیلتر
            </button>
            <button type="button" className="btn-ghost" onClick={resetFilters}>
              پاک کردن
            </button>
          </div>
        </div>
      </form>

      {error ? <ErrorBanner message={error} /> : null}

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
          <span>
            نمایش {formatNumber(rangeStart)} تا {formatNumber(rangeEnd)} از {formatNumber(total)}{' '}
            رویداد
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
        ) : events.length === 0 ? (
          <EmptyState message="رویدادی با این فیلترها یافت نشد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>Agent</th>
                  <th>نوع رویداد</th>
                  <th>کاربر</th>
                  <th>Payload</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td className="whitespace-nowrap">{formatDateTime(event.ts)}</td>
                    <td>
                      <Link
                        to={`/agents/${encodeURIComponent(event.host_id)}`}
                        className="font-medium text-blue-300 hover:text-blue-200 hover:underline"
                        dir="ltr"
                      >
                        {event.host_id}
                      </Link>
                    </td>
                    <td dir="ltr" className="whitespace-nowrap font-medium text-slate-200">
                      {event.type}
                    </td>
                    <td>{event.user || EMPTY_VALUE}</td>
                    <td className="max-w-xl break-all text-xs text-slate-400" dir="ltr">
                      {truncateJson(event.payload)}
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
