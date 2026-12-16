import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../lib/api';
import { EMPTY_VALUE, formatDateTime, formatNumber, formatSecondsAgo } from '../lib/format';
import type { Agent } from '../types';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';

type StatusFilter = '' | 'online' | 'offline';

function PresenceBadge({ online }: { online: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${
        online
          ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
          : 'bg-slate-500/15 text-slate-300 ring-slate-500/40'
      }`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${online ? 'bg-emerald-400' : 'bg-slate-400'}`}
      />
      {online ? 'آنلاین' : 'آفلاین'}
    </span>
  );
}

export function AgentsPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [total, setTotal] = useState(0);
  const [status, setStatus] = useState<StatusFilter>('');
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listAgents({
        status: status || undefined,
        search: search || undefined,
      });
      setAgents(response.items);
      setTotal(response.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [status, search]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSearch = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSearch(searchInput.trim());
  };

  return (
    <div>
      <PageHeader
        title="Agentها"
        subtitle={`${formatNumber(total)} Agent ثبت‌شده در سامانه`}
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
            بروزرسانی
          </button>
        }
      />

      <div className="card mb-5 p-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-40">
            <label htmlFor="agent-status" className="label">
              وضعیت اتصال
            </label>
            <select
              id="agent-status"
              className="input"
              value={status}
              onChange={(event) => setStatus(event.target.value as StatusFilter)}
            >
              <option value="">همه</option>
              <option value="online">آنلاین</option>
              <option value="offline">آفلاین</option>
            </select>
          </div>

          <form onSubmit={handleSearch} className="flex min-w-[240px] flex-1 items-end gap-2">
            <div className="flex-1">
              <label htmlFor="agent-search" className="label">
                جستجو (شناسه، نام سیستم، سیستم‌عامل، کاربر)
              </label>
              <input
                id="agent-search"
                type="search"
                className="input"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="مثلاً PC-OFFICE-01"
              />
            </div>
            <button type="submit" className="btn-primary">
              جستجو
            </button>
          </form>
        </div>
      </div>

      {error ? <ErrorBanner message={error} /> : null}

      <div className="card overflow-hidden">
        {loading ? (
          <LoadingBlock />
        ) : agents.length === 0 ? (
          <EmptyState message="هیچ Agentی با این فیلترها یافت نشد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>شناسه (Host ID)</th>
                  <th>نام سیستم</th>
                  <th>سیستم‌عامل</th>
                  <th>IP</th>
                  <th>کاربر</th>
                  <th>وضعیت</th>
                  <th>آخرین ارتباط</th>
                  <th>رویداد ۲۴ ساعت</th>
                  <th>هشدار باز</th>
                </tr>
              </thead>
              <tbody>
                {agents.map((agent) => (
                  <tr key={agent.id}>
                    <td>
                      <Link
                        to={`/agents/${encodeURIComponent(agent.id)}`}
                        className="font-medium text-blue-300 hover:text-blue-200 hover:underline"
                        dir="ltr"
                      >
                        {agent.id}
                      </Link>
                    </td>
                    <td>{agent.machine || EMPTY_VALUE}</td>
                    <td>
                      <span dir="ltr">
                        {agent.os || EMPTY_VALUE}
                        {agent.os_ver ? ` ${agent.os_ver}` : ''}
                      </span>
                    </td>
                    <td dir="ltr">{agent.ip || EMPTY_VALUE}</td>
                    <td>{agent.user || EMPTY_VALUE}</td>
                    <td>
                      <PresenceBadge online={agent.online} />
                    </td>
                    <td title={formatDateTime(agent.last_seen)}>
                      {agent.online ? 'هم‌اکنون' : formatSecondsAgo(agent.seconds_since_seen)}
                    </td>
                    <td>{formatNumber(agent.events_24h)}</td>
                    <td>
                      <span className={agent.open_alerts > 0 ? 'font-semibold text-amber-300' : ''}>
                        {formatNumber(agent.open_alerts)}
                      </span>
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
