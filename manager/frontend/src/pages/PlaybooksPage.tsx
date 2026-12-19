import { useCallback, useEffect, useMemo, useState } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { useAuth } from '../context/AuthContext';
import { api, errorMessage } from '../lib/api';
import { EMPTY_VALUE, formatDateTime, formatNumber, truncateJson } from '../lib/format';
import { playbookRunStatusLabel, playbookRunStatusClass } from '../lib/response';
import type {
  PlaybookExportResponse,
  PlaybookItem,
  PlaybookRun,
  PlaybookRunResponse,
} from '../types';

interface HostOption {
  id: string;
  machine: string;
}

const RUN_STATUS_OPTIONS = ['running', 'completed', 'partial', 'failed'];

function TriggerSummary({ playbook }: { playbook: PlaybookItem }) {
  const categories = playbook.trigger.categories ?? [];
  const severities = playbook.trigger.severities ?? [];
  return (
    <div className="space-y-1 text-xs text-slate-400">
      <div dir="ltr" className="break-all">
        {categories.length > 0 ? categories.join(', ') : 'همه دسته‌ها'}
      </div>
      <div dir="ltr">{severities.length > 0 ? severities.join(', ') : 'همه شدت‌ها'}</div>
    </div>
  );
}

export function PlaybooksPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [playbooks, setPlaybooks] = useState<PlaybookItem[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [hosts, setHosts] = useState<HostOption[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [runPlaybookId, setRunPlaybookId] = useState('');
  const [runHostId, setRunHostId] = useState('');
  const [runAlertId, setRunAlertId] = useState('');
  const [runStatusFilter, setRunStatusFilter] = useState('');
  const [exportFormat, setExportFormat] = useState<'yaml' | 'json'>('yaml');
  const [exportResult, setExportResult] = useState<PlaybookExportResponse | null>(null);
  const [importContent, setImportContent] = useState('');
  const [importOverwrite, setImportOverwrite] = useState(false);
  const [transferBusy, setTransferBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [playbookResponse, runResponse] = await Promise.all([
        api.listPlaybooks(),
        api.listPlaybookRuns({ status: runStatusFilter || undefined, limit: 50 }),
      ]);
      setPlaybooks(playbookResponse.items);
      setRuns(runResponse.items);
      setRunPlaybookId((current) => current || playbookResponse.items[0]?.id || '');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [runStatusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    let cancelled = false;
    api
      .listAgents({ limit: 200 })
      .then((response) => {
        if (cancelled) return;
        const items = response.items.map((item) => ({ id: item.id, machine: item.machine }));
        setHosts(items);
        setRunHostId((current) => current || items[0]?.id || '');
      })
      .catch(() => {
        // The host list is only needed for manual runs.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const selectedPlaybook = useMemo(
    () => playbooks.find((item) => item.id === runPlaybookId) ?? null,
    [playbooks, runPlaybookId],
  );

  const handleToggle = async (playbook: PlaybookItem) => {
    setBusyId(playbook.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.patchPlaybook(playbook.id, { enabled: !playbook.enabled });
      setPlaybooks((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(`پلی‌بوک «${updated.name}» ${updated.enabled ? 'فعال' : 'غیرفعال'} شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleRun = async () => {
    if (!runPlaybookId || !runHostId) {
      setError('پلی‌بوک و Agent هدف را انتخاب کنید');
      return;
    }
    setBusyId(runPlaybookId);
    setError(null);
    setNotice(null);
    try {
      const response: PlaybookRunResponse = await api.runPlaybook(runPlaybookId, {
        host_id: runHostId,
        alert_id: runAlertId.trim() || null,
      });
      setNotice(
        `اجرای پلی‌بوک ثبت شد: ${response.run.status} — ${formatNumber(
          response.actions.length,
        )} اقدام ساخته شد`,
      );
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleExport = async () => {
    setTransferBusy(true);
    setError(null);
    setNotice(null);
    try {
      setExportResult(await api.exportPlaybooks(exportFormat));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setTransferBusy(false);
    }
  };

  const handleImport = async () => {
    if (!importContent.trim()) {
      setError('محتوای YAML یا JSON را وارد کنید');
      return;
    }
    setTransferBusy(true);
    setError(null);
    setNotice(null);
    try {
      const response = await api.importPlaybooks(importContent, 'auto', importOverwrite);
      setNotice(`${formatNumber(response.imported)} پلی‌بوک درون‌ریزی شد`);
      setImportContent('');
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setTransferBusy(false);
    }
  };

  const handleReset = async () => {
    setTransferBusy(true);
    setError(null);
    setNotice(null);
    try {
      const response = await api.resetPlaybooks();
      setNotice(`${formatNumber(response.restored)} پلی‌بوک داخلی به حالت اولیه بازگشت`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setTransferBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="پلی‌بوک‌های پاسخ"
        subtitle="خودکارسازی پاسخ به هشدارها با تعریف YAML و اجرای دستی یا خودکار"
        actions={
          <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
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

      <section className="card mb-6 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">فهرست پلی‌بوک‌ها</h2>
            <p className="mt-1 text-xs text-slate-400">{formatNumber(playbooks.length)} پلی‌بوک</p>
          </div>
        </div>
        {loading && playbooks.length === 0 ? (
          <LoadingBlock />
        ) : playbooks.length === 0 ? (
          <EmptyState message="پلی‌بوکی تعریف نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base" aria-label="فهرست پلی‌بوک‌ها">
              <thead>
                <tr>
                  <th>نام</th>
                  <th>شناسه</th>
                  <th>تریگر</th>
                  <th>اقدامات</th>
                  <th>اولویت</th>
                  <th>وضعیت</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {playbooks.map((playbook) => (
                  <tr key={playbook.id}>
                    <td>
                      <div className="font-medium text-slate-100">{playbook.name}</div>
                      <div className="mt-0.5 max-w-xs text-xs text-slate-400">
                        {playbook.description || EMPTY_VALUE}
                      </div>
                    </td>
                    <td dir="ltr" className="text-xs text-slate-400">
                      {playbook.id}
                      {playbook.is_builtin ? (
                        <span className="ml-2 rounded bg-slate-700/60 px-1.5 py-0.5 text-[10px] text-slate-300">
                          داخلی
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <TriggerSummary playbook={playbook} />
                    </td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      {playbook.actions.map((action) => action.kind).join(' → ') || EMPTY_VALUE}
                    </td>
                    <td className="whitespace-nowrap">{formatNumber(playbook.priority)}</td>
                    <td>
                      <span
                        className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${
                          playbook.enabled
                            ? 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40'
                            : 'bg-slate-500/15 text-slate-300 ring-slate-500/40'
                        }`}
                      >
                        {playbook.enabled ? 'فعال' : 'غیرفعال'}
                      </span>
                      {playbook.auto_approve ? (
                        <div className="mt-1 text-[11px] text-amber-300">تأیید خودکار</div>
                      ) : null}
                    </td>
                    <td>
                      {isAdmin ? (
                        <div className="flex flex-wrap gap-1">
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            disabled={busyId === playbook.id}
                            onClick={() => void handleToggle(playbook)}
                          >
                            {playbook.enabled ? 'غیرفعال‌سازی' : 'فعال‌سازی'}
                          </button>
                          <button
                            type="button"
                            className="btn-ghost btn-small"
                            onClick={() => setRunPlaybookId(playbook.id)}
                          >
                            انتخاب برای اجرا
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-500">{EMPTY_VALUE}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {isAdmin ? (
        <section className="card mb-6 p-5" aria-label="اجرای دستی پلی‌بوک">
          <h2 className="mb-4 text-base font-bold text-white">اجرای دستی پلی‌بوک</h2>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="run-playbook" className="label">
                پلی‌بوک
              </label>
              <select
                id="run-playbook"
                className="input"
                value={runPlaybookId}
                onChange={(event) => setRunPlaybookId(event.target.value)}
              >
                {playbooks.length === 0 ? <option value="">پلی‌بوکی موجود نیست</option> : null}
                {playbooks.map((playbook) => (
                  <option key={playbook.id} value={playbook.id}>
                    {playbook.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="run-host" className="label">
                Agent هدف
              </label>
              <select
                id="run-host"
                className="input"
                value={runHostId}
                onChange={(event) => setRunHostId(event.target.value)}
              >
                {hosts.length === 0 ? <option value="">Agent یافت نشد</option> : null}
                {hosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.id} — {host.machine}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="run-alert" className="label">
                شناسه هشدار (اختیاری)
              </label>
              <input
                id="run-alert"
                className="input"
                dir="ltr"
                value={runAlertId}
                placeholder="ALT-..."
                onChange={(event) => setRunAlertId(event.target.value)}
              />
            </div>
            <div className="flex items-end">
              <button
                type="button"
                className="btn-primary btn-small"
                disabled={busyId !== null || !runPlaybookId || !runHostId}
                onClick={() => void handleRun()}
              >
                {busyId ? 'در حال اجرا…' : 'اجرا'}
              </button>
            </div>
          </div>
          {selectedPlaybook ? (
            <p className="mt-3 text-xs text-slate-400">
              {selectedPlaybook.actions.length > 0
                ? `اقدامات: ${selectedPlaybook.actions.map((item) => item.kind).join(' → ')}`
                : 'این پلی‌بوک اقدامی تعریف نکرده است.'}
            </p>
          ) : null}
        </section>
      ) : null}

      {isAdmin ? (
        <section className="card mb-6 p-5" aria-label="انتقال پلی‌بوک">
          <h2 className="mb-4 text-base font-bold text-white">برون‌بری و درون‌ریزی</h2>
          <div className="grid gap-6 lg:grid-cols-2">
            <div>
              <div className="flex flex-wrap items-end gap-2">
                <div className="w-36">
                  <label htmlFor="playbook-export-format" className="label">
                    قالب برون‌بری
                  </label>
                  <select
                    id="playbook-export-format"
                    className="input"
                    value={exportFormat}
                    onChange={(event) => setExportFormat(event.target.value as 'yaml' | 'json')}
                  >
                    <option value="yaml">YAML</option>
                    <option value="json">JSON</option>
                  </select>
                </div>
                <button
                  type="button"
                  className="btn-primary btn-small"
                  disabled={transferBusy}
                  onClick={() => void handleExport()}
                >
                  برون‌بری
                </button>
              </div>
              {exportResult ? (
                <textarea
                  aria-label="محتوای برون‌بری پلی‌بوک"
                  className="input mt-3 h-48 w-full font-mono text-xs"
                  dir="ltr"
                  readOnly
                  value={exportResult.content}
                />
              ) : (
                <p className="mt-3 text-xs text-slate-500">
                  برای دریافت محتوا دکمه برون‌بری را بزنید.
                </p>
              )}
            </div>
            <div>
              <label htmlFor="playbook-import-content" className="label">
                محتوای YAML یا JSON
              </label>
              <textarea
                id="playbook-import-content"
                aria-label="محتوای درون‌ریزی پلی‌بوک"
                className="input h-48 w-full font-mono text-xs"
                dir="ltr"
                value={importContent}
                onChange={(event) => setImportContent(event.target.value)}
              />
              <label className="mt-2 flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={importOverwrite}
                  onChange={(event) => setImportOverwrite(event.target.checked)}
                />
                جایگزینی پلی‌بوک‌های موجود
              </label>
              <div className="mt-3 flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn-primary btn-small"
                  disabled={transferBusy}
                  onClick={() => void handleImport()}
                >
                  درون‌ریزی
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-small"
                  disabled={transferBusy}
                  onClick={() => void handleReset()}
                >
                  بازگردانی پلی‌بوک‌های داخلی
                </button>
              </div>
            </div>
          </div>
        </section>
      ) : null}

      <section className="card overflow-hidden">
        <div className="flex flex-wrap items-end justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">تاریخچه اجرا</h2>
            <p className="mt-1 text-xs text-slate-400">{formatNumber(runs.length)} اجرا</p>
          </div>
          <div className="w-44">
            <label htmlFor="run-status-filter" className="label">
              وضعیت اجرا
            </label>
            <select
              id="run-status-filter"
              className="input"
              value={runStatusFilter}
              onChange={(event) => setRunStatusFilter(event.target.value)}
            >
              <option value="">همه وضعیت‌ها</option>
              {RUN_STATUS_OPTIONS.map((value) => (
                <option key={value} value={value}>
                  {playbookRunStatusLabel(value)}
                </option>
              ))}
            </select>
          </div>
        </div>
        {runs.length === 0 ? (
          <EmptyState message="اجرایی ثبت نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base" aria-label="تاریخچه اجرای پلی‌بوک">
              <thead>
                <tr>
                  <th>زمان</th>
                  <th>پلی‌بوک</th>
                  <th>Agent</th>
                  <th>تریگر</th>
                  <th>وضعیت</th>
                  <th>اقدامات</th>
                  <th>خطا</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td className="whitespace-nowrap">{formatDateTime(run.started_at)}</td>
                    <td>
                      <div className="text-sm text-slate-100">{run.playbook_name}</div>
                      <div dir="ltr" className="text-xs text-slate-500">
                        {run.playbook_id ?? EMPTY_VALUE}
                      </div>
                    </td>
                    <td dir="ltr">{run.host_id}</td>
                    <td className="text-xs text-slate-400" dir="ltr">
                      {run.trigger || EMPTY_VALUE}
                    </td>
                    <td>
                      <span
                        className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${playbookRunStatusClass(
                          run.status,
                        )}`}
                      >
                        {playbookRunStatusLabel(run.status)}
                      </span>
                    </td>
                    <td>{formatNumber(run.actions_created)}</td>
                    <td className="max-w-xs break-all text-xs text-slate-400" dir="ltr">
                      {run.error ? run.error : truncateJson(run.steps)}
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
