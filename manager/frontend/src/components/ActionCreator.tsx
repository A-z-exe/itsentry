import { useEffect, useState } from 'react';
import { api, errorMessage } from '../lib/api';
import { ACTION_KINDS, actionKindLabel } from '../lib/response';
import type { ActionCreateResponse, ActionKind } from '../types';
import { ErrorBanner } from './ui';

export interface HostOption {
  id: string;
  machine: string;
}

export interface ActionCreatorProps {
  hosts: HostOption[];
  fixedHostId?: string;
  onCreated: (response: ActionCreateResponse, hostId: string) => void | Promise<void>;
}

interface ParamState {
  pid: string;
  name: string;
  path: string;
  reason: string;
  quarantineId: string;
  format: 'jpeg' | 'png';
  monitor: string;
  maxWidth: string;
  allowManager: boolean;
}

const EMPTY_PARAMS: ParamState = {
  pid: '',
  name: '',
  path: '',
  reason: '',
  quarantineId: '',
  format: 'jpeg',
  monitor: '0',
  maxWidth: '',
  allowManager: true,
};

function buildParams(kind: ActionKind, state: ParamState): Record<string, unknown> {
  switch (kind) {
    case 'kill_process': {
      const pid = Number(state.pid);
      if (!Number.isInteger(pid) || pid <= 0)
        throw new Error('شناسه پروسه (PID) باید عدد صحیح مثبت باشد');
      const params: Record<string, unknown> = { pid };
      if (state.name.trim()) params.name = state.name.trim();
      return params;
    }
    case 'quarantine_file': {
      const path = state.path.trim();
      if (!path) throw new Error('مسیر کامل فایل را وارد کنید');
      const params: Record<string, unknown> = { path };
      if (state.reason.trim()) params.reason = state.reason.trim();
      return params;
    }
    case 'restore_file': {
      const quarantineId = state.quarantineId.trim();
      if (!quarantineId) throw new Error('شناسه قرنطینه را وارد کنید');
      return { quarantine_id: quarantineId };
    }
    case 'screen_capture': {
      const params: Record<string, unknown> = { format: state.format };
      const monitor = Number(state.monitor);
      if (!Number.isInteger(monitor) || monitor < 0 || monitor > 8) {
        throw new Error('شماره نمایشگر باید بین ۰ تا ۸ باشد');
      }
      params.monitor = monitor;
      if (state.maxWidth.trim()) {
        const width = Number(state.maxWidth);
        if (!Number.isInteger(width) || width < 64 || width > 4096) {
          throw new Error('حداکثر عرض تصویر باید بین ۶۴ تا ۴۰۹۶ باشد');
        }
        params.max_width = width;
      }
      return params;
    }
    case 'network_isolate': {
      const params: Record<string, unknown> = { allow_manager: state.allowManager };
      if (state.reason.trim()) params.reason = state.reason.trim();
      return params;
    }
    default:
      return {};
  }
}

export function ActionCreator({ hosts, fixedHostId, onCreated }: ActionCreatorProps) {
  const [hostId, setHostId] = useState(fixedHostId ?? hosts[0]?.id ?? '');
  const [kind, setKind] = useState<ActionKind>('kill_process');
  const [params, setParams] = useState<ParamState>(EMPTY_PARAMS);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (fixedHostId) return;
    setHostId((current) =>
      current && hosts.some((host) => host.id === current) ? current : (hosts[0]?.id ?? ''),
    );
  }, [fixedHostId, hosts]);

  const update = <K extends keyof ParamState>(key: K, value: ParamState[K]) => {
    setParams((current) => ({ ...current, [key]: value }));
  };

  const handleSubmit = async () => {
    setError(null);
    const targetHost = fixedHostId ?? hostId;
    if (!targetHost) {
      setError('Agent هدف را انتخاب کنید');
      return;
    }
    let built: Record<string, unknown>;
    try {
      built = buildParams(kind, params);
    } catch (err) {
      setError(errorMessage(err));
      return;
    }
    setSubmitting(true);
    try {
      const response = await api.createAction({
        host_id: targetHost,
        kind,
        params: built,
      });
      await onCreated(response, targetHost);
      setParams((current) => ({
        ...EMPTY_PARAMS,
        format: current.format,
        allowManager: current.allowManager,
      }));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="card p-5" aria-label="ایجاد اقدام از راه دور">
      <h2 className="mb-4 text-base font-bold text-white">اقدام جدید</h2>
      {error ? <ErrorBanner message={error} /> : null}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {fixedHostId ? null : (
          <div>
            <label htmlFor="action-host" className="label">
              Agent هدف
            </label>
            <select
              id="action-host"
              className="input"
              value={hostId}
              onChange={(event) => setHostId(event.target.value)}
            >
              {hosts.length === 0 ? <option value="">Agent یافت نشد</option> : null}
              {hosts.map((host) => (
                <option key={host.id} value={host.id}>
                  {host.id} — {host.machine}
                </option>
              ))}
            </select>
          </div>
        )}
        <div>
          <label htmlFor="action-kind" className="label">
            نوع اقدام
          </label>
          <select
            id="action-kind"
            className="input"
            value={kind}
            onChange={(event) => setKind(event.target.value as ActionKind)}
          >
            {ACTION_KINDS.map((item) => (
              <option key={item} value={item}>
                {actionKindLabel(item)}
              </option>
            ))}
          </select>
        </div>

        {kind === 'kill_process' ? (
          <>
            <div>
              <label htmlFor="action-pid" className="label">
                شناسه پروسه (PID)
              </label>
              <input
                id="action-pid"
                className="input"
                dir="ltr"
                inputMode="numeric"
                value={params.pid}
                onChange={(event) => update('pid', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="action-name" className="label">
                نام پروسه (اختیاری)
              </label>
              <input
                id="action-name"
                className="input"
                dir="ltr"
                value={params.name}
                onChange={(event) => update('name', event.target.value)}
              />
            </div>
          </>
        ) : null}

        {kind === 'quarantine_file' ? (
          <>
            <div className="sm:col-span-2">
              <label htmlFor="action-path" className="label">
                مسیر کامل فایل
              </label>
              <input
                id="action-path"
                className="input"
                dir="ltr"
                value={params.path}
                placeholder="C:\Users\ali\Downloads\dropper.exe"
                onChange={(event) => update('path', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="action-reason" className="label">
                دلیل (اختیاری)
              </label>
              <input
                id="action-reason"
                className="input"
                value={params.reason}
                onChange={(event) => update('reason', event.target.value)}
              />
            </div>
          </>
        ) : null}

        {kind === 'restore_file' ? (
          <div className="sm:col-span-2">
            <label htmlFor="action-quarantine-id" className="label">
              شناسه قرنطینه
            </label>
            <input
              id="action-quarantine-id"
              className="input"
              dir="ltr"
              value={params.quarantineId}
              placeholder="q_..."
              onChange={(event) => update('quarantineId', event.target.value)}
            />
          </div>
        ) : null}

        {kind === 'screen_capture' ? (
          <>
            <div>
              <label htmlFor="action-format" className="label">
                قالب تصویر
              </label>
              <select
                id="action-format"
                className="input"
                value={params.format}
                onChange={(event) => update('format', event.target.value as 'jpeg' | 'png')}
              >
                <option value="jpeg">JPEG</option>
                <option value="png">PNG</option>
              </select>
            </div>
            <div>
              <label htmlFor="action-monitor" className="label">
                شماره نمایشگر (۰ تا ۸)
              </label>
              <input
                id="action-monitor"
                className="input"
                dir="ltr"
                inputMode="numeric"
                value={params.monitor}
                onChange={(event) => update('monitor', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="action-max-width" className="label">
                حداکثر عرض (اختیاری)
              </label>
              <input
                id="action-max-width"
                className="input"
                dir="ltr"
                inputMode="numeric"
                value={params.maxWidth}
                onChange={(event) => update('maxWidth', event.target.value)}
              />
            </div>
          </>
        ) : null}

        {kind === 'network_isolate' ? (
          <>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  checked={params.allowManager}
                  onChange={(event) => update('allowManager', event.target.checked)}
                />
                حفظ دسترسی به سرور مدیریت
              </label>
            </div>
            <div>
              <label htmlFor="action-reason" className="label">
                دلیل (اختیاری)
              </label>
              <input
                id="action-reason"
                className="input"
                value={params.reason}
                onChange={(event) => update('reason', event.target.value)}
              />
            </div>
          </>
        ) : null}
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          className="btn-primary btn-small"
          disabled={submitting}
          onClick={() => void handleSubmit()}
        >
          {submitting ? 'در حال ارسال…' : 'ثبت اقدام'}
        </button>
        <p className="text-xs text-slate-400">
          اقدامات حساس پیش از ارسال به Agent نیاز به تأیید دو مرحله‌ای دارند.
        </p>
      </div>
    </section>
  );
}
