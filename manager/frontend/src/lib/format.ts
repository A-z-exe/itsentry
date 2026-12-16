const numberFormatter = new Intl.NumberFormat('fa-IR');
const dateTimeFormatter = new Intl.DateTimeFormat('fa-IR', {
  dateStyle: 'short',
  timeStyle: 'medium',
});

export const EMPTY_VALUE = '—';

export function formatNumber(value: number): string {
  if (!Number.isFinite(value)) return EMPTY_VALUE;
  return numberFormatter.format(value);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return EMPTY_VALUE;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return EMPTY_VALUE;
  try {
    return dateTimeFormatter.format(date);
  } catch {
    return date.toISOString();
  }
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return EMPTY_VALUE;
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toLocaleString('en-US', { maximumFractionDigits: 1 })} ${units[unitIndex]}`;
}

export function formatSecondsAgo(seconds: number): string {
  if (!Number.isFinite(seconds)) return EMPTY_VALUE;
  const total = Math.max(0, Math.floor(seconds));
  if (total < 60) return `${formatNumber(total)} ثانیه پیش`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${formatNumber(minutes)} دقیقه پیش`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${formatNumber(hours)} ساعت پیش`;
  return `${formatNumber(Math.floor(hours / 24))} روز پیش`;
}

export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'warning';

const SEVERITY_META: Record<SeverityKey, { label: string; className: string }> = {
  critical: {
    label: 'بحرانی',
    className: 'bg-red-500/15 text-red-300 ring-red-500/40',
  },
  high: {
    label: 'بالا',
    className: 'bg-orange-500/15 text-orange-300 ring-orange-500/40',
  },
  medium: {
    label: 'متوسط',
    className: 'bg-yellow-500/15 text-yellow-300 ring-yellow-500/40',
  },
  low: {
    label: 'کم',
    className: 'bg-sky-500/15 text-sky-300 ring-sky-500/40',
  },
  warning: {
    label: 'اخطار',
    className: 'bg-blue-500/15 text-blue-300 ring-blue-500/40',
  },
};

export function isSeverityKey(value: string): value is SeverityKey {
  return Object.prototype.hasOwnProperty.call(SEVERITY_META, value);
}

export function severityLabel(severity: string): string {
  return isSeverityKey(severity) ? SEVERITY_META[severity].label : severity;
}

export function severityBadgeClass(severity: string): string {
  return isSeverityKey(severity)
    ? SEVERITY_META[severity].className
    : 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
}

const NOTIFICATION_LABELS: Record<string, string> = {
  sent: 'ارسال‌شده',
  dry_run: 'آزمایشی (dry-run)',
  skipped: 'رد‌شده',
  failed: 'ناموفق',
  pending: 'در انتظار',
};

export function notificationLabel(status: string): string {
  return NOTIFICATION_LABELS[status] ?? status;
}

export function truncateJson(value: unknown, maxLength = 160): string {
  let text: string;
  try {
    text = JSON.stringify(value) ?? '';
  } catch {
    text = String(value);
  }
  if (!text) return EMPTY_VALUE;
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

export const EVENT_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'network.sample', label: 'نمونه شبکه (network.sample)' },
  { value: 'process.snapshot', label: 'عکس لحظه‌ای پروسه‌ها (process.snapshot)' },
  { value: 'process.suspicious', label: 'پروسه مشکوک (process.suspicious)' },
  { value: 'fim.event', label: 'تغییر فایل (fim.event)' },
  { value: 'honeypot.touch', label: 'تماس با هانی‌پات (honeypot.touch)' },
  { value: 'policy.violation', label: 'نقض سیاست (policy.violation)' },
];

export const SEVERITY_OPTIONS: Array<{ value: SeverityKey; label: string }> = [
  { value: 'critical', label: 'بحرانی' },
  { value: 'high', label: 'بالا' },
  { value: 'medium', label: 'متوسط' },
  { value: 'low', label: 'کم' },
  { value: 'warning', label: 'اخطار' },
];
