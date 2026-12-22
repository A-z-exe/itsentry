import type { ActionKind } from '../types';

export const ACTION_KIND_LABELS: Record<string, string> = {
  kill_process: 'بستن پروسه',
  network_isolate: 'قطع شبکه (ایزوله)',
  network_restore: 'بازگردانی شبکه',
  screen_capture: 'تصویر صفحه',
  quarantine_file: 'قرنطینه فایل',
  restore_file: 'بازگردانی فایل',
};

export const ACTION_KINDS: ActionKind[] = [
  'kill_process',
  'quarantine_file',
  'restore_file',
  'screen_capture',
  'network_isolate',
  'network_restore',
];

/** Kinds that the backend holds for two-step confirmation. */
export const SENSITIVE_ACTION_KINDS: ActionKind[] = [
  'kill_process',
  'quarantine_file',
  'screen_capture',
  'network_isolate',
];

export const ACTION_STATUS_LABELS: Record<string, string> = {
  pending_confirmation: 'در انتظار تأیید',
  pending: 'در صف ارسال',
  delivered: 'تحویل‌شده به Agent',
  completed: 'انجام‌شده',
  failed: 'ناموفق',
  expired: 'منقضی‌شده',
  cancelled: 'لغوشده',
};

export const AUDIT_OUTCOME_LABELS: Record<string, string> = {
  success: 'موفق',
  denied: 'ردشده',
  failure: 'ناموفق',
};

export const PLAYBOOK_RUN_STATUS_LABELS: Record<string, string> = {
  running: 'در حال اجرا',
  completed: 'تکمیل‌شده',
  partial: 'نیمه‌کامل',
  failed: 'ناموفق',
};

export const ROLE_LABELS: Record<string, string> = {
  admin: 'مدیر',
  analyst: 'تحلیلگر',
  auditor: 'ممیزی‌گر',
  viewer: 'بیننده',
};

export function actionKindLabel(kind: string): string {
  return ACTION_KIND_LABELS[kind] ?? kind;
}

export function actionStatusLabel(status: string): string {
  return ACTION_STATUS_LABELS[status] ?? status;
}

export function auditOutcomeLabel(outcome: string): string {
  return AUDIT_OUTCOME_LABELS[outcome] ?? outcome;
}

export function playbookRunStatusLabel(status: string): string {
  return PLAYBOOK_RUN_STATUS_LABELS[status] ?? status;
}

export function isSensitiveAction(kind: string): boolean {
  return SENSITIVE_ACTION_KINDS.includes(kind as ActionKind);
}

export function playbookRunStatusClass(status: string): string {
  switch (status) {
    case 'completed':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40';
    case 'partial':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/40';
    case 'failed':
      return 'bg-red-500/15 text-red-300 ring-red-500/40';
    case 'running':
      return 'bg-blue-500/15 text-blue-300 ring-blue-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
  }
}

export function actionStatusClass(status: string): string {
  switch (status) {
    case 'completed':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40';
    case 'failed':
    case 'expired':
      return 'bg-red-500/15 text-red-300 ring-red-500/40';
    case 'pending_confirmation':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/40';
    case 'pending':
    case 'delivered':
      return 'bg-blue-500/15 text-blue-300 ring-blue-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
  }
}
