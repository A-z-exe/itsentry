/** Labels and styling helpers shared by the Phase 5 pages. */

export const THREAT_VERDICT_LABELS: Record<string, string> = {
  malicious: 'مخرب',
  suspicious: 'مشکوک',
  clean: 'پاک',
  unknown: 'نامشخص',
};

export const THREAT_SOURCE_LABELS: Record<string, string> = {
  abuseipdb: 'AbuseIPDB',
  virustotal: 'VirusTotal',
};

export const THREAT_SOURCE_STATUS_LABELS: Record<string, string> = {
  ok: 'موفق',
  disabled: 'غیرفعال',
  not_applicable: 'نامرتبط',
  error: 'خطا',
};

export const CONTROL_STATUS_LABELS: Record<string, string> = {
  implemented: 'پیاده‌سازی‌شده',
  partial: 'ناقص',
  not_applicable: 'نامرتبط',
};

export const PERMISSION_LABELS: Record<string, string> = {
  'agents.read': 'مشاهده Agentها',
  'events.read': 'مشاهده رویدادها',
  'alerts.read': 'مشاهده هشدارها',
  'alerts.ack': 'تأیید هشدارها',
  'rules.read': 'مشاهده قوانین',
  'rules.write': 'مدیریت قوانین',
  'playbooks.read': 'مشاهده پلی‌بوک‌ها',
  'playbooks.write': 'مدیریت پلی‌بوک‌ها',
  'playbooks.run': 'اجرای پلی‌بوک‌ها',
  'actions.read': 'مشاهده اقدامات',
  'actions.request': 'درخواست اقدام',
  'actions.approve': 'تأیید اقدام',
  'ai.use': 'استفاده از دستیار هوش مصنوعی',
  'audit.read': 'مشاهده ممیزی',
  'stats.read': 'مشاهده آمار',
  'threat_intel.read': 'مشاهده هوش تهدید',
  'threat_intel.manage': 'مدیریت هوش تهدید',
  'yara.read': 'مشاهده قوانین YARA',
  'yara.write': 'مدیریت قوانین YARA',
  'yara.scan': 'اسکن YARA',
  'compliance.read': 'مشاهده انطباق',
  'compliance.generate': 'تولید گزارش انطباق',
  'mitre.read': 'مشاهده MITRE ATT&CK',
  'rbac.read': 'مشاهده نقش‌ها و کاربران',
  'rbac.manage': 'مدیریت کاربران',
  'tenants.read': 'مشاهده مستأجرها',
  'tenants.manage': 'مدیریت مستأجرها',
};

export const ROLE_OPTIONS = ['admin', 'analyst', 'auditor', 'viewer'] as const;
export const YARA_SEVERITY_OPTIONS = ['low', 'medium', 'high', 'critical'] as const;

export function threatVerdictLabel(verdict: string): string {
  return THREAT_VERDICT_LABELS[verdict] ?? verdict;
}

export function threatVerdictClass(verdict: string): string {
  switch (verdict) {
    case 'malicious':
      return 'bg-red-500/15 text-red-300 ring-red-500/40';
    case 'suspicious':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/40';
    case 'clean':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
  }
}

export function threatSourceLabel(source: string): string {
  return THREAT_SOURCE_LABELS[source] ?? source;
}

export function threatSourceStatusLabel(status: string): string {
  return THREAT_SOURCE_STATUS_LABELS[status] ?? status;
}

export function controlStatusLabel(status: string): string {
  return CONTROL_STATUS_LABELS[status] ?? status;
}

export function controlStatusClass(status: string): string {
  switch (status) {
    case 'implemented':
      return 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/40';
    case 'partial':
      return 'bg-amber-500/15 text-amber-300 ring-amber-500/40';
    default:
      return 'bg-slate-500/15 text-slate-300 ring-slate-500/40';
  }
}

export function permissionLabel(permission: string): string {
  return PERMISSION_LABELS[permission] ?? permission;
}
