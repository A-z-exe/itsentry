import { severityBadgeClass, severityLabel } from '../lib/format';

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${severityBadgeClass(
        severity,
      )}`}
    >
      {severityLabel(severity)}
    </span>
  );
}
