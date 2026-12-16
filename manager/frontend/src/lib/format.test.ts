import { describe, expect, it } from 'vitest';
import {
  EMPTY_VALUE,
  EVENT_TYPE_OPTIONS,
  SEVERITY_OPTIONS,
  formatBytes,
  formatDateTime,
  formatNumber,
  formatSecondsAgo,
  isSeverityKey,
  notificationLabel,
  severityBadgeClass,
  severityLabel,
  truncateJson,
} from './format';

function toWesternDigits(value: string): string {
  return value.replace(/[۰-۹]/g, (digit) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(digit))).replace(/٬/g, '');
}

describe('format helpers', () => {
  it('formats numbers and falls back for non-finite values', () => {
    expect(toWesternDigits(formatNumber(1234))).toBe('1234');
    expect(formatNumber(Number.NaN)).toBe(EMPTY_VALUE);
    expect(formatNumber(Number.POSITIVE_INFINITY)).toBe(EMPTY_VALUE);
  });

  it('formats dates and handles empty or invalid input', () => {
    expect(formatDateTime(null)).toBe(EMPTY_VALUE);
    expect(formatDateTime(undefined)).toBe(EMPTY_VALUE);
    expect(formatDateTime('not-a-date')).toBe(EMPTY_VALUE);
    const formatted = formatDateTime('2026-12-16T09:30:00Z');
    expect(formatted).not.toBe(EMPTY_VALUE);
    expect(formatted.length).toBeGreaterThan(4);
  });

  it('formats byte sizes across units', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5 MB');
    expect(formatBytes(3 * 1024 * 1024 * 1024)).toBe('3 GB');
    expect(formatBytes(2 * 1024 ** 4)).toBe('2 TB');
    expect(formatBytes(-1)).toBe(EMPTY_VALUE);
    expect(formatBytes(Number.NaN)).toBe(EMPTY_VALUE);
  });

  it('formats relative seconds in Persian', () => {
    expect(formatSecondsAgo(30)).toContain('ثانیه');
    expect(formatSecondsAgo(120)).toContain('دقیقه');
    expect(formatSecondsAgo(7200)).toContain('ساعت');
    expect(formatSecondsAgo(200000)).toContain('روز');
    expect(formatSecondsAgo(-5)).toContain('ثانیه');
    expect(formatSecondsAgo(Number.NaN)).toBe(EMPTY_VALUE);
  });

  it('maps severities to Persian labels and badge classes', () => {
    expect(isSeverityKey('critical')).toBe(true);
    expect(isSeverityKey('unknown')).toBe(false);
    expect(severityLabel('critical')).toBe('بحرانی');
    expect(severityLabel('high')).toBe('بالا');
    expect(severityLabel('medium')).toBe('متوسط');
    expect(severityLabel('low')).toBe('کم');
    expect(severityLabel('warning')).toBe('اخطار');
    expect(severityLabel('weird')).toBe('weird');
    expect(severityBadgeClass('critical')).toContain('bg-red');
    expect(severityBadgeClass('weird')).toContain('bg-slate');
  });

  it('maps notification statuses', () => {
    expect(notificationLabel('sent')).toBe('ارسال‌شده');
    expect(notificationLabel('dry_run')).toContain('dry-run');
    expect(notificationLabel('skipped')).toBe('رد‌شده');
    expect(notificationLabel('failed')).toBe('ناموفق');
    expect(notificationLabel('pending')).toBe('در انتظار');
    expect(notificationLabel('other')).toBe('other');
  });

  it('truncates JSON previews and handles failures', () => {
    expect(truncateJson({ a: 1 })).toBe('{"a":1}');
    const long = truncateJson({ text: 'x'.repeat(400) }, 50);
    expect(long.length).toBe(50);
    expect(long.endsWith('…')).toBe(true);
    expect(truncateJson(undefined)).toBe(EMPTY_VALUE);
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(truncateJson(circular)).toBe('[object Object]');
  });

  it('exposes filter option lists', () => {
    expect(EVENT_TYPE_OPTIONS.length).toBeGreaterThanOrEqual(2);
    expect(SEVERITY_OPTIONS.map((option) => option.value)).toContain('critical');
  });
});
