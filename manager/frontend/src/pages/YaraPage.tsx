import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { YARA_SEVERITY_OPTIONS } from '../lib/advanced';
import {
  EMPTY_VALUE,
  formatBytes,
  formatDateTime,
  formatNumber,
  severityBadgeClass,
  severityLabel,
} from '../lib/format';
import type {
  YaraMatch,
  YaraRuleCreate,
  YaraRuleItem,
  YaraScanResponse,
  YaraSeverity,
} from '../types';

interface RuleFormState {
  id: string;
  name: string;
  description: string;
  severity: YaraSeverity;
  tags: string;
  enabled: boolean;
  source: string;
}

const EMPTY_FORM: RuleFormState = {
  id: '',
  name: '',
  description: '',
  severity: 'medium',
  tags: '',
  enabled: true,
  source: '',
};

function parseTags(value: string): string[] {
  return value
    .split(',')
    .map((tag) => tag.trim())
    .filter(Boolean);
}

function ruleToForm(rule: YaraRuleItem): RuleFormState {
  return {
    id: rule.id,
    name: rule.name,
    description: rule.description,
    severity: YARA_SEVERITY_OPTIONS.includes(rule.severity as YaraSeverity)
      ? (rule.severity as YaraSeverity)
      : 'medium',
    tags: rule.tags.join(', '),
    enabled: rule.enabled,
    source: rule.source,
  };
}

export function YaraPage() {
  const [rules, setRules] = useState<YaraRuleItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<RuleFormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  const [scanContent, setScanContent] = useState('');
  const [scanEncoding, setScanEncoding] = useState<'utf-8' | 'base64'>('utf-8');
  const [scanRuleIds, setScanRuleIds] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<YaraScanResponse | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listYaraRules();
      setRules(response.items);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const updateForm = <K extends keyof RuleFormState>(key: K, value: RuleFormState[K]) => {
    setForm((current) => ({ ...current, [key]: value }));
  };

  const openCreate = () => {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setFormOpen(true);
    setError(null);
  };

  const openEdit = (rule: YaraRuleItem) => {
    setEditingId(rule.id);
    setForm(ruleToForm(rule));
    setFormOpen(true);
    setError(null);
  };

  const closeForm = () => {
    setFormOpen(false);
    setEditingId(null);
    setForm(EMPTY_FORM);
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    const payload: YaraRuleCreate = {
      id: form.id.trim(),
      name: form.name.trim(),
      description: form.description.trim(),
      source: form.source,
      enabled: form.enabled,
      severity: form.severity,
      tags: parseTags(form.tags),
    };
    try {
      if (editingId) {
        await api.updateYaraRule(editingId, { ...payload, id: editingId });
        setNotice(`قاعده YARA «${editingId}» به‌روزرسانی شد`);
      } else {
        await api.createYaraRule(payload);
        setNotice(`قاعده YARA «${payload.id}» ایجاد شد`);
      }
      closeForm();
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: YaraRuleItem) => {
    setBusyId(rule.id);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.patchYaraRule(rule.id, { enabled: !rule.enabled });
      setRules((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(`قاعده YARA «${rule.id}» ${updated.enabled ? 'فعال' : 'غیرفعال'} شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (rule: YaraRuleItem) => {
    if (!window.confirm(`قاعده YARA «${rule.id}» حذف شود؟`)) return;
    setBusyId(rule.id);
    setError(null);
    setNotice(null);
    try {
      await api.deleteYaraRule(rule.id);
      setRules((current) => current.filter((item) => item.id !== rule.id));
      setNotice(`قاعده YARA «${rule.id}» حذف شد`);
      if (editingId === rule.id) closeForm();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!scanContent.trim()) {
      setError('محتوای مورد اسکن را وارد کنید');
      return;
    }
    setScanning(true);
    setError(null);
    setNotice(null);
    const ids = parseTags(scanRuleIds);
    try {
      const response = await api.scanYara({
        content: scanContent,
        encoding: scanEncoding,
        rule_ids: ids.length > 0 ? ids : null,
      });
      setScanResult(response);
      setNotice(
        `اسکن YARA کامل شد: ${formatNumber(response.matches_count)} تطبیق در ${formatNumber(
          response.rules_evaluated,
        )} قاعده`,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setScanning(false);
    }
  };

  const renderMatch = (match: YaraMatch, index: number) => (
    <tr key={`${match.rule_id}-${match.rule}-${index}`}>
      <td dir="ltr" className="font-medium">
        {match.rule_id}
      </td>
      <td dir="ltr">{match.rule}</td>
      <td>
        <span
          className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${severityBadgeClass(
            match.severity,
          )}`}
        >
          {severityLabel(match.severity)}
        </span>
      </td>
      <td dir="ltr">{match.tags.length > 0 ? match.tags.join(', ') : EMPTY_VALUE}</td>
      <td dir="ltr" className="max-w-xs break-all text-xs text-slate-300">
        {match.matched_strings.length > 0 ? match.matched_strings.join(', ') : EMPTY_VALUE}
      </td>
      <td dir="ltr" className="max-w-xs break-all text-xs text-slate-400">
        {JSON.stringify(match.meta)}
      </td>
    </tr>
  );

  return (
    <div>
      <PageHeader
        title="اسکنر YARA"
        subtitle="مدیریت قواعد YARA و اسکن محتوای متنی یا base64 برای شناسایی بدافزار و الگوهای مخرب"
        actions={
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-ghost btn-small"
              onClick={() => void load()}
              disabled={loading}
            >
              بروزرسانی
            </button>
            <button type="button" className="btn-primary btn-small" onClick={openCreate}>
              قاعده جدید
            </button>
          </div>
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

      {formOpen ? (
        <section
          className="card mb-6 p-5"
          aria-label={editingId ? 'ویرایش قاعده YARA' : 'ایجاد قاعده YARA'}
        >
          <div className="mb-4 flex items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-200">
              {editingId ? `ویرایش قاعده «${editingId}»` : 'قاعده YARA جدید'}
            </h2>
            <button type="button" className="btn-ghost btn-small" onClick={closeForm}>
              انصراف
            </button>
          </div>
          <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="yara-id" className="label">
                  شناسه قاعده
                </label>
                <input
                  id="yara-id"
                  className="input"
                  dir="ltr"
                  value={form.id}
                  disabled={editingId !== null}
                  placeholder="ransomware-note"
                  onChange={(event) => updateForm('id', event.target.value)}
                />
              </div>
              <div>
                <label htmlFor="yara-name" className="label">
                  نام
                </label>
                <input
                  id="yara-name"
                  className="input"
                  value={form.name}
                  onChange={(event) => updateForm('name', event.target.value)}
                />
              </div>
              <div>
                <label htmlFor="yara-severity" className="label">
                  شدت
                </label>
                <select
                  id="yara-severity"
                  className="input"
                  value={form.severity}
                  onChange={(event) => updateForm('severity', event.target.value as YaraSeverity)}
                >
                  {YARA_SEVERITY_OPTIONS.map((severity) => (
                    <option key={severity} value={severity}>
                      {severityLabel(severity)}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="yara-tags" className="label">
                  برچسب‌ها (با کاما جدا کنید)
                </label>
                <input
                  id="yara-tags"
                  className="input"
                  dir="ltr"
                  value={form.tags}
                  placeholder="ransomware, windows"
                  onChange={(event) => updateForm('tags', event.target.value)}
                />
              </div>
            </div>
            <div>
              <label htmlFor="yara-description" className="label">
                توضیحات
              </label>
              <input
                id="yara-description"
                className="input"
                value={form.description}
                onChange={(event) => updateForm('description', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="yara-source" className="label">
                سورس YARA
              </label>
              <textarea
                id="yara-source"
                className="input min-h-[140px] font-mono text-xs"
                dir="ltr"
                value={form.source}
                placeholder={'rule demo {\n  strings:\n    $a = "malware"\n  condition:\n    $a\n}'}
                onChange={(event) => updateForm('source', event.target.value)}
              />
            </div>
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) => updateForm('enabled', event.target.checked)}
              />
              قاعده فعال باشد
            </label>
            <button type="submit" className="btn-primary btn-small" disabled={saving}>
              {saving ? 'در حال ذخیره…' : editingId ? 'ذخیره تغییرات' : 'ایجاد قاعده'}
            </button>
          </form>
        </section>
      ) : null}

      <section className="card mb-6 overflow-hidden" aria-label="قواعد YARA">
        <div className="border-b border-slate-800 px-5 py-4">
          <h2 className="text-sm font-semibold text-slate-200">قواعد YARA</h2>
          <p className="mt-1 text-xs text-slate-400">{formatNumber(rules.length)} قاعده</p>
        </div>
        {loading && rules.length === 0 ? (
          <LoadingBlock />
        ) : rules.length === 0 ? (
          <EmptyState message="هیچ قاعده YARA تعریف نشده است" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base" aria-label="جدول قواعد YARA">
              <thead>
                <tr>
                  <th>شناسه</th>
                  <th>نام</th>
                  <th>شدت</th>
                  <th>وضعیت</th>
                  <th>برچسب‌ها</th>
                  <th>نام قواعد</th>
                  <th>منبع</th>
                  <th>بروزرسانی</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.id} data-testid={`yara-row-${rule.id}`}>
                    <td dir="ltr" className="font-medium text-slate-100">
                      {rule.id}
                    </td>
                    <td>
                      <div className="text-sm text-slate-100">{rule.name}</div>
                      <div className="text-xs text-slate-500">
                        {rule.description || EMPTY_VALUE}
                      </div>
                    </td>
                    <td>
                      <span
                        className={`inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${severityBadgeClass(
                          rule.severity,
                        )}`}
                      >
                        {severityLabel(rule.severity)}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn-ghost btn-small"
                        aria-label={`${rule.enabled ? 'غیرفعال‌سازی' : 'فعال‌سازی'} ${rule.id}`}
                        disabled={busyId === rule.id}
                        onClick={() => void handleToggle(rule)}
                      >
                        {rule.enabled ? 'فعال' : 'غیرفعال'}
                      </button>
                    </td>
                    <td dir="ltr" className="text-xs text-slate-300">
                      {rule.tags.length > 0 ? rule.tags.join(', ') : EMPTY_VALUE}
                    </td>
                    <td dir="ltr" className="text-xs text-slate-300">
                      {rule.rule_names.length > 0 ? rule.rule_names.join(', ') : EMPTY_VALUE}
                    </td>
                    <td>
                      <span className="rounded-full bg-slate-700/60 px-2.5 py-0.5 text-xs text-slate-200">
                        {rule.is_builtin ? 'پیش‌فرض' : 'سفارشی'}
                      </span>
                    </td>
                    <td className="whitespace-nowrap text-xs text-slate-400">
                      {formatDateTime(rule.updated_at)}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          aria-label={`ویرایش ${rule.id}`}
                          onClick={() => openEdit(rule)}
                        >
                          ویرایش
                        </button>
                        <button
                          type="button"
                          className="btn-ghost btn-small"
                          aria-label={`حذف ${rule.id}`}
                          disabled={busyId === rule.id}
                          onClick={() => void handleDelete(rule)}
                        >
                          حذف
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card p-5" aria-label="اسکن YARA">
        <h2 className="mb-4 text-sm font-semibold text-slate-200">اسکن محتوا با YARA</h2>
        <form onSubmit={(event) => void handleScan(event)} className="space-y-4">
          <div>
            <label htmlFor="yara-scan-content" className="label">
              محتوای مورد اسکن
            </label>
            <textarea
              id="yara-scan-content"
              className="input min-h-[110px] font-mono text-xs"
              dir="ltr"
              value={scanContent}
              placeholder="محتوای نمونه یا داده base64"
              onChange={(event) => setScanContent(event.target.value)}
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="yara-scan-encoding" className="label">
                کدگذاری
              </label>
              <select
                id="yara-scan-encoding"
                className="input"
                value={scanEncoding}
                onChange={(event) => setScanEncoding(event.target.value as 'utf-8' | 'base64')}
              >
                <option value="utf-8">متن (utf-8)</option>
                <option value="base64">Base64</option>
              </select>
            </div>
            <div>
              <label htmlFor="yara-scan-rule-ids" className="label">
                شناسه قواعد (اختیاری، با کاما جدا کنید)
              </label>
              <input
                id="yara-scan-rule-ids"
                className="input"
                dir="ltr"
                value={scanRuleIds}
                placeholder="ransomware-note, demo"
                onChange={(event) => setScanRuleIds(event.target.value)}
              />
            </div>
          </div>
          <button type="submit" className="btn-primary btn-small" disabled={scanning}>
            {scanning ? 'در حال اسکن…' : 'اسکن'}
          </button>
        </form>

        {scanResult ? (
          <div className="mt-6 border-t border-slate-800 pt-5" aria-label="نتیجه اسکن YARA">
            <div className="grid gap-4 sm:grid-cols-3">
              <div className="card p-4">
                <div className="text-xs text-slate-400">حجم اسکن‌شده</div>
                <div className="mt-1 text-lg font-semibold text-slate-100">
                  {formatBytes(scanResult.scanned_bytes)}
                </div>
              </div>
              <div className="card p-4">
                <div className="text-xs text-slate-400">قواعد ارزیابی‌شده</div>
                <div className="mt-1 text-lg font-semibold text-slate-100">
                  {formatNumber(scanResult.rules_evaluated)}
                </div>
              </div>
              <div className="card p-4">
                <div className="text-xs text-slate-400">تطبیق‌ها</div>
                <div className="mt-1 text-lg font-semibold text-slate-100">
                  {formatNumber(scanResult.matches_count)}
                </div>
              </div>
            </div>
            {scanResult.matched.length === 0 ? (
              <EmptyState message="هیچ قاعده‌ای با محتوای ارسالی تطبیق نداشت" />
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="table-base" aria-label="جدول تطبیق‌های YARA">
                  <thead>
                    <tr>
                      <th>شناسه قاعده</th>
                      <th>نام قاعده</th>
                      <th>شدت</th>
                      <th>برچسب‌ها</th>
                      <th>رشته‌های تطبیق‌یافته</th>
                      <th>فراداده</th>
                    </tr>
                  </thead>
                  <tbody>{scanResult.matched.map(renderMatch)}</tbody>
                </table>
              </div>
            )}
          </div>
        ) : null}
      </section>
    </div>
  );
}
