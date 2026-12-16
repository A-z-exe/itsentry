import { useCallback, useEffect, useState } from 'react';
import { RuleForm } from '../components/RuleForm';
import { RuleTransferPanel } from '../components/RuleTransferPanel';
import { SeverityBadge } from '../components/SeverityBadge';
import { EmptyState, ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { SEVERITY_OPTIONS, formatNumber } from '../lib/format';
import { emptyRuleForm, ruleToForm } from '../lib/ruleForm';
import { kindLabel } from '../lib/rules';
import type { RuleDefinition, RuleItem } from '../types';

type EnabledFilter = '' | 'true' | 'false';

export function RulesPage() {
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [enabledFilter, setEnabledFilter] = useState<EnabledFilter>('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [search, setSearch] = useState('');
  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<RuleItem | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await api.listRules({
        enabled: enabledFilter === '' ? undefined : enabledFilter === 'true',
        severity: severityFilter || undefined,
      });
      setRules(response.items);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [enabledFilter, severityFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const query = search.trim().toLowerCase();
  const visibleRules = query
    ? rules.filter((rule) =>
        [rule.id, rule.name, rule.event_type, rule.category].some((value) =>
          value.toLowerCase().includes(query),
        ),
      )
    : rules;

  const closeForm = () => {
    setFormOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const openCreate = () => {
    setEditing(null);
    setFormError(null);
    setFormOpen(true);
  };

  const openEdit = (rule: RuleItem) => {
    setEditing(rule);
    setFormError(null);
    setFormOpen(true);
  };

  const handleSubmit = async (definition: RuleDefinition) => {
    setSaving(true);
    setFormError(null);
    setNotice(null);
    try {
      if (editing) {
        await api.updateRule(editing.id, definition);
        setNotice(`قانون «${definition.id}» به‌روزرسانی شد`);
      } else {
        await api.createRule(definition);
        setNotice(`قانون «${definition.id}» ایجاد شد`);
      }
      closeForm();
      await load();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: RuleItem) => {
    setBusyId(rule.id);
    setActionError(null);
    setNotice(null);
    try {
      const updated = await api.patchRule(rule.id, { enabled: !rule.enabled });
      setRules((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(`قانون «${rule.id}» ${updated.enabled ? 'فعال' : 'غیرفعال'} شد`);
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (rule: RuleItem) => {
    if (!window.confirm(`قانون «${rule.id}» حذف شود؟`)) return;
    setBusyId(rule.id);
    setActionError(null);
    setNotice(null);
    try {
      await api.deleteRule(rule.id);
      setRules((current) => current.filter((item) => item.id !== rule.id));
      setNotice(`قانون «${rule.id}» حذف شد`);
      if (editing?.id === rule.id) closeForm();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleReset = async () => {
    if (!window.confirm('همه قوانین به پیش‌فرض‌های Sentinel بازگردانده شوند؟')) return;
    setActionError(null);
    setNotice(null);
    try {
      await api.resetRules();
      closeForm();
      setNotice('قوانین پیش‌فرض بازگردانی شد');
      await load();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  };

  const handleImported = async (imported: number) => {
    closeForm();
    setNotice(`${formatNumber(imported)} قانون وارد شد`);
    await load();
  };

  return (
    <div>
      <PageHeader
        title="قوانین تشخیص"
        subtitle="موتور قوانین قابل تنظیم Sentinel؛ قوانین هم‌زمان با ذخیره در موتور هشدار بارگذاری می‌شوند"
        actions={
          <>
            <button type="button" className="btn-primary btn-small" onClick={openCreate}>
              قانون جدید
            </button>
            <button
              type="button"
              className="btn-ghost btn-small"
              onClick={() => void handleReset()}
            >
              بازنشانی پیش‌فرض‌ها
            </button>
            <button type="button" className="btn-ghost btn-small" onClick={() => void load()}>
              بروزرسانی
            </button>
          </>
        }
      />

      {formOpen ? (
        <RuleForm
          key={editing?.id ?? '__new__'}
          initial={editing ? ruleToForm(editing) : emptyRuleForm()}
          editing={Boolean(editing)}
          saving={saving}
          serverError={formError}
          onSubmit={(definition) => void handleSubmit(definition)}
          onCancel={closeForm}
        />
      ) : null}

      {notice ? (
        <div
          role="status"
          className="mb-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
        >
          {notice}
        </div>
      ) : null}
      {error ? <ErrorBanner message={error} /> : null}
      {actionError ? <ErrorBanner message={actionError} /> : null}

      <div className="card mb-5 p-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-40">
            <label htmlFor="rules-enabled" className="label">
              وضعیت
            </label>
            <select
              id="rules-enabled"
              className="input"
              value={enabledFilter}
              onChange={(event) => setEnabledFilter(event.target.value as EnabledFilter)}
            >
              <option value="">همه</option>
              <option value="true">فعال</option>
              <option value="false">غیرفعال</option>
            </select>
          </div>
          <div className="w-40">
            <label htmlFor="rules-severity" className="label">
              شدت
            </label>
            <select
              id="rules-severity"
              className="input"
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value)}
            >
              <option value="">همه شدت‌ها</option>
              {SEVERITY_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>
          <div className="min-w-[14rem] flex-1">
            <label htmlFor="rules-search" className="label">
              جستجو
            </label>
            <input
              id="rules-search"
              className="input"
              placeholder="شناسه، نام، نوع رویداد یا دسته‌بندی"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3 text-xs text-slate-400">
          <span>{formatNumber(visibleRules.length)} قانون</span>
        </div>

        {loading ? (
          <LoadingBlock />
        ) : visibleRules.length === 0 ? (
          <EmptyState message="قانونی یافت نشد" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>شناسه</th>
                  <th>نام</th>
                  <th>نوع رویداد</th>
                  <th>دسته‌بندی</th>
                  <th>شدت</th>
                  <th>نوع قانون</th>
                  <th>اولویت</th>
                  <th>وضعیت</th>
                  <th>عملیات</th>
                </tr>
              </thead>
              <tbody>
                {visibleRules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="whitespace-nowrap">
                      <span dir="ltr" className="font-medium text-slate-100">
                        {rule.id}
                      </span>
                      {rule.is_builtin ? (
                        <span className="mr-2 rounded-full bg-slate-700/60 px-2 py-0.5 text-[10px] text-slate-300">
                          پیش‌فرض
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <div className="font-medium text-slate-100">{rule.name}</div>
                      {rule.description ? (
                        <div className="mt-0.5 max-w-xs text-xs text-slate-400">
                          {rule.description}
                        </div>
                      ) : null}
                    </td>
                    <td dir="ltr" className="whitespace-nowrap text-xs text-slate-300">
                      {rule.event_type}
                    </td>
                    <td dir="ltr" className="whitespace-nowrap text-xs text-slate-300">
                      {rule.category}
                    </td>
                    <td>
                      <SeverityBadge severity={rule.severity} />
                    </td>
                    <td className="whitespace-nowrap text-xs text-slate-300">
                      {kindLabel(rule.kind)}
                    </td>
                    <td className="whitespace-nowrap">{formatNumber(rule.priority)}</td>
                    <td className="whitespace-nowrap">
                      <button
                        type="button"
                        className={`btn-small ${
                          rule.enabled
                            ? 'rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/20'
                            : 'btn-ghost'
                        }`}
                        aria-label={`${rule.enabled ? 'غیرفعال‌سازی' : 'فعال‌سازی'} ${rule.id}`}
                        disabled={busyId === rule.id}
                        onClick={() => void handleToggle(rule)}
                      >
                        {rule.enabled ? 'فعال' : 'غیرفعال'}
                      </button>
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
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
                          className="btn-ghost btn-small text-red-300 hover:border-red-500/50 hover:text-red-200"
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
      </div>

      <RuleTransferPanel onImported={handleImported} />
    </div>
  );
}
