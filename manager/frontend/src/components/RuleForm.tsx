import { useState } from 'react';
import type { FormEvent } from 'react';
import { SEVERITY_OPTIONS } from '../lib/format';
import {
  AGGREGATE_OPTIONS,
  CONDITION_OPERATOR_OPTIONS,
  KIND_OPTIONS,
  THRESHOLD_OPERATOR_OPTIONS,
  operatorNeedsValue,
} from '../lib/rules';
import {
  buildDefinition,
  emptyCondition,
  type ConditionDraft,
  type RuleFormState,
} from '../lib/ruleForm';
import type { ConditionOperator, RuleDefinition } from '../types';

export interface RuleFormProps {
  initial: RuleFormState;
  editing: boolean;
  saving: boolean;
  serverError: string | null;
  onSubmit: (definition: RuleDefinition) => void;
  onCancel: () => void;
}

export function RuleForm({
  initial,
  editing,
  saving,
  serverError,
  onSubmit,
  onCancel,
}: RuleFormProps) {
  const [form, setForm] = useState<RuleFormState>(initial);
  const [localError, setLocalError] = useState<string | null>(null);

  const update = <K extends keyof RuleFormState>(key: K, value: RuleFormState[K]) => {
    setForm((current) => ({ ...current, [key]: value }));
  };

  const updateCondition = (index: number, patch: Partial<ConditionDraft>) => {
    setForm((current) => ({
      ...current,
      conditions: current.conditions.map((item, itemIndex) =>
        itemIndex === index ? { ...item, ...patch } : item,
      ),
    }));
  };

  const addCondition = () => {
    setForm((current) => ({ ...current, conditions: [...current.conditions, emptyCondition()] }));
  };

  const removeCondition = (index: number) => {
    setForm((current) => ({
      ...current,
      conditions: current.conditions.filter((_, itemIndex) => itemIndex !== index),
    }));
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const result = buildDefinition(form);
    if (result.error || !result.definition) {
      setLocalError(result.error ?? 'فرم نامعتبر است');
      return;
    }
    setLocalError(null);
    onSubmit(result.definition);
  };

  const errorText = localError ?? serverError;

  return (
    <form
      onSubmit={handleSubmit}
      className="card mb-5 p-5"
      aria-label={editing ? 'ویرایش قانون' : 'ایجاد قانون جدید'}
    >
      <h2 className="mb-4 text-base font-bold text-white">
        {editing ? `ویرایش قانون «${form.id}»` : 'ایجاد قانون جدید'}
      </h2>

      {errorText ? (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-200"
        >
          {errorText}
        </div>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <div>
          <label htmlFor="rule-id" className="label">
            شناسه (id)
          </label>
          <input
            id="rule-id"
            className="input"
            dir="ltr"
            value={form.id}
            disabled={editing}
            placeholder="my-custom-rule"
            onChange={(event) => update('id', event.target.value)}
          />
        </div>
        <div>
          <label htmlFor="rule-name" className="label">
            نام قانون
          </label>
          <input
            id="rule-name"
            className="input"
            value={form.name}
            onChange={(event) => update('name', event.target.value)}
          />
        </div>
        <div>
          <label htmlFor="rule-description" className="label">
            توضیحات
          </label>
          <input
            id="rule-description"
            className="input"
            value={form.description}
            onChange={(event) => update('description', event.target.value)}
          />
        </div>
        <div>
          <label htmlFor="rule-event-type" className="label">
            نوع رویداد
          </label>
          <input
            id="rule-event-type"
            className="input"
            dir="ltr"
            list="rule-event-types"
            value={form.event_type}
            placeholder="fim.event"
            onChange={(event) => update('event_type', event.target.value)}
          />
          <datalist id="rule-event-types">
            <option value="fim.event" />
            <option value="honeypot.touch" />
            <option value="network.connection" />
            <option value="network.sample" />
            <option value="process.suspicious" />
            <option value="policy.violation" />
          </datalist>
        </div>
        <div>
          <label htmlFor="rule-category" className="label">
            دسته‌بندی
          </label>
          <input
            id="rule-category"
            className="input"
            dir="ltr"
            value={form.category}
            placeholder="SENSITIVE_FILE_CHANGE"
            onChange={(event) => update('category', event.target.value.toUpperCase())}
          />
        </div>
        <div>
          <label htmlFor="rule-severity" className="label">
            شدت
          </label>
          <select
            id="rule-severity"
            className="input"
            value={form.severity}
            onChange={(event) =>
              update('severity', event.target.value as RuleFormState['severity'])
            }
          >
            {SEVERITY_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="rule-kind" className="label">
            نوع قانون
          </label>
          <select
            id="rule-kind"
            className="input"
            value={form.kind}
            onChange={(event) => update('kind', event.target.value as RuleFormState['kind'])}
          >
            {KIND_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="rule-priority" className="label">
            اولویت
          </label>
          <input
            id="rule-priority"
            className="input"
            dir="ltr"
            inputMode="numeric"
            value={form.priority}
            onChange={(event) => update('priority', event.target.value)}
          />
        </div>
        <div>
          <label htmlFor="rule-cooldown" className="label">
            مهلت تکرار (ثانیه، اختیاری)
          </label>
          <input
            id="rule-cooldown"
            className="input"
            dir="ltr"
            inputMode="numeric"
            value={form.cooldown_sec}
            placeholder="پیش‌فرض سرور"
            onChange={(event) => update('cooldown_sec', event.target.value)}
          />
        </div>
      </div>

      <label className="mt-4 flex w-fit items-center gap-2 text-sm text-slate-300">
        <input
          type="checkbox"
          checked={form.enabled}
          onChange={(event) => update('enabled', event.target.checked)}
        />
        قانون فعال باشد
      </label>

      {form.kind === 'threshold' ? (
        <fieldset className="mt-5 rounded-xl border border-slate-800 p-4">
          <legend className="px-2 text-sm font-medium text-slate-300">تنظیمات آستانه</legend>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="rule-aggregate" className="label">
                نوع تجمیع
              </label>
              <select
                id="rule-aggregate"
                className="input"
                value={form.aggregate}
                onChange={(event) =>
                  update('aggregate', event.target.value as RuleFormState['aggregate'])
                }
              >
                {AGGREGATE_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="rule-field" className="label">
                فیلد تجمیع
              </label>
              <input
                id="rule-field"
                className="input"
                dir="ltr"
                value={form.field}
                placeholder="port"
                onChange={(event) => update('field', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="rule-group-by" className="label">
                گروه‌بندی بر اساس (اختیاری)
              </label>
              <input
                id="rule-group-by"
                className="input"
                dir="ltr"
                value={form.group_by}
                placeholder="source_ip"
                onChange={(event) => update('group_by', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="rule-threshold-operator" className="label">
                عملگر آستانه
              </label>
              <select
                id="rule-threshold-operator"
                className="input"
                value={form.operator}
                onChange={(event) =>
                  update('operator', event.target.value as RuleFormState['operator'])
                }
              >
                {THRESHOLD_OPERATOR_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="rule-threshold" className="label">
                آستانه
              </label>
              <input
                id="rule-threshold"
                className="input"
                dir="ltr"
                inputMode="decimal"
                value={form.threshold}
                placeholder="10"
                onChange={(event) => update('threshold', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="rule-threshold-mb" className="label">
                آستانه (مگابایت، برای sum)
              </label>
              <input
                id="rule-threshold-mb"
                className="input"
                dir="ltr"
                inputMode="decimal"
                value={form.threshold_mb}
                placeholder="100"
                onChange={(event) => update('threshold_mb', event.target.value)}
              />
            </div>
            <div>
              <label htmlFor="rule-window" className="label">
                پنجره زمانی (ثانیه)
              </label>
              <input
                id="rule-window"
                className="input"
                dir="ltr"
                inputMode="numeric"
                value={form.window_sec}
                onChange={(event) => update('window_sec', event.target.value)}
              />
            </div>
          </div>
        </fieldset>
      ) : null}

      <fieldset className="mt-5 rounded-xl border border-slate-800 p-4">
        <legend className="px-2 text-sm font-medium text-slate-300">
          {form.kind === 'threshold' ? 'شرایط فیلتر (اختیاری)' : 'شرایط تطبیق'}
        </legend>
        {form.conditions.length === 0 ? (
          <p className="mb-3 text-xs text-slate-400">
            {form.kind === 'threshold'
              ? 'بدون شرط فیلتر؛ همه رویدادهای این نوع در پنجره شمرده می‌شوند.'
              : 'هنوز شرطی اضافه نشده است؛ همه رویدادهای این نوع با قانون تطبیق داده می‌شوند.'}
          </p>
        ) : (
          <div className="space-y-3">
            {form.conditions.map((condition, index) => {
              const needsValue = operatorNeedsValue(condition.operator);
              const number = index + 1;
              return (
                <div
                  key={index}
                  className="grid items-end gap-2 sm:grid-cols-[1fr_1fr_1.2fr_auto_auto]"
                >
                  <div>
                    <label htmlFor={`rule-condition-field-${index}`} className="label">
                      فیلد شرط {number}
                    </label>
                    <input
                      id={`rule-condition-field-${index}`}
                      className="input"
                      dir="ltr"
                      value={condition.field}
                      placeholder="sensitive"
                      onChange={(event) => updateCondition(index, { field: event.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor={`rule-condition-operator-${index}`} className="label">
                      عملگر شرط {number}
                    </label>
                    <select
                      id={`rule-condition-operator-${index}`}
                      className="input"
                      value={condition.operator}
                      onChange={(event) =>
                        updateCondition(index, {
                          operator: event.target.value as ConditionOperator,
                        })
                      }
                    >
                      {CONDITION_OPERATOR_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor={`rule-condition-value-${index}`} className="label">
                      مقدار شرط {number}
                    </label>
                    <input
                      id={`rule-condition-value-${index}`}
                      className="input"
                      dir="ltr"
                      value={condition.value}
                      disabled={!needsValue}
                      placeholder={needsValue ? 'true' : '—'}
                      onChange={(event) => updateCondition(index, { value: event.target.value })}
                    />
                  </div>
                  <label className="flex items-center gap-1.5 pb-2 text-xs text-slate-400">
                    <input
                      type="checkbox"
                      aria-label={`حساس به حروف شرط ${number}`}
                      checked={condition.case_sensitive}
                      onChange={(event) =>
                        updateCondition(index, { case_sensitive: event.target.checked })
                      }
                    />
                    حساس به حروف
                  </label>
                  <button
                    type="button"
                    className="btn-ghost btn-small mb-1"
                    aria-label={`حذف شرط ${number}`}
                    onClick={() => removeCondition(index)}
                  >
                    حذف
                  </button>
                </div>
              );
            })}
          </div>
        )}
        <button type="button" className="btn-ghost btn-small mt-3" onClick={addCondition}>
          افزودن شرط
        </button>
      </fieldset>

      <div className="mt-5 flex items-center gap-2">
        <button type="submit" className="btn-primary" disabled={saving}>
          {saving ? 'در حال ذخیره…' : editing ? 'ذخیره تغییرات' : 'ایجاد قانون'}
        </button>
        <button type="button" className="btn-ghost" onClick={onCancel} disabled={saving}>
          انصراف
        </button>
      </div>
    </form>
  );
}
