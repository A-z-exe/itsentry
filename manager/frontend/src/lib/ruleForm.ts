import type {
  RuleAggregate,
  RuleCondition,
  RuleDefinition,
  RuleItem,
  RuleKind,
  RuleSeverity,
  ThresholdOperator,
} from '../types';
import {
  CATEGORY_PATTERN,
  EVENT_TYPE_PATTERN,
  FIELD_PATTERN,
  RULE_ID_PATTERN,
  asAggregate,
  asConditionOperator,
  asRuleSeverity,
  asThresholdOperator,
  buildCondition,
  formatConditionValue,
  type ConditionDraft,
} from './rules';

export type { ConditionDraft };

export interface RuleFormState {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  event_type: string;
  category: string;
  severity: RuleSeverity;
  kind: RuleKind;
  priority: string;
  cooldown_sec: string;
  conditions: ConditionDraft[];
  aggregate: RuleAggregate;
  field: string;
  group_by: string;
  operator: ThresholdOperator;
  threshold: string;
  threshold_mb: string;
  window_sec: string;
}

export interface DefinitionResult {
  definition?: RuleDefinition;
  error?: string;
}

export function emptyCondition(): ConditionDraft {
  return { field: '', operator: 'equals', value: '', case_sensitive: false };
}

export function emptyRuleForm(): RuleFormState {
  return {
    id: '',
    name: '',
    description: '',
    enabled: true,
    event_type: 'fim.event',
    category: '',
    severity: 'medium',
    kind: 'match',
    priority: '0',
    cooldown_sec: '',
    conditions: [],
    aggregate: 'distinct',
    field: '',
    group_by: '',
    operator: 'gt',
    threshold: '',
    threshold_mb: '',
    window_sec: '5',
  };
}

function text(value: unknown): string {
  return value === null || value === undefined ? '' : String(value);
}

export function conditionToDraft(condition: RuleCondition): ConditionDraft {
  const operator = asConditionOperator(String(condition.operator ?? 'equals'));
  return {
    field: String(condition.field ?? ''),
    operator,
    value: formatConditionValue(operator, condition.value),
    case_sensitive: Boolean(condition.case_sensitive),
  };
}

export function ruleToForm(rule: RuleItem): RuleFormState {
  const def = (rule.definition ?? {}) as Record<string, unknown>;
  const rawConditions = Array.isArray(rule.conditions)
    ? rule.conditions
    : Array.isArray(def.conditions)
      ? (def.conditions as RuleCondition[])
      : [];
  return {
    id: rule.id,
    name: rule.name ?? '',
    description: rule.description ?? '',
    enabled: Boolean(rule.enabled),
    event_type: rule.event_type ?? '',
    category: rule.category ?? '',
    severity: asRuleSeverity(String(rule.severity ?? 'medium')),
    kind: rule.kind === 'threshold' ? 'threshold' : 'match',
    priority: text(rule.priority ?? 0),
    cooldown_sec: text(def.cooldown_sec),
    conditions: rawConditions.map(conditionToDraft),
    aggregate: asAggregate(text(def.aggregate) || 'distinct'),
    field: text(def.field),
    group_by: text(def.group_by),
    operator: asThresholdOperator(text(def.operator) || 'gt'),
    threshold: text(def.threshold),
    threshold_mb: text(def.threshold_mb),
    window_sec: text(def.window_sec),
  };
}

function parsePositive(raw: string): number | null {
  if (raw.trim() === '') return null;
  const value = Number(raw);
  return Number.isFinite(value) && value > 0 ? value : null;
}

function parseBoundedInt(raw: string, min: number, max: number): number | null {
  if (raw.trim() === '') return null;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) return null;
  return value;
}

export function buildDefinition(form: RuleFormState): DefinitionResult {
  const id = form.id.trim();
  if (!RULE_ID_PATTERN.test(id)) {
    return {
      error:
        'شناسه باید با حرف کوچک شروع شود و فقط حروف کوچک، عدد، - و _ داشته باشد (۲ تا ۶۴ نویسه)',
    };
  }
  const name = form.name.trim();
  if (!name) return { error: 'نام قانون را وارد کنید' };
  if (name.length > 120) return { error: 'نام قانون حداکثر ۱۲۰ نویسه است' };
  if (form.description.length > 500) return { error: 'توضیحات حداکثر ۵۰۰ نویسه است' };
  const eventType = form.event_type.trim();
  if (!EVENT_TYPE_PATTERN.test(eventType)) {
    return { error: 'نوع رویداد باید به شکل category.action باشد (مثلاً fim.event)' };
  }
  const category = form.category.trim();
  if (!CATEGORY_PATTERN.test(category)) {
    return {
      error: 'دسته‌بندی باید با حرف بزرگ انگلیسی شروع شود و فقط حروف بزرگ، عدد و _ داشته باشد',
    };
  }
  const priority = parseBoundedInt(form.priority, -1000, 1000);
  if (priority === null) {
    return { error: 'اولویت باید عدد صحیح بین ۱۰۰۰- و ۱۰۰۰ باشد' };
  }
  let cooldown: number | null = null;
  if (form.cooldown_sec.trim() !== '') {
    cooldown = parseBoundedInt(form.cooldown_sec, 0, 86400);
    if (cooldown === null) {
      return { error: 'مهلت تکرار (cooldown) باید عدد صحیح بین ۰ و ۸۶۴۰۰ ثانیه باشد' };
    }
  }
  const conditions: RuleCondition[] = [];
  for (let index = 0; index < form.conditions.length; index += 1) {
    const result = buildCondition(form.conditions[index]);
    if (result.error || !result.condition) {
      return { error: `شرط ${index + 1}: ${result.error ?? 'نامعتبر است'}` };
    }
    conditions.push(result.condition);
  }
  const base: RuleDefinition = {
    id,
    name,
    description: form.description.trim(),
    enabled: form.enabled,
    event_type: eventType,
    category,
    severity: form.severity,
    kind: form.kind,
    priority,
    conditions,
    cooldown_sec: cooldown,
  };
  if (form.kind === 'match') return { definition: base };

  const aggregate = form.aggregate;
  const field = form.field.trim();
  const groupBy = form.group_by.trim();
  if (field && !FIELD_PATTERN.test(field)) return { error: 'نام فیلد تجمیع نامعتبر است' };
  if (groupBy && !FIELD_PATTERN.test(groupBy)) return { error: 'نام فیلد گروه‌بندی نامعتبر است' };
  if ((aggregate === 'distinct' || aggregate === 'sum') && !field) {
    return { error: 'برای این نوع تجمیع، فیلد الزامی است' };
  }
  const windowSec = parseBoundedInt(form.window_sec, 1, 86400);
  if (windowSec === null) {
    return { error: 'پنجره زمانی باید عدد صحیح بین ۱ و ۸۶۴۰۰ ثانیه باشد' };
  }
  const threshold = parsePositive(form.threshold);
  const thresholdMb = parsePositive(form.threshold_mb);
  if (form.threshold.trim() !== '' && threshold === null) {
    return { error: 'آستانه باید عددی بزرگ‌تر از صفر باشد' };
  }
  if (form.threshold_mb.trim() !== '' && thresholdMb === null) {
    return { error: 'آستانه مگابایتی باید عددی بزرگ‌تر از صفر باشد' };
  }
  const thresholdFields: Partial<RuleDefinition> = {
    aggregate,
    field: field || null,
    group_by: groupBy || null,
    operator: form.operator,
    window_sec: windowSec,
  };
  if (aggregate === 'sum') {
    if (threshold === null && thresholdMb === null) {
      return {
        error: 'برای تجمیع sum حداقل یکی از آستانه (بایت) یا آستانه (مگابایت) لازم است',
      };
    }
    if (threshold !== null) thresholdFields.threshold = threshold;
    if (thresholdMb !== null) thresholdFields.threshold_mb = thresholdMb;
  } else {
    if (threshold === null) return { error: 'آستانه باید عددی بزرگ‌تر از صفر باشد' };
    thresholdFields.threshold = threshold;
  }
  return { definition: { ...base, ...thresholdFields } };
}
