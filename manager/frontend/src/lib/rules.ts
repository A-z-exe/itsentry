import type {
  ConditionOperator,
  RuleAggregate,
  RuleCondition,
  RuleKind,
  RuleSeverity,
  ThresholdOperator,
} from '../types';

export const RULE_ID_PATTERN = /^[a-z][a-z0-9_-]{1,63}$/;
export const CATEGORY_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
export const EVENT_TYPE_PATTERN = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]+)+$/;
export const FIELD_PATTERN = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

export interface Option<T extends string> {
  value: T;
  label: string;
}

export const KIND_OPTIONS: Array<Option<RuleKind>> = [
  { value: 'match', label: 'تطبیق شرط' },
  { value: 'threshold', label: 'آستانه پنجره‌ای' },
];

export const RULE_SEVERITIES: RuleSeverity[] = ['critical', 'high', 'medium', 'low', 'warning'];

export const CONDITION_OPERATOR_OPTIONS: Array<Option<ConditionOperator>> = [
  { value: 'equals', label: 'برابر با' },
  { value: 'not_equals', label: 'نابرابر با' },
  { value: 'contains', label: 'شامل' },
  { value: 'not_contains', label: 'شامل نباشد' },
  { value: 'startswith', label: 'شروع شود با' },
  { value: 'endswith', label: 'پایان یابد با' },
  { value: 'regex', label: 'عبارت منظم (regex)' },
  { value: 'in', label: 'عضو لیست' },
  { value: 'not_in', label: 'عضو لیست نباشد' },
  { value: 'gt', label: 'بزرگ‌تر از' },
  { value: 'gte', label: 'بزرگ‌تر یا مساوی' },
  { value: 'lt', label: 'کوچک‌تر از' },
  { value: 'lte', label: 'کوچک‌تر یا مساوی' },
  { value: 'exists', label: 'وجود دارد' },
  { value: 'not_exists', label: 'وجود ندارد' },
];

export const THRESHOLD_OPERATOR_OPTIONS: Array<Option<ThresholdOperator>> = [
  { value: 'gt', label: 'بزرگ‌تر از (>)' },
  { value: 'gte', label: 'بزرگ‌تر یا مساوی (>=)' },
  { value: 'lt', label: 'کوچک‌تر از (<)' },
  { value: 'lte', label: 'کوچک‌تر یا مساوی (<=)' },
];

export const AGGREGATE_OPTIONS: Array<Option<RuleAggregate>> = [
  { value: 'distinct', label: 'تعداد مقادیر متمایز' },
  { value: 'count', label: 'تعداد رویدادها' },
  { value: 'sum', label: 'جمع مقادیر' },
];

export function asRuleSeverity(value: string): RuleSeverity {
  return RULE_SEVERITIES.includes(value as RuleSeverity) ? (value as RuleSeverity) : 'medium';
}

export function asConditionOperator(value: string): ConditionOperator {
  return CONDITION_OPERATOR_OPTIONS.some((option) => option.value === value)
    ? (value as ConditionOperator)
    : 'equals';
}

export function asThresholdOperator(value: string): ThresholdOperator {
  return THRESHOLD_OPERATOR_OPTIONS.some((option) => option.value === value)
    ? (value as ThresholdOperator)
    : 'gt';
}

export function asAggregate(value: string): RuleAggregate {
  return AGGREGATE_OPTIONS.some((option) => option.value === value)
    ? (value as RuleAggregate)
    : 'distinct';
}

export function kindLabel(kind: string): string {
  return KIND_OPTIONS.find((option) => option.value === kind)?.label ?? kind;
}

export function operatorLabel(operator: ConditionOperator): string {
  return CONDITION_OPERATOR_OPTIONS.find((option) => option.value === operator)?.label ?? operator;
}

export function aggregateLabel(aggregate: string): string {
  return AGGREGATE_OPTIONS.find((option) => option.value === aggregate)?.label ?? aggregate;
}

export function operatorNeedsValue(operator: ConditionOperator): boolean {
  return operator !== 'exists' && operator !== 'not_exists';
}

export function operatorIsList(operator: ConditionOperator): boolean {
  return operator === 'in' || operator === 'not_in';
}

export function operatorIsNumeric(operator: ConditionOperator): boolean {
  return operator === 'gt' || operator === 'gte' || operator === 'lt' || operator === 'lte';
}

export function parseScalar(raw: string): string | number | boolean {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower === 'true') return true;
  if (lower === 'false') return false;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  return trimmed;
}

export function formatConditionValue(operator: ConditionOperator, value: unknown): string {
  if (!operatorNeedsValue(operator)) return '';
  if (Array.isArray(value)) {
    return value
      .map((item) => (item === null || item === undefined ? '' : String(item)))
      .join(', ');
  }
  if (value === null || value === undefined) return '';
  return String(value);
}

export interface ConditionDraft {
  field: string;
  operator: ConditionOperator;
  value: string;
  case_sensitive: boolean;
}

export interface ConditionResult {
  condition?: RuleCondition;
  error?: string;
}

export function buildCondition(input: ConditionDraft): ConditionResult {
  const field = input.field.trim();
  if (!FIELD_PATTERN.test(field)) {
    return { error: 'نام فیلد نامعتبر است (حروف انگلیسی، عدد، _، . و -)' };
  }
  const operator = input.operator;
  if (!operatorNeedsValue(operator)) {
    return { condition: { field, operator, case_sensitive: input.case_sensitive } };
  }
  const raw = input.value;
  const label = operatorLabel(operator);
  if (operatorIsNumeric(operator)) {
    const numeric = Number(raw.trim());
    if (raw.trim() === '' || !Number.isFinite(numeric)) {
      return { error: `عملگر «${label}» به مقدار عددی نیاز دارد` };
    }
    return {
      condition: { field, operator, value: numeric, case_sensitive: input.case_sensitive },
    };
  }
  if (operatorIsList(operator)) {
    const items = raw
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
    if (items.length === 0) {
      return { error: 'حداقل یک مقدار وارد کنید (مقادیر را با ویرگول جدا کنید)' };
    }
    return {
      condition: {
        field,
        operator,
        value: items.map(parseScalar),
        case_sensitive: input.case_sensitive,
      },
    };
  }
  if (operator === 'regex') {
    if (!raw) return { error: 'الگوی regex را وارد کنید' };
    if (raw.length > 256) return { error: 'الگوی regex حداکثر ۲۵۶ نویسه است' };
    try {
      new RegExp(raw);
    } catch {
      return { error: 'الگوی regex نامعتبر است' };
    }
    return {
      condition: { field, operator, value: raw, case_sensitive: input.case_sensitive },
    };
  }
  if (!raw.trim()) return { error: 'مقدار شرط را وارد کنید' };
  const value = operator === 'equals' || operator === 'not_equals' ? parseScalar(raw) : raw;
  return {
    condition: { field, operator, value, case_sensitive: input.case_sensitive },
  };
}
