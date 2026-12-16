import { describe, expect, it } from 'vitest';
import { buildCondition, formatConditionValue, kindLabel, parseScalar } from './rules';
import { buildDefinition, emptyCondition, emptyRuleForm, ruleToForm } from './ruleForm';
import { sampleRule, sampleThresholdRule } from '../test/helpers';

describe('rule helpers', () => {
  it('parses scalars and formats condition values', () => {
    expect(parseScalar(' true ')).toBe(true);
    expect(parseScalar('FALSE')).toBe(false);
    expect(parseScalar('-12.5')).toBe(-12.5);
    expect(parseScalar('abc')).toBe('abc');
    expect(formatConditionValue('exists', 'x')).toBe('');
    expect(formatConditionValue('in', ['a', 2, null])).toBe('a, 2, ');
    expect(formatConditionValue('equals', null)).toBe('');
    expect(kindLabel('threshold')).toBe('آستانه پنجره‌ای');
    expect(kindLabel('weird')).toBe('weird');
  });

  it('builds conditions for every operator group', () => {
    expect(
      buildCondition({ ...emptyCondition(), field: '', operator: 'equals', value: 'x' }),
    ).toEqual({
      error: 'نام فیلد نامعتبر است (حروف انگلیسی، عدد، _، . و -)',
    });
    expect(
      buildCondition({ field: 'sensitive', operator: 'exists', value: '', case_sensitive: false }),
    ).toEqual({
      condition: { field: 'sensitive', operator: 'exists', case_sensitive: false },
    });
    expect(
      buildCondition({ field: 'pid', operator: 'gt', value: 'abc', case_sensitive: false }),
    ).toEqual({ error: 'عملگر «بزرگ‌تر از» به مقدار عددی نیاز دارد' });
    expect(
      buildCondition({ field: 'pid', operator: 'gte', value: '10', case_sensitive: false })
        .condition?.value,
    ).toBe(10);
    expect(
      buildCondition({ field: 'port', operator: 'in', value: ' , ', case_sensitive: false }),
    ).toEqual({ error: 'حداقل یک مقدار وارد کنید (مقادیر را با ویرگول جدا کنید)' });
    expect(
      buildCondition({
        field: 'port',
        operator: 'not_in',
        value: '22, 3389',
        case_sensitive: false,
      }).condition?.value,
    ).toEqual([22, 3389]);
    expect(
      buildCondition({ field: 'name', operator: 'regex', value: '[', case_sensitive: false }),
    ).toEqual({ error: 'الگوی regex نامعتبر است' });
    expect(
      buildCondition({ field: 'name', operator: 'contains', value: '  ', case_sensitive: false }),
    ).toEqual({ error: 'مقدار شرط را وارد کنید' });
    expect(
      buildCondition({ field: 'name', operator: 'contains', value: ' evil ', case_sensitive: true })
        .condition,
    ).toEqual({ field: 'name', operator: 'contains', value: ' evil ', case_sensitive: true });
  });

  it('validates the base form fields', () => {
    const base = { ...emptyRuleForm(), id: 'my-rule', name: 'نام', category: 'MY_CAT' };
    expect(buildDefinition(base).definition?.kind).toBe('match');
    expect(buildDefinition({ ...base, id: 'Bad' }).error).toContain('شناسه');
    expect(buildDefinition({ ...base, name: ' ' }).error).toBe('نام قانون را وارد کنید');
    expect(buildDefinition({ ...base, event_type: 'fim' }).error).toContain('نوع رویداد');
    expect(buildDefinition({ ...base, category: 'bad' }).error).toContain('دسته‌بندی');
    expect(buildDefinition({ ...base, priority: 'abc' }).error).toContain('اولویت');
    expect(buildDefinition({ ...base, cooldown_sec: '-1' }).error).toContain('مهلت تکرار');
    expect(
      buildDefinition({
        ...base,
        conditions: [{ field: '', operator: 'equals', value: 'x', case_sensitive: false }],
      }).error,
    ).toContain('شرط 1');
  });

  it('validates threshold settings', () => {
    const threshold = {
      ...emptyRuleForm(),
      id: 'my-threshold',
      name: 'آستانه',
      category: 'MY_CAT',
      kind: 'threshold' as const,
      aggregate: 'distinct' as const,
      field: 'port',
      group_by: 'source_ip',
      threshold: '10',
      window_sec: '5',
    };
    const ok = buildDefinition(threshold);
    expect(ok.definition).toMatchObject({
      kind: 'threshold',
      aggregate: 'distinct',
      field: 'port',
      group_by: 'source_ip',
      operator: 'gt',
      threshold: 10,
      window_sec: 5,
    });
    expect(buildDefinition({ ...threshold, field: '' }).error).toContain('فیلد الزامی');
    expect(buildDefinition({ ...threshold, field: 'bad field' }).error).toContain('فیلد تجمیع');
    expect(buildDefinition({ ...threshold, group_by: 'bad field' }).error).toContain('گروه‌بندی');
    expect(buildDefinition({ ...threshold, window_sec: '0' }).error).toContain('پنجره زمانی');
    expect(buildDefinition({ ...threshold, threshold: '' }).error).toContain('آستانه');
    expect(buildDefinition({ ...threshold, aggregate: 'sum', threshold: '' }).error).toContain(
      'sum',
    );
    expect(
      buildDefinition({ ...threshold, aggregate: 'sum', threshold: '', threshold_mb: '100' })
        .definition,
    ).toMatchObject({ aggregate: 'sum', threshold_mb: 100 });
    expect(
      buildDefinition({ ...threshold, aggregate: 'count', field: '' }).definition,
    ).toMatchObject({ aggregate: 'count', field: null });
  });

  it('maps stored rules back into editable form state', () => {
    const form = ruleToForm(sampleThresholdRule);
    expect(form).toMatchObject({
      id: 'port-scan',
      kind: 'threshold',
      aggregate: 'distinct',
      field: 'port',
      group_by: 'source_ip',
      operator: 'gt',
      threshold: '10',
      window_sec: '5',
      enabled: true,
    });
    expect(ruleToForm(sampleRule).conditions).toEqual([
      { field: 'sensitive', operator: 'equals', value: 'true', case_sensitive: false },
    ]);
  });
});
