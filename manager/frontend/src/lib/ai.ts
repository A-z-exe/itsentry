const PROVIDER_LABELS: Record<string, string> = {
  openai: 'OpenAI',
  ollama: 'Ollama',
  disabled: 'غیرفعال',
  fallback: 'حالت پشتیبان (بدون مدل زبانی)',
  cached: 'خلاصه ذخیره‌شده',
};

export function providerLabel(provider: string): string {
  return PROVIDER_LABELS[provider] ?? provider;
}

const ANOMALY_METHOD_LABELS: Record<string, string> = {
  zscore: 'Z-score',
  isolation_forest: 'Isolation Forest',
  hybrid: 'ترکیبی (Z-score + Isolation Forest)',
};

export function anomalyMethodLabel(method: string): string {
  return ANOMALY_METHOD_LABELS[method] ?? method;
}

export function formatScore(score: number): string {
  if (!Number.isFinite(score)) return '—';
  return score.toFixed(2);
}
