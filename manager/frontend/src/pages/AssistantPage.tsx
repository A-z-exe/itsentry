import { useCallback, useEffect, useState } from 'react';
import { AnomalyPanel } from '../components/AnomalyPanel';
import { AssistantChat } from '../components/AssistantChat';
import { DailyReportPanel } from '../components/DailyReportPanel';
import { ErrorBanner, LoadingBlock, PageHeader } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { anomalyMethodLabel, providerLabel } from '../lib/ai';
import { EMPTY_VALUE, formatNumber } from '../lib/format';
import type { AIStatus } from '../types';

type AssistantTab = 'chat' | 'report' | 'anomalies';

const TABS: Array<{ id: AssistantTab; label: string }> = [
  { id: 'chat', label: 'گفتگو با دستیار' },
  { id: 'report', label: 'گزارش روزانه' },
  { id: 'anomalies', label: 'ناهنجاری‌های ترافیک' },
];

export function AssistantPage() {
  const [status, setStatus] = useState<AIStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<AssistantTab>('chat');

  const loadStatus = useCallback(async () => {
    setStatusLoading(true);
    setStatusError(null);
    try {
      setStatus(await api.aiStatus());
    } catch (err) {
      setStatusError(errorMessage(err));
    } finally {
      setStatusLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  return (
    <div>
      <PageHeader
        title="دستیار هوش مصنوعی"
        subtitle="خلاصه‌سازی هوشمند هشدارها، گزارش روزانه، گفتگو و تشخیص ناهنجاری ترافیک"
      />

      {statusError ? <ErrorBanner message={statusError} /> : null}
      {statusError && !status ? (
        <button
          type="button"
          className="btn-ghost btn-small mb-4"
          disabled={statusLoading}
          onClick={() => void loadStatus()}
        >
          تلاش مجدد
        </button>
      ) : null}

      {statusLoading && !status ? (
        <LoadingBlock />
      ) : status ? (
        <>
          <div className="card mb-5 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-slate-300">
                <span>
                  ارائه‌دهنده:{' '}
                  <strong className={status.enabled ? 'text-emerald-300' : 'text-amber-300'}>
                    {providerLabel(status.provider)}
                  </strong>
                </span>
                <span>
                  وضعیت:{' '}
                  <strong className={status.enabled ? 'text-emerald-300' : 'text-amber-300'}>
                    {status.enabled ? 'فعال' : 'غیرفعال'}
                  </strong>
                </span>
                <span>
                  مدل: <span dir="ltr">{status.model || EMPTY_VALUE}</span>
                </span>
                <span>
                  تشخیص ناهنجاری:{' '}
                  {status.anomaly.enabled ? anomalyMethodLabel(status.anomaly.method) : 'غیرفعال'}
                </span>
                <span>
                  گزارش روزانه:{' '}
                  {status.daily_report.enabled
                    ? `فعال (ساعت ${formatNumber(status.daily_report.hour_utc)} UTC)`
                    : 'غیرفعال'}
                </span>
                {status.api_key_configured ? <span>کلید API: تنظیم‌شده</span> : null}
              </div>
              <button
                type="button"
                className="btn-ghost btn-small"
                disabled={statusLoading}
                onClick={() => void loadStatus()}
              >
                {statusLoading ? 'در حال بروزرسانی…' : 'بروزرسانی وضعیت'}
              </button>
            </div>
          </div>

          <div
            role="tablist"
            aria-label="بخش‌های دستیار هوش مصنوعی"
            className="mb-5 flex flex-wrap gap-2"
          >
            {TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`assistant-tab-${tab.id}`}
                aria-selected={activeTab === tab.id}
                aria-controls={`assistant-panel-${tab.id}`}
                className={activeTab === tab.id ? 'btn-primary btn-small' : 'btn-ghost btn-small'}
                onClick={() => setActiveTab(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div
            role="tabpanel"
            id={`assistant-panel-${activeTab}`}
            aria-labelledby={`assistant-tab-${activeTab}`}
          >
            {activeTab === 'chat' ? <AssistantChat enabled={status.enabled} /> : null}
            {activeTab === 'report' ? <DailyReportPanel /> : null}
            {activeTab === 'anomalies' ? <AnomalyPanel /> : null}
          </div>
        </>
      ) : null}
    </div>
  );
}
