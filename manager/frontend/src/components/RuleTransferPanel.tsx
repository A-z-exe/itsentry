import { useState } from 'react';
import { api, errorMessage, type RuleDocumentFormat } from '../lib/api';
import { formatNumber } from '../lib/format';
import { ErrorBanner } from './ui';

export interface RuleTransferPanelProps {
  onImported: (imported: number) => void | Promise<void>;
}

export function RuleTransferPanel({ onImported }: RuleTransferPanelProps) {
  const [exportFormat, setExportFormat] = useState<'yaml' | 'json'>('yaml');
  const [exportContent, setExportContent] = useState('');
  const [importContent, setImportContent] = useState('');
  const [importFormat, setImportFormat] = useState<RuleDocumentFormat>('auto');
  const [importReplace, setImportReplace] = useState(false);
  const [importing, setImporting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleExport = async () => {
    setError(null);
    setNotice(null);
    setExporting(true);
    try {
      const response = await api.exportRules(exportFormat);
      setExportContent(response.content);
      setNotice(`خروجی ${exportFormat} آماده شد`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const handleCopy = async () => {
    setError(null);
    try {
      if (!navigator.clipboard) throw new Error('کلیپ‌بورد در دسترس نیست');
      await navigator.clipboard.writeText(exportContent);
      setNotice('خروجی در کلیپ‌بورد کپی شد');
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const handleImport = async () => {
    setError(null);
    setNotice(null);
    if (!importContent.trim()) {
      setError('محتوای قوانین را وارد کنید');
      return;
    }
    setImporting(true);
    try {
      const response = await api.importRules(importContent, importFormat, importReplace);
      setNotice(`${formatNumber(response.imported)} قانون وارد شد`);
      await onImported(response.imported);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="card mt-5 p-5">
      <h2 className="mb-4 text-base font-bold text-white">ورود و خروجی قوانین (YAML / JSON)</h2>
      {error ? <ErrorBanner message={error} /> : null}
      {notice ? (
        <div
          role="status"
          className="mb-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
        >
          {notice}
        </div>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-2">
        <section aria-label="خروجی قوانین">
          <div className="mb-3 flex flex-wrap items-end gap-2">
            <div className="w-36">
              <label htmlFor="rules-export-format" className="label">
                قالب خروجی
              </label>
              <select
                id="rules-export-format"
                className="input"
                value={exportFormat}
                onChange={(event) => setExportFormat(event.target.value as 'yaml' | 'json')}
              >
                <option value="yaml">YAML</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <button
              type="button"
              className="btn-ghost btn-small mb-1"
              disabled={exporting}
              onClick={() => void handleExport()}
            >
              {exporting ? 'در حال تهیه…' : 'دریافت خروجی'}
            </button>
          </div>
          <label htmlFor="rules-export-content" className="label">
            محتوای خروجی
          </label>
          <textarea
            id="rules-export-content"
            className="input min-h-[10rem] font-mono text-xs"
            dir="ltr"
            rows={8}
            readOnly
            value={exportContent}
          />
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={!exportContent}
              onClick={() => void handleCopy()}
            >
              کپی خروجی
            </button>
            <button
              type="button"
              className="btn-ghost btn-small"
              disabled={!exportContent}
              onClick={() => {
                setImportContent(exportContent);
                setNotice('محتوا به بخش ورود قوانین منتقل شد');
              }}
            >
              انتقال به بخش ورود
            </button>
          </div>
        </section>

        <section aria-label="ورود قوانین">
          <div className="mb-3 flex flex-wrap items-end gap-3">
            <div className="w-36">
              <label htmlFor="rules-import-format" className="label">
                قالب ورودی
              </label>
              <select
                id="rules-import-format"
                className="input"
                value={importFormat}
                onChange={(event) => setImportFormat(event.target.value as RuleDocumentFormat)}
              >
                <option value="auto">تشخیص خودکار</option>
                <option value="yaml">YAML</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <label className="mb-2 flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={importReplace}
                onChange={(event) => setImportReplace(event.target.checked)}
              />
              جایگزینی کامل قوانین موجود
            </label>
          </div>
          <label htmlFor="rules-import-content" className="label">
            محتوای ورود قوانین
          </label>
          <textarea
            id="rules-import-content"
            className="input min-h-[10rem] font-mono text-xs"
            dir="ltr"
            rows={8}
            value={importContent}
            placeholder="rules:&#10;  - id: my-rule&#10;    ..."
            onChange={(event) => setImportContent(event.target.value)}
          />
          <div className="mt-2">
            <button
              type="button"
              className="btn-primary btn-small"
              disabled={importing}
              onClick={() => void handleImport()}
            >
              {importing ? 'در حال ورود…' : 'ورود قوانین'}
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
