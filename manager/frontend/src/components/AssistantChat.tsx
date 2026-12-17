import { useState, type FormEvent } from 'react';
import { api, errorMessage } from '../lib/api';
import { providerLabel } from '../lib/ai';
import type { ChatMessage } from '../types';
import { EMPTY_VALUE } from '../lib/format';
import { EmptyState, ErrorBanner } from './ui';

const MAX_HISTORY = 10;
const MAX_CONTENT = 2000;

interface ChatMeta {
  provider: string;
  model: string;
  used_context: boolean;
}

export function AssistantChat({ enabled }: { enabled: boolean }) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [useContext, setUseContext] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [meta, setMeta] = useState<ChatMeta | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const text = input.trim();
    if (!text || sending || !enabled) return;
    setSending(true);
    setError(null);
    const history = messages.slice(-MAX_HISTORY).map((message) => ({
      role: message.role,
      content: message.content.slice(0, MAX_CONTENT),
    }));
    try {
      const response = await api.chat(text, history, useContext);
      setMessages((current) => [
        ...current,
        { role: 'user', content: text },
        { role: 'assistant', content: response.reply },
      ]);
      setMeta({
        provider: response.provider,
        model: response.model,
        used_context: response.used_context,
      });
      setInput('');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSending(false);
    }
  };

  const handleClear = () => {
    setMessages([]);
    setMeta(null);
    setError(null);
  };

  return (
    <div className="space-y-4">
      {!enabled ? (
        <div
          role="status"
          className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-200"
        >
          دستیار هوش مصنوعی غیرفعال است؛ برای فعال‌سازی، SENTINEL_AI_PROVIDER را روی openai یا
          ollama تنظیم کنید.
        </div>
      ) : null}
      {error ? <ErrorBanner message={error} /> : null}

      <div className="card overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3">
          <h2 className="text-sm font-bold text-white">گفتگو با دستیار امنیتی</h2>
          {messages.length > 0 ? (
            <button type="button" className="btn-ghost btn-small" onClick={handleClear}>
              پاک کردن گفتگو
            </button>
          ) : null}
        </div>

        {messages.length === 0 ? (
          <EmptyState message="سؤالی بپرسید؛ مثلاً: مهم‌ترین هشدارهای باز امروز چیست؟" />
        ) : (
          <ul aria-label="پیام‌های گفتگو" className="max-h-[28rem] space-y-3 overflow-y-auto p-5">
            {messages.map((message, index) => (
              <li
                key={`${message.role}-${index}`}
                data-role={message.role}
                className={`max-w-[85%] rounded-2xl px-4 py-2.5 text-sm leading-6 whitespace-pre-line ${
                  message.role === 'user'
                    ? 'mr-auto bg-blue-600/25 text-blue-50 ring-1 ring-inset ring-blue-500/40'
                    : 'ml-auto bg-slate-800/80 text-slate-100 ring-1 ring-inset ring-slate-700'
                }`}
              >
                <div className="mb-1 text-[11px] font-medium text-slate-400">
                  {message.role === 'user' ? 'شما' : 'دستیار'}
                </div>
                <div>{message.content}</div>
              </li>
            ))}
          </ul>
        )}

        {meta ? (
          <div className="border-t border-slate-800 px-5 py-2 text-[11px] text-slate-400">
            ارائه‌دهنده: {providerLabel(meta.provider)} · مدل: {meta.model || EMPTY_VALUE} · زمینه
            پلتفرم: {meta.used_context ? 'استفاده شد' : 'استفاده نشد'}
          </div>
        ) : null}
      </div>

      <form className="card space-y-3 p-5" onSubmit={(event) => void handleSubmit(event)}>
        <div>
          <label htmlFor="assistant-message" className="label">
            پیام شما
          </label>
          <textarea
            id="assistant-message"
            className="input min-h-[5rem] resize-y"
            rows={3}
            maxLength={4000}
            value={input}
            disabled={!enabled || sending}
            placeholder={
              enabled ? 'سؤال خود را درباره وضعیت امنیت بنویسید…' : 'دستیار هوش مصنوعی غیرفعال است'
            }
            onChange={(event) => setInput(event.target.value)}
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label
            htmlFor="assistant-context"
            className="flex items-center gap-2 text-xs text-slate-300"
          >
            <input
              id="assistant-context"
              type="checkbox"
              className="h-4 w-4 rounded border-slate-600 bg-slate-950 accent-blue-600"
              checked={useContext}
              disabled={!enabled || sending}
              onChange={(event) => setUseContext(event.target.checked)}
            />
            استفاده از زمینه پلتفرم
          </label>
          <button
            type="submit"
            className="btn-primary"
            disabled={!enabled || sending || !input.trim()}
          >
            {sending ? 'در حال ارسال…' : 'ارسال'}
          </button>
        </div>
      </form>
    </div>
  );
}
