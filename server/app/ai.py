"""دستیار هوشمند: خلاصه‌سازی alert با Ollama (افلاین، فارسی).

داده حساس شبکه را ترک نمی‌کند — فقط به سرور Ollama داخلی استعلام می‌رود.
اگر Ollama در دسترس نبود، خلاصه‌ی قالبی (فولبک) تولید می‌شود تا pipeline قطع نشود.
"""

import json

import httpx

from .config import settings

SYSTEM_PROMPT = """تو تحلیلگر یک مرکز SOC هستی. Alert زیر را بخوان و به فارسی، حداکثر ۳ خط:
۱) چه اتفاقی افتاده و کدام سیستم
۲) نوع خطر و شدت آن
۳) یک توصیه‌ی فوری عملیاتی
اگر alert بی‌خطر یا تکراری به نظر می‌رسد صریحاً بنویس «نیاز به اقدام فوری ندارد»."""


def _fallback(alert: dict) -> str:
    d = alert.get("detail") or {}
    return (
        f"[فولبک] Alert {alert['category']} با شدت {alert['severity']} روی {alert['host_id']} "
        f"(کاربر: {alert.get('user','?')}). جزئیات: {json.dumps(d, ensure_ascii=False)[:300]}"
    )


def summarize_alert(alert: dict) -> str:
    try:
        resp = httpx.post(
            f"{settings.ollama_url}/api/generate",
            json={
                "model": settings.ollama_model,
                "system": SYSTEM_PROMPT,
                "prompt": json.dumps(alert, ensure_ascii=False),
                "stream": False,
            },
            timeout=60,
        )
        resp.raise_for_status()
        text = resp.json().get("response", "").strip()
        return text or _fallback(alert)
    except Exception as e:  # Ollama خراب است — فولبک، تا alert گم نشود
        print(f"[AI] Ollama unavailable ({e}) — using fallback")
        return _fallback(alert)


def natural_query(question: str) -> str:
    """فاز ۴: پرس‌وجوی طبیعی فارسی → SQL. اسکلت (بازگشتی)."""
    raise NotImplementedError("فاز ۴: ترجمه پرس‌وجو به SQL")
