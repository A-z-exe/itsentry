"""موتور هشدار: هر رویداد را می‌بیند، قوانین را اجرا می‌کند، alert می‌سازد.

قوانین فاز ۰:
- HONEYPOT_TOUCHED / PANEL_ACCESS_ATTEMPT / FIM_VIOLATION / SUSPICIOUS_PROC → alert فوری
- TRAFFIC_SPIKE: مجموع net.sample در پنجره ۶۰ ثانیه (تقریبی با conns+note)
  در فاز ۱ با counter بایت واقعی (ETW) جایگزین می‌شود.
"""

import json
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta

from .db import Session
from .models import Alert, EventRow
from . import audit, ai
from .config import settings

# state: host_id -> deque[(ts, sample)]
_net_windows: dict[str, deque] = defaultdict(lambda: deque(maxlen=120))

# دسته‌های «فوری» — با هر رویداد یک alert
_IMMEDIATE = {
    "honeypot.touch": ("HONEYPOT_TOUCHED", "critical"),
    "policy.violation": ("PANEL_ACCESS_ATTEMPT", "critical"),
    "fim.event": ("FIM_VIOLATION", "high"),
    "behavior.event": ("SUSPICIOUS_PROC", "medium"),
    "yara.match": ("MALWARE", "high"),
}


def _new_alert_id() -> str:
    return f"ALT-{datetime.utcnow():%Y%m%d}-{uuid.uuid4().hex[:6].upper()}"


def evaluate(evt: dict, payload: dict, host_id: str, user: str) -> Alert | None:
    """یک رویداد را می‌سنجد؛ در صورت alert، رکورد + audit + ai_summary + notify."""
    now = datetime.utcnow()

    if evt["type"] == "net.sample":
        _net_windows[host_id].append((now, payload))
        return _check_traffic_window(host_id, user, now)

    if evt["type"] == "heartbeat":
        # پاکسازی پنجره‌های منقضی (هاست آفلاین)
        for h, w in _net_windows.items():
            while w and now - w[0][0] > timedelta(seconds=90):
                w.popleft()
        return None

    rule = _IMMEDIATE.get(evt["type"])
    if rule is None:
        if evt["type"] == "honeypot.plant":
            from .models import Canary
            with Session() as s:
                s.merge(Canary(token=payload.get("canary", ""), path=payload.get("path", ""), host_id=host_id))
                s.commit()
            audit.record("canary.planted", {"host_id": host_id, "canary": payload.get("canary")})
            return None
        return None

    category, severity = rule
    return _create_alert(category, severity, host_id, user, payload)


def _check_traffic_window(host_id: str, user: str, now: datetime) -> Alert | None:
    w = _net_windows[host_id]
    recent = [p for ts, p in w if now - ts <= timedelta(seconds=60)]
    if not recent:
        return None
    conns = sum(p.get("total_conns", 0) for p in recent)
    # TODO فاز ۱: جایگزینی با مجموع بایت (ETW throughput) — فعلی: شاخص تعداد اتصال
    threshold = settings.traffic_spike_mb_min * 4  # تخمینی معادل
    if conns < threshold:
        return None
    top = max(recent[-1].get("top", []), key=lambda x: x.get("conns", 0), default={})
    return _create_alert(
        "TRAFFIC_SPIKE", "warning", host_id, user,
        {"window_sec": 60, "total_conns": conns, "top_process": top},
    )


def _create_alert(category: str, severity: str, host_id: str, user: str, detail: dict) -> Alert:
    alert_id = _new_alert_id()
    detail_str = json.dumps(detail, ensure_ascii=False)
    ai_summary = ai.summarize_alert(
        {
            "id": alert_id,
            "severity": severity,
            "category": category,
            "host_id": host_id,
            "user": user,
            "detail": detail,
        }
    )
    with Session() as s:
        a = Alert(
            id=alert_id,
            severity=severity,
            category=category,
            host_id=host_id,
            user=user,
            detail=detail_str,
            ai_summary=ai_summary,
        )
        s.add(a)
        s.commit()
        s.add(EventRow(host_id=host_id, type="alert.created", payload=detail_str))
        s.commit()

    audit.record(
        "alert.created",
        {"alert_id": alert_id, "category": category, "host_id": host_id, "severity": severity},
    )
    _notify(alert_id, category, severity, host_id, user, detail, ai_summary)
    return Alert(
        id=alert_id, severity=severity, category=category,
        host_id=host_id, user=user, detail=detail_str, ai_summary=ai_summary,
    )


def _notify(alert_id: str, category: str, severity: str, host_id: str,
            user: str, detail: dict, ai_summary: str) -> None:
    """فاز ۰: log؛ اتصال واقعی به aiogram queue در main.py (نسخه تک‌پروسه)."""
    print(f"[ALERT {severity.upper()}] {alert_id} {category} host={host_id} user={user}")
    print(f"  {ai_summary}")
