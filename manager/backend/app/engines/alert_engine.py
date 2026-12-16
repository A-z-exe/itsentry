"""Phase 1 alert engine: immediate rules + sliding-window traffic spike.

The engine is deliberately free of database and network access: it takes an
event, returns an :class:`AlertDraft` or ``None``, and persists nothing. This
keeps it trivially unit-testable. In Phase 2 these hardcoded rules move into a
configurable YAML/JSON rule engine (``rule_engine.py``) with CRUD APIs.
"""

import bisect
import json
import logging
import secrets
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.core.utils import utcnow

logger = logging.getLogger(__name__)

# Event type -> (alert category, severity)
IMMEDIATE_RULES: dict[str, tuple[str, str]] = {
    "process.suspicious": ("SUSPICIOUS_PROC", "medium"),
    "fim.event": ("FIM_VIOLATION", "high"),
    "honeypot.touch": ("HONEYPOT_TOUCHED", "critical"),
    "policy.violation": ("PANEL_ACCESS_ATTEMPT", "critical"),
}

SEVERITY_ORDER = ("critical", "high", "medium", "warning")

MAX_DETAIL_FIELD_CHARS = 1000


@dataclass(frozen=True)
class AlertDraft:
    """A not-yet-persisted alert produced by the engine."""

    id: str
    ts: datetime
    severity: str
    category: str
    host_id: str
    user: str | None
    detail: dict[str, Any] = field(default_factory=dict)


def make_alert_id(ts: datetime) -> str:
    """Return an alert identifier like ``ALT-20261216-A1B2C3``."""
    return f"ALT-{ts:%Y%m%d}-{secrets.token_hex(3).upper()}"


def _sanitize_detail(payload: dict[str, Any]) -> dict[str, Any]:
    """Copy a payload, truncating oversized string values."""
    clean: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(value, str) and len(value) > MAX_DETAIL_FIELD_CHARS:
            clean[key] = value[:MAX_DETAIL_FIELD_CHARS] + "…"
        elif isinstance(value, (dict, list)):
            encoded = json.dumps(value, ensure_ascii=False, default=str)
            if len(encoded) > MAX_DETAIL_FIELD_CHARS:
                clean[key] = encoded[:MAX_DETAIL_FIELD_CHARS] + "…"
            else:
                clean[key] = value
        else:
            clean[key] = value
    return clean


class AlertEngine:
    """Evaluates events and emits alert drafts with per-(host, category) cooldown."""

    def __init__(
        self,
        *,
        traffic_spike_mb_min: float = 100.0,
        traffic_window_sec: int = 60,
        cooldown_sec: int = 60,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.traffic_spike_mb_min = float(traffic_spike_mb_min)
        self.traffic_window_sec = int(traffic_window_sec)
        self.cooldown_sec = int(cooldown_sec)
        self._clock = clock
        self._traffic: dict[str, deque[tuple[datetime, float]]] = defaultdict(deque)
        self._cooldowns: dict[tuple[str, str], datetime] = {}

    def reset(self) -> None:
        """Clear in-memory windows and cooldown state (used by tests)."""
        self._traffic.clear()
        self._cooldowns.clear()

    # ------------------------------------------------------------------ cooldown
    def _in_cooldown(self, host_id: str, category: str, ts: datetime) -> bool:
        last = self._cooldowns.get((host_id, category))
        if last is None:
            return False
        elapsed = (ts - last).total_seconds()
        # Negative elapsed (out-of-order timestamps) must not lock alerts forever.
        return 0 <= elapsed < self.cooldown_sec

    def _mark(self, host_id: str, category: str, ts: datetime) -> None:
        self._cooldowns[(host_id, category)] = ts

    # ------------------------------------------------------------------ evaluation
    def evaluate(
        self,
        *,
        host_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        user: str | None = None,
        ts: datetime | None = None,
    ) -> AlertDraft | None:
        """Evaluate one event and return an alert draft if a rule matches."""
        data = payload or {}
        now = ts or self._clock()
        user = user or _extract_user(data)

        if event_type == "network.sample":
            return self._evaluate_traffic(host_id, data, user, now)

        rule = IMMEDIATE_RULES.get(event_type)
        if rule is None:
            return None
        category, severity = rule
        if self._in_cooldown(host_id, category, now):
            return None
        self._mark(host_id, category, now)
        return AlertDraft(
            id=make_alert_id(now),
            ts=now,
            severity=severity,
            category=category,
            host_id=host_id,
            user=user,
            detail=_sanitize_detail(data),
        )

    def _evaluate_traffic(
        self, host_id: str, payload: dict[str, Any], user: str | None, ts: datetime
    ) -> AlertDraft | None:
        sent = payload.get("bytes_sent_delta", 0)
        try:
            sent_bytes = max(0.0, float(sent))
        except (TypeError, ValueError):
            sent_bytes = 0.0

        window = self._traffic[host_id]
        if window and ts < window[-1][0]:
            # Out-of-order sample: keep the window sorted by timestamp so a
            # late-arriving event never re-triggers on unrelated traffic.
            entries = list(window)
            position = bisect.bisect_right([t for t, _ in entries], ts)
            entries.insert(position, (ts, sent_bytes))
            window.clear()
            window.extend(entries)
        else:
            window.append((ts, sent_bytes))
        cutoff = ts.timestamp() - self.traffic_window_sec
        while window and window[0][0].timestamp() < cutoff:
            window.popleft()

        relevant = [value for sample_ts, value in window if sample_ts <= ts]
        total_bytes = sum(relevant)
        threshold_bytes = self.traffic_spike_mb_min * 1024 * 1024
        if total_bytes < threshold_bytes or threshold_bytes <= 0:
            return None

        category = "TRAFFIC_SPIKE"
        if self._in_cooldown(host_id, category, ts):
            return None
        self._mark(host_id, category, ts)
        return AlertDraft(
            id=make_alert_id(ts),
            ts=ts,
            severity="warning",
            category=category,
            host_id=host_id,
            user=user,
            detail={
                "window_sec": self.traffic_window_sec,
                "total_bytes": int(total_bytes),
                "threshold_mb": self.traffic_spike_mb_min,
                "samples": len(relevant),
            },
        )


def _extract_user(payload: dict[str, Any]) -> str | None:
    value = payload.get("username") or payload.get("user")
    if isinstance(value, str) and value.strip():
        return value.strip()[:128]
    return None


def build_engine_from_settings(settings: Any) -> AlertEngine:
    """Create an :class:`AlertEngine` configured from application settings."""
    return AlertEngine(
        traffic_spike_mb_min=settings.traffic_spike_mb_min,
        traffic_window_sec=settings.traffic_window_sec,
        cooldown_sec=settings.alert_cooldown_sec,
    )
