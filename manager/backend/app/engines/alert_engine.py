"""Alert engine: evaluates events through the configurable rule engine.

The engine is deliberately free of database and network access: it takes an
event, returns an :class:`AlertDraft` or ``None``, and persists nothing. Rules
are supplied by :class:`app.engines.rule_engine.RuleEngine` (built-in defaults
come from ``default_rules.yaml`` and can be replaced at runtime through the
``/api/v1/rules`` CRUD API). Cooldown state is kept per ``(host, category)``.
"""

import json
import logging
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.core.utils import utcnow
from app.engines.rule_engine import RuleEngine
from app.engines.rule_models import RuleDefinition, load_default_rules

logger = logging.getLogger(__name__)

SEVERITY_ORDER = ("critical", "high", "medium", "warning", "low")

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


def _extract_user(payload: dict[str, Any]) -> str | None:
    value = payload.get("username") or payload.get("user")
    if isinstance(value, str) and value.strip():
        return value.strip()[:128]
    return None


class AlertEngine:
    """Turns matching rule hits into alert drafts with per-(host, category) cooldown."""

    def __init__(
        self,
        *,
        traffic_spike_mb_min: float = 100.0,
        traffic_window_sec: int = 60,
        cooldown_sec: int = 60,
        clock: Callable[[], datetime] = utcnow,
        rule_engine: RuleEngine | None = None,
        rules: Iterable[RuleDefinition] | None = None,
    ) -> None:
        self.traffic_spike_mb_min = float(traffic_spike_mb_min)
        self.traffic_window_sec = int(traffic_window_sec)
        self.cooldown_sec = int(cooldown_sec)
        self._clock = clock
        self._cooldowns: dict[tuple[str, str], datetime] = {}
        if rule_engine is not None:
            self.rule_engine = rule_engine
        else:
            default_rules = (
                list(rules)
                if rules is not None
                else load_default_rules(
                    traffic_spike_mb_min=self.traffic_spike_mb_min,
                    traffic_window_sec=self.traffic_window_sec,
                )
            )
            self.rule_engine = RuleEngine(default_rules)

    # ------------------------------------------------------------------ rules
    @property
    def rules(self) -> tuple[RuleDefinition, ...]:
        """Active rules in evaluation order."""
        return self.rule_engine.rules

    def replace_rules(self, rules: Iterable[RuleDefinition]) -> None:
        """Hot-reload the rule set (used by the rules CRUD API)."""
        self.rule_engine.replace_rules(rules)

    def reset(self) -> None:
        """Clear in-memory windows and cooldown state (used by tests)."""
        self.rule_engine.reset()
        self._cooldowns.clear()

    # ------------------------------------------------------------------ cooldown
    def _in_cooldown(self, host_id: str, category: str, ts: datetime, cooldown_sec: int) -> bool:
        if cooldown_sec <= 0:
            return False
        last = self._cooldowns.get((host_id, category))
        if last is None:
            return False
        elapsed = (ts - last).total_seconds()
        # Negative elapsed (out-of-order timestamps) must not lock alerts forever.
        return 0 <= elapsed < cooldown_sec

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

        hits = self.rule_engine.evaluate(
            host_id=host_id, event_type=event_type, payload=data, ts=now
        )
        for hit in hits:
            rule = hit.rule
            cooldown = self.cooldown_sec if rule.cooldown_sec is None else rule.cooldown_sec
            if self._in_cooldown(host_id, rule.category, now, cooldown):
                continue
            self._mark(host_id, rule.category, now)
            detail = {**hit.detail, "rule_id": rule.id, "rule_name": rule.name}
            return AlertDraft(
                id=make_alert_id(now),
                ts=now,
                severity=rule.severity,
                category=rule.category,
                host_id=host_id,
                user=user,
                detail=_sanitize_detail(detail),
            )
        return None


def build_engine_from_settings(settings: Any) -> AlertEngine:
    """Create an :class:`AlertEngine` configured from application settings."""
    return AlertEngine(
        traffic_spike_mb_min=settings.traffic_spike_mb_min,
        traffic_window_sec=settings.traffic_window_sec,
        cooldown_sec=settings.alert_cooldown_sec,
    )
