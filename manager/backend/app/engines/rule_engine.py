"""Configurable detection rule engine: condition matching + sliding windows.

The engine is free of database and network access. It evaluates events against
its compiled rule set in priority order and returns zero or more
:class:`RuleHit` objects; persistence and hot-reload live elsewhere.
"""

from __future__ import annotations

import bisect
import json
import logging
import re
from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.engines.rule_models import (
    RuleCondition,
    RuleDefinition,
    ThresholdOperator,
    load_default_rules,
)

logger = logging.getLogger(__name__)

_MISSING = object()
MAX_DETAIL_VALUES = 50


@dataclass(frozen=True)
class RuleHit:
    """A rule matched an event (aggregate detail is pre-rule metadata)."""

    rule: RuleDefinition
    detail: dict[str, Any]


def _resolve_field(payload: dict[str, Any], field: str) -> Any:
    """Resolve a payload key or dotted path; literal dotted keys win first."""
    if field in payload:
        return payload[field]
    current: Any = payload
    for part in field.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _fold(value: str, case_sensitive: bool) -> str:
    return value if case_sensitive else value.casefold()


def _loose_equal(actual: Any, expected: Any, case_sensitive: bool) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    if isinstance(actual, str) and isinstance(expected, str):
        return _fold(actual, case_sensitive) == _fold(expected, case_sensitive)
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return float(actual) == float(expected)
    return bool(actual == expected)


def _in_list(actual: Any, options: list[Any], case_sensitive: bool) -> bool:
    return any(_loose_equal(actual, option, case_sensitive) for option in options)


def evaluate_condition(condition: RuleCondition, payload: dict[str, Any]) -> bool:
    """Evaluate one condition against an event payload."""
    actual = _resolve_field(payload, condition.field)
    op = condition.operator
    expected = condition.value
    if op == "exists":
        return actual is not _MISSING and actual is not None
    if op == "not_exists":
        return actual is _MISSING or actual is None
    if actual is _MISSING:
        return op in {"not_equals", "not_contains", "not_in"}
    if op == "equals":
        return _loose_equal(actual, expected, condition.case_sensitive)
    if op == "not_equals":
        return not _loose_equal(actual, expected, condition.case_sensitive)
    if op in {"gt", "gte", "lt", "lte"}:
        left, right = _as_number(actual), _as_number(expected)
        if left is None or right is None:
            return False
        return {
            "gt": left > right,
            "gte": left >= right,
            "lt": left < right,
            "lte": left <= right,
        }[op]
    if op in {"in", "not_in"}:
        found = _in_list(actual, expected, condition.case_sensitive)
        return found if op == "in" else not found
    if op == "contains":
        if isinstance(actual, str):
            return _fold(expected, condition.case_sensitive) in _fold(
                actual, condition.case_sensitive
            )
        if isinstance(actual, (list, tuple, set)):
            return _in_list(expected, list(actual), condition.case_sensitive)
        return False
    if op == "not_contains":
        if isinstance(actual, str):
            return _fold(expected, condition.case_sensitive) not in _fold(
                actual, condition.case_sensitive
            )
        if isinstance(actual, (list, tuple, set)):
            return not _in_list(expected, list(actual), condition.case_sensitive)
        return True
    if op in {"startswith", "endswith"}:
        if not isinstance(actual, str):
            return False
        left, right = _fold(actual, condition.case_sensitive), _fold(
            expected, condition.case_sensitive
        )
        return left.startswith(right) if op == "startswith" else left.endswith(right)
    if op == "regex":
        if actual is None:
            return False
        flags = 0 if condition.case_sensitive else re.IGNORECASE
        return re.search(expected, str(actual), flags) is not None
    return False


def _matches_conditions(conditions: list[RuleCondition], payload: dict[str, Any]) -> bool:
    return all(evaluate_condition(condition, payload) for condition in conditions)


def _compare(observed: float, operator: ThresholdOperator, threshold: float) -> bool:
    return {
        "gt": observed > threshold,
        "gte": observed >= threshold,
        "lt": observed < threshold,
        "lte": observed <= threshold,
    }[operator]


def _distinct_key(value: Any) -> str:
    if isinstance(value, (dict, list, tuple, set)):
        return json.dumps(value, sort_keys=True, default=str)
    return f"{type(value).__name__}:{value}"


def _insert_sorted(window: deque[tuple[datetime, Any]], item: tuple[datetime, Any]) -> None:
    """Insert keeping the deque ordered by timestamp (handles late events)."""
    if not window or item[0] >= window[-1][0]:
        window.append(item)
        return
    entries = list(window)
    timestamps = [entry[0] for entry in entries]
    entries.insert(bisect.bisect_right(timestamps, item[0]), item)
    window.clear()
    window.extend(entries)


class RuleEngine:
    """Holds compiled rules and per-rule sliding-window state."""

    def __init__(self, rules: Iterable[RuleDefinition] | None = None) -> None:
        self._rules: tuple[RuleDefinition, ...] = ()
        self._windows: dict[tuple[str, str, str | None], deque[tuple[datetime, Any]]] = defaultdict(
            deque
        )
        self.replace_rules(rules if rules is not None else [])

    @property
    def rules(self) -> tuple[RuleDefinition, ...]:
        """All rules in evaluation order (highest priority first)."""
        return self._rules

    def replace_rules(self, rules: Iterable[RuleDefinition]) -> None:
        """Swap the rule set and clear window state (atomic attribute swap)."""
        ordered = sorted(rules, key=lambda rule: (-rule.priority, rule.id))
        self._rules = tuple(ordered)
        self._windows = defaultdict(deque)

    def reset(self) -> None:
        """Clear all sliding-window state."""
        self._windows = defaultdict(deque)

    def evaluate(
        self,
        *,
        host_id: str,
        event_type: str,
        payload: dict[str, Any] | None = None,
        ts: datetime,
    ) -> list[RuleHit]:
        """Return every enabled rule that matches this event, in priority order."""
        data = payload or {}
        hits: list[RuleHit] = []
        for rule in self._rules:
            if not rule.enabled or rule.event_type != event_type:
                continue
            if not _matches_conditions(rule.conditions, data):
                continue
            if rule.is_threshold:
                hit = self._evaluate_threshold(rule, host_id, data, ts)
            else:
                hit = RuleHit(rule=rule, detail=dict(data))
            if hit is not None:
                hits.append(hit)
        return hits

    # ------------------------------------------------------------------ threshold
    def _evaluate_threshold(
        self, rule: RuleDefinition, host_id: str, payload: dict[str, Any], ts: datetime
    ) -> RuleHit | None:
        raw_group = _resolve_field(payload, rule.group_by) if rule.group_by else _MISSING
        group = None if raw_group is _MISSING or raw_group is None else str(raw_group)

        if rule.aggregate == "distinct":
            raw_value = _resolve_field(payload, rule.field or "")
            if raw_value is _MISSING or raw_value is None:
                return None
            key_value = _distinct_key(raw_value)
            entry_value: Any = (key_value, raw_value)
        elif rule.aggregate == "sum":
            number = _as_number(_resolve_field(payload, rule.field or ""))
            if number is None:
                return None
            entry_value = max(0.0, number)
        else:
            entry_value = 1

        window = self._windows[(rule.id, host_id, group)]
        _insert_sorted(window, (ts, entry_value))
        cutoff = ts.timestamp() - float(rule.window_sec or 0)
        while window and window[0][0].timestamp() < cutoff:
            window.popleft()
        relevant = [value for sample_ts, value in window if sample_ts <= ts]
        samples = len(relevant)
        if samples == 0:
            return None

        threshold = rule.effective_threshold
        detail: dict[str, Any] = {
            "window_sec": rule.window_sec,
            "samples": samples,
            "operator": rule.operator,
        }
        if group is not None:
            detail["group"] = group
            if rule.group_by:
                detail["group_by"] = rule.group_by

        if rule.aggregate == "distinct":
            unique: dict[str, Any] = {}
            for key, original in relevant:
                unique.setdefault(key, original)
            observed = float(len(unique))
            if not _compare(observed, rule.operator or "gt", threshold):
                return None
            values = sorted(unique.values(), key=lambda item: str(item))
            detail["distinct_count"] = len(unique)
            detail["threshold"] = threshold
            detail["values"] = values[:MAX_DETAIL_VALUES]
            return RuleHit(rule=rule, detail=detail)

        if rule.aggregate == "sum":
            total = float(sum(relevant))
            if not _compare(total, rule.operator or "gt", threshold):
                return None
            detail["total_bytes"] = int(total)
            if rule.threshold_mb is not None:
                detail["threshold_mb"] = float(rule.threshold_mb)
            elif rule.threshold is not None:
                detail["threshold"] = float(rule.threshold)
            return RuleHit(rule=rule, detail=detail)

        observed = float(samples)
        if not _compare(observed, rule.operator or "gt", threshold):
            return None
        detail["count"] = samples
        detail["threshold"] = threshold
        return RuleHit(rule=rule, detail=detail)


def build_rule_engine_from_settings(settings: Any) -> RuleEngine:
    """Create a :class:`RuleEngine` seeded with the built-in default rules."""
    rules = load_default_rules(
        traffic_spike_mb_min=settings.traffic_spike_mb_min,
        traffic_window_sec=settings.traffic_window_sec,
    )
    return RuleEngine(rules)
