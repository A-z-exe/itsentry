"""Pydantic models and YAML/JSON (de)serialization for detection rules."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DEFAULT_RULES_PATH = Path(__file__).with_name("default_rules.yaml")

RULE_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
CATEGORY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
EVENT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]+)+$")
FIELD_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$")
MAX_REGEX_CHARS = 256

Severity = Literal["low", "medium", "high", "critical", "warning"]
ConditionOperator = Literal[
    "equals",
    "not_equals",
    "contains",
    "not_contains",
    "startswith",
    "endswith",
    "regex",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
    "not_exists",
]
ThresholdOperator = Literal["gt", "gte", "lt", "lte"]
Aggregate = Literal["distinct", "count", "sum"]
RuleKind = Literal["match", "threshold"]

_NUMERIC_OPERATORS = {"gt", "gte", "lt", "lte"}
_NO_VALUE_OPERATORS = {"exists", "not_exists"}
_LIST_OPERATORS = {"in", "not_in"}
_STRING_OPERATORS = {"contains", "not_contains", "startswith", "endswith", "regex"}


class RuleCondition(BaseModel):
    """One payload predicate evaluated against an event."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(min_length=1, max_length=128)
    operator: ConditionOperator = "equals"
    value: Any = None
    case_sensitive: bool = False

    @field_validator("field")
    @classmethod
    def _validate_field(cls, value: str) -> str:
        cleaned = value.strip()
        if not FIELD_PATTERN.match(cleaned):
            raise ValueError("field must be a payload key or dotted path")
        return cleaned

    @model_validator(mode="after")
    def _validate_value(self) -> RuleCondition:
        op = self.operator
        if op in _NO_VALUE_OPERATORS:
            return self
        if self.value is None:
            raise ValueError(f"operator '{op}' requires a value")
        if op in _NUMERIC_OPERATORS:
            if isinstance(self.value, bool) or not isinstance(self.value, (int, float)):
                raise ValueError(f"operator '{op}' requires a numeric value")
        elif op in _LIST_OPERATORS:
            if not isinstance(self.value, list) or not self.value:
                raise ValueError(f"operator '{op}' requires a non-empty list value")
        elif op == "regex":
            if not isinstance(self.value, str) or not self.value:
                raise ValueError("operator 'regex' requires a non-empty string pattern")
            if len(self.value) > MAX_REGEX_CHARS:
                raise ValueError(f"regex pattern exceeds {MAX_REGEX_CHARS} characters")
            try:
                re.compile(self.value)
            except re.error as exc:
                raise ValueError(f"invalid regex pattern: {exc}") from exc
        elif op in _STRING_OPERATORS and not isinstance(self.value, str):
            raise ValueError(f"operator '{op}' requires a string value")
        return self


class RuleDefinition(BaseModel):
    """A configurable detection rule (``match`` or sliding-window ``threshold``)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    event_type: str = Field(max_length=64)
    category: str = Field(max_length=64)
    severity: Severity
    kind: RuleKind = "match"
    priority: int = Field(default=0, ge=-1000, le=1000)
    conditions: list[RuleCondition] = Field(default_factory=list, max_length=10)
    cooldown_sec: int | None = Field(default=None, ge=0, le=86400)

    # Threshold rules only
    aggregate: Aggregate | None = None
    field: str | None = Field(default=None, max_length=128)
    group_by: str | None = Field(default=None, max_length=128)
    operator: ThresholdOperator | None = None
    threshold: float | None = Field(default=None, gt=0)
    threshold_mb: float | None = Field(default=None, gt=0)
    window_sec: int | None = Field(default=None, ge=1, le=86400)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not RULE_ID_PATTERN.match(cleaned):
            raise ValueError("id must match ^[a-z][a-z0-9_-]{1,63}$")
        return cleaned

    @field_validator("event_type")
    @classmethod
    def _validate_event_type(cls, value: str) -> str:
        cleaned = value.strip()
        if not EVENT_TYPE_PATTERN.match(cleaned):
            raise ValueError("event_type must look like 'category.action' (lowercase dotted)")
        return cleaned

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        cleaned = value.strip()
        if not CATEGORY_PATTERN.match(cleaned):
            raise ValueError("category must match ^[A-Z][A-Z0-9_]{1,63}$")
        return cleaned

    @field_validator("field", "group_by")
    @classmethod
    def _validate_optional_field(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not FIELD_PATTERN.match(cleaned):
            raise ValueError("field must be a payload key or dotted path")
        return cleaned

    @model_validator(mode="after")
    def _validate_kind_fields(self) -> RuleDefinition:
        if self.kind == "match":
            threshold_fields = (
                self.aggregate,
                self.field,
                self.group_by,
                self.operator,
                self.threshold,
                self.threshold_mb,
                self.window_sec,
            )
            if any(item is not None for item in threshold_fields):
                raise ValueError("match rules cannot define threshold/aggregate fields")
            return self
        if self.aggregate is None:
            raise ValueError("threshold rules require 'aggregate'")
        if self.operator is None:
            raise ValueError("threshold rules require 'operator'")
        if self.window_sec is None:
            raise ValueError("threshold rules require 'window_sec'")
        if self.aggregate == "sum":
            if not self.field:
                raise ValueError("sum aggregate requires 'field'")
            if self.threshold is None and self.threshold_mb is None:
                raise ValueError("sum aggregate requires 'threshold' or 'threshold_mb'")
        elif self.threshold is None:
            raise ValueError("threshold rules require 'threshold'")
        if self.aggregate == "distinct" and not self.field:
            raise ValueError("distinct aggregate requires 'field'")
        return self

    @property
    def is_threshold(self) -> bool:
        return self.kind == "threshold"

    @property
    def effective_threshold(self) -> float:
        """Threshold in the aggregated unit (bytes for ``sum`` with ``threshold_mb``)."""
        if self.aggregate == "sum" and self.threshold_mb is not None:
            return self.threshold_mb * 1024 * 1024
        return float(self.threshold or 0.0)


def _extract_rules_list(data: Any) -> list[Any]:
    """Accept ``{rules: [...]}``, ``{version, rules: [...]}`` or a bare list."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return data["rules"]
    raise ValueError("rule document must contain a 'rules' list")


def parse_rules_document(text: str, *, fmt: str = "auto") -> list[RuleDefinition]:
    """Parse a YAML or JSON rule document into validated rule definitions."""
    fmt = fmt.lower()
    if fmt not in {"auto", "yaml", "json"}:
        raise ValueError("format must be one of: auto, yaml, json")
    if not text or not text.strip():
        raise ValueError("rule document is empty")
    try:
        if fmt == "json":
            data = json.loads(text)
        elif fmt == "yaml":
            data = yaml.safe_load(text)
        else:
            try:
                data = yaml.safe_load(text)
            except yaml.YAMLError:
                data = json.loads(text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid rule document: {exc}") from exc
    raw_rules = _extract_rules_list(data)
    rules = [RuleDefinition.model_validate(item) for item in raw_rules]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise ValueError(f"duplicate rule id: {rule.id}")
        seen.add(rule.id)
    return rules


def dump_rules_document(rules: Sequence[RuleDefinition], *, fmt: str = "yaml") -> str:
    """Serialize rules to a YAML or JSON document."""
    if fmt not in {"yaml", "json"}:
        raise ValueError("format must be 'yaml' or 'json'")
    payload = {"version": 1, "rules": [rule.model_dump(exclude_none=True) for rule in rules]}
    if fmt == "json":
        return json.dumps(payload, ensure_ascii=False, indent=2)
    return yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)


def load_default_rules(
    path: Path | None = None,
    *,
    traffic_spike_mb_min: float | None = None,
    traffic_window_sec: int | None = None,
) -> list[RuleDefinition]:
    """Load built-in default rules, optionally overriding the traffic-spike settings."""
    source = path or DEFAULT_RULES_PATH
    rules = parse_rules_document(source.read_text(encoding="utf-8"), fmt="auto")
    adjusted: list[RuleDefinition] = []
    for rule in rules:
        updates: dict[str, Any] = {}
        if rule.id == "traffic-spike":
            if traffic_spike_mb_min is not None:
                updates["threshold_mb"] = float(traffic_spike_mb_min)
            if traffic_window_sec is not None:
                updates["window_sec"] = int(traffic_window_sec)
        adjusted.append(rule.model_copy(update=updates) if updates else rule)
    return adjusted
