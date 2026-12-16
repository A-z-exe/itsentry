"""Persistence helpers for detection rules (DB rows <-> RuleDefinition, hot reload)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.utils import utcnow
from app.engines.alert_engine import AlertEngine
from app.engines.rule_models import RuleDefinition, load_default_rules
from app.models.rule import Rule

_MIRRORED_FIELDS = (
    "id",
    "name",
    "description",
    "enabled",
    "event_type",
    "category",
    "severity",
    "kind",
    "priority",
)


def _settings_defaults() -> list[RuleDefinition]:
    """Built-in rules with traffic-spike thresholds adapted to app settings."""
    from app.core.config import get_settings

    settings = get_settings()
    return load_default_rules(
        traffic_spike_mb_min=settings.traffic_spike_mb_min,
        traffic_window_sec=settings.traffic_window_sec,
    )


def default_rule_ids() -> set[str]:
    """Identifiers of the built-in rules shipped with Sentinel."""
    return {rule.id for rule in load_default_rules()}


def row_to_definition(row: Rule) -> RuleDefinition:
    """Rebuild a validated :class:`RuleDefinition` from a persisted row."""
    data: dict[str, Any] = dict(row.definition or {})
    for field in _MIRRORED_FIELDS:
        data[field] = getattr(row, field)
    return RuleDefinition.model_validate(data)


def definition_to_row(
    rule: RuleDefinition,
    *,
    is_builtin: bool,
    created_at: Any = None,
) -> Rule:
    """Build a new ORM row from a validated rule definition."""
    now = utcnow()
    return Rule(
        **{field: getattr(rule, field) for field in _MIRRORED_FIELDS},
        definition=rule.model_dump(exclude_none=True),
        is_builtin=is_builtin,
        created_at=created_at or now,
        updated_at=now,
    )


def apply_definition(row: Rule, rule: RuleDefinition) -> Rule:
    """Copy a validated definition onto an existing row."""
    for field in _MIRRORED_FIELDS:
        setattr(row, field, getattr(rule, field))
    row.definition = rule.model_dump(exclude_none=True)
    row.updated_at = utcnow()
    return row


def list_rule_rows(db: Session) -> list[Rule]:
    """All persisted rules in evaluation order (highest priority first)."""
    return list(db.scalars(select(Rule).order_by(Rule.priority.desc(), Rule.id.asc())))


def effective_rules(db: Session) -> list[RuleDefinition]:
    """Rules from the DB, falling back to built-in defaults when the table is empty."""
    rows = list_rule_rows(db)
    if not rows:
        return _settings_defaults()
    return [row_to_definition(row) for row in rows]


def seed_default_rules(db: Session) -> int:
    """Insert built-in rules when the rules table is empty; returns inserted count."""
    if db.scalar(select(Rule.id).limit(1)) is not None:
        return 0
    defaults = _settings_defaults()
    for rule in defaults:
        db.add(definition_to_row(rule, is_builtin=True))
    db.commit()
    return len(defaults)


def sync_engine_rules(db: Session, engine: AlertEngine) -> list[RuleDefinition]:
    """Hot-reload the alert engine with the effective rules from the database."""
    rules = effective_rules(db)
    engine.replace_rules(rules)
    return rules


def reset_rules(db: Session) -> list[RuleDefinition]:
    """Replace every persisted rule with the built-in defaults."""
    db.execute(delete(Rule))
    defaults = _settings_defaults()
    for rule in defaults:
        db.add(definition_to_row(rule, is_builtin=True))
    db.commit()
    return defaults


def replace_or_upsert_rules(db: Session, rules: Iterable[RuleDefinition], *, replace: bool) -> int:
    """Import rules; with ``replace`` the existing table is cleared first."""
    if replace:
        db.execute(delete(Rule))
        db.flush()
    builtin_ids = default_rule_ids()
    imported = 0
    for rule in rules:
        row = db.get(Rule, rule.id)
        if row is None:
            db.add(definition_to_row(rule, is_builtin=rule.id in builtin_ids))
        else:
            apply_definition(row, rule)
        imported += 1
    db.commit()
    return imported
