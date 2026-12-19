"""Playbook persistence, alert matching and execution (SOAR-lite, Phase 4)."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.utils import utcnow
from app.engines.action_models import ActionParamError, render_templates, validate_action_params
from app.engines.playbook_models import PlaybookDefinition, load_default_playbooks
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.response import AgentAction, Playbook, PlaybookRun
from app.services.action_service import ActionError, action_snapshot, create_action
from app.services.audit_service import OUTCOME_FAILURE, OUTCOME_SUCCESS, record_audit

logger = logging.getLogger(__name__)

_MIRRORED_FIELDS = ("id", "name", "description", "enabled", "priority", "auto_approve")


def default_playbook_ids() -> set[str]:
    """Identifiers of the built-in playbooks shipped with Sentinel."""
    return {item.id for item in load_default_playbooks()}


def definition_to_row(definition: PlaybookDefinition, *, is_builtin: bool = False) -> Playbook:
    """Build a new ORM row from a validated playbook definition."""
    now = utcnow()
    return Playbook(
        **{field: getattr(definition, field) for field in _MIRRORED_FIELDS},
        definition=definition.model_dump(mode="json"),
        is_builtin=is_builtin,
        created_at=now,
        updated_at=now,
    )


def apply_definition(row: Playbook, definition: PlaybookDefinition) -> Playbook:
    """Copy a validated definition onto an existing playbook row."""
    for field in _MIRRORED_FIELDS:
        setattr(row, field, getattr(definition, field))
    row.definition = definition.model_dump(mode="json")
    row.updated_at = utcnow()
    return row


def row_to_definition(row: Playbook) -> PlaybookDefinition:
    """Rebuild a validated :class:`PlaybookDefinition` from a persisted row."""
    data: dict[str, Any] = dict(row.definition or {})
    for field in _MIRRORED_FIELDS:
        data[field] = getattr(row, field)
    return PlaybookDefinition.model_validate(data)


def list_playbook_rows(db: Session) -> list[Playbook]:
    """All playbooks in execution order (highest priority first)."""
    return list(db.scalars(select(Playbook).order_by(Playbook.priority.desc(), Playbook.id.asc())))


def seed_default_playbooks(db: Session, *, overwrite: bool = False) -> int:
    """Insert built-in playbooks that are missing; return how many were written."""
    written = 0
    for definition in load_default_playbooks():
        row = db.get(Playbook, definition.id)
        if row is None:
            db.add(definition_to_row(definition, is_builtin=True))
            written += 1
        elif overwrite and row.is_builtin:
            apply_definition(row, definition)
            row.is_builtin = True
            written += 1
    if written:
        db.flush()
    return written


def _alert_context(alert: Alert | None, host_id: str) -> dict[str, Any]:
    if alert is None:
        return {"host_id": host_id, "detail": {}, "alert": {}, "user": None}
    detail = dict(alert.detail or {})
    return {
        "host_id": host_id,
        "user": alert.user,
        "detail": detail,
        "alert": {
            "id": alert.id,
            "category": alert.category,
            "severity": alert.severity,
            "host_id": alert.host_id,
            "user": alert.user,
            "detail": detail,
        },
    }


def _execute_playbook(
    db: Session,
    *,
    row: Playbook,
    definition: PlaybookDefinition,
    settings: Settings,
    host_id: str,
    alert: Alert | None,
    trigger: str,
    actor: str,
    actor_role: str,
    request_ip: str | None,
    moment: datetime,
    hub: Any = None,
) -> tuple[PlaybookRun, list[AgentAction]]:
    run = PlaybookRun(
        playbook_id=row.id,
        playbook_name=row.name,
        alert_id=alert.id if alert is not None else None,
        host_id=host_id,
        status="running",
        trigger=trigger,
        steps=[],
        actions_created=0,
        started_at=moment,
    )
    db.add(run)
    db.flush()
    context = _alert_context(alert, host_id)
    steps: list[dict[str, Any]] = []
    created: list[AgentAction] = []
    errors: list[str] = []
    for spec in definition.actions:
        try:
            rendered = render_templates(spec.params, context)
            clean = validate_action_params(spec.kind, rendered)
            action, _ = create_action(
                db,
                host_id=host_id,
                kind=spec.kind,
                params=clean,
                requested_by=actor or f"playbook:{row.id}",
                requested_role=actor_role or "playbook",
                settings=settings,
                source="playbook",
                alert_id=alert.id if alert is not None else None,
                playbook_id=row.id,
                playbook_run_id=run.id,
                auto_confirm=definition.auto_approve,
                request_ip=request_ip,
                now=moment,
            )
        except (ActionError, ActionParamError) as exc:
            errors.append(f"{spec.kind}: {exc}")
            steps.append({"kind": spec.kind, "status": "failed", "error": str(exc)[:300]})
            continue
        created.append(action)
        steps.append(
            {
                "kind": spec.kind,
                "status": "queued",
                "action_id": action.id,
                "action_status": action.status,
            }
        )
    run.steps = steps
    run.actions_created = len(created)
    if created and not errors:
        run.status = "completed"
    elif created and errors:
        run.status = "partial"
    else:
        run.status = "failed"
    run.error = "; ".join(errors)[:2000] or None
    run.finished_at = utcnow()
    db.flush()
    record_audit(
        db,
        action="playbook.run",
        actor=actor,
        actor_role=actor_role,
        resource_type="playbook",
        resource_id=row.id,
        host_id=host_id,
        outcome=OUTCOME_SUCCESS if created else OUTCOME_FAILURE,
        detail={
            "run_id": run.id,
            "alert_id": run.alert_id,
            "trigger": trigger,
            "status": run.status,
            "actions_created": len(created),
            "step_statuses": [step["status"] for step in steps],
        },
        ip=request_ip,
        ts=moment,
    )
    if hub is not None:
        for action in created:
            hub.notify_action(action)
    return run, created


def run_matching_playbooks(
    db: Session,
    *,
    alert: Alert,
    settings: Settings,
    actor: str = "system",
    actor_role: str = "playbook",
    request_ip: str | None = None,
    now: datetime | None = None,
    hub: Any = None,
) -> list[PlaybookRun]:
    """Run every enabled playbook whose trigger matches a freshly created alert."""
    if not settings.playbook_enabled or not settings.response_enabled:
        return []
    moment = now or utcnow()
    runs: list[PlaybookRun] = []
    for row in list_playbook_rows(db):
        if not row.enabled:
            continue
        try:
            definition = row_to_definition(row)
        except Exception as exc:  # pragma: no cover - corrupted persisted row
            logger.warning(
                "Skipping invalid playbook row",
                extra={"extra_fields": {"playbook_id": row.id, "error": str(exc)}},
            )
            continue
        if not definition.trigger.matches(alert.category, alert.severity):
            continue
        run, _ = _execute_playbook(
            db,
            row=row,
            definition=definition,
            settings=settings,
            host_id=alert.host_id,
            alert=alert,
            trigger="alert",
            actor=actor,
            actor_role=actor_role,
            request_ip=request_ip,
            moment=moment,
            hub=hub,
        )
        runs.append(run)
    return runs


def run_playbook_manual(
    db: Session,
    *,
    row: Playbook,
    settings: Settings,
    host_id: str,
    alert: Alert | None = None,
    actor: str,
    actor_role: str,
    request_ip: str | None = None,
    now: datetime | None = None,
    hub: Any = None,
) -> tuple[PlaybookRun, list[AgentAction]]:
    """Execute a playbook immediately against one host (manual trigger)."""
    if not settings.response_enabled:
        raise ActionError("response actions are disabled")
    if db.get(Agent, host_id) is None:
        raise ActionError("Agent پیدا نشد")
    definition = row_to_definition(row)
    return _execute_playbook(
        db,
        row=row,
        definition=definition,
        settings=settings,
        host_id=host_id,
        alert=alert,
        trigger="manual",
        actor=actor,
        actor_role=actor_role,
        request_ip=request_ip,
        moment=now or utcnow(),
        hub=hub,
    )


def list_run_rows(
    db: Session,
    *,
    playbook_id: str | None = None,
    host_id: str | None = None,
    alert_id: str | None = None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[PlaybookRun], int]:
    """List playbook runs newest-first with optional filters."""
    filters: list[Any] = []
    if playbook_id:
        filters.append(PlaybookRun.playbook_id == playbook_id)
    if host_id:
        filters.append(PlaybookRun.host_id == host_id)
    if alert_id:
        filters.append(PlaybookRun.alert_id == alert_id)
    if status:
        filters.append(PlaybookRun.status == status)
    total = db.scalar(select(func.count()).select_from(PlaybookRun).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(PlaybookRun)
            .where(*filters)
            .order_by(PlaybookRun.started_at.desc(), PlaybookRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return rows, int(total)


def action_snapshots(actions: list[AgentAction]) -> list[dict[str, Any]]:
    """Return wire snapshots for a list of actions."""
    return [action_snapshot(action) for action in actions]


__all__ = [
    "action_snapshots",
    "apply_definition",
    "default_playbook_ids",
    "definition_to_row",
    "list_playbook_rows",
    "list_run_rows",
    "row_to_definition",
    "run_matching_playbooks",
    "run_playbook_manual",
    "seed_default_playbooks",
]
