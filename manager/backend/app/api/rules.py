"""Configurable detection rule CRUD + YAML/JSON import/export endpoints."""

from __future__ import annotations

from typing import Annotated, Any, Literal

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_alert_engine, get_current_user, require_admin
from app.db.session import get_db
from app.engines.alert_engine import AlertEngine
from app.engines.rule_models import (
    RuleDefinition,
    dump_rules_document,
    parse_rules_document,
)
from app.models.rule import Rule
from app.models.user import User
from app.schemas import (
    RuleExportResponse,
    RuleImportRequest,
    RuleImportResponse,
    RuleListResponse,
    RuleOut,
    RulePatch,
    RuleResetResponse,
)
from app.services import rule_service
from app.services.audit_service import client_ip, record_audit

router = APIRouter(prefix="/api/v1/rules", tags=["rules"])

RuleFormat = Literal["yaml", "json"]


def _rule_out(row: Rule) -> RuleOut:
    definition: dict[str, Any] = dict(row.definition or {})
    return RuleOut(
        id=row.id,
        name=row.name,
        description=row.description,
        enabled=row.enabled,
        event_type=row.event_type,
        category=row.category,
        severity=row.severity,
        kind=row.kind,
        priority=row.priority,
        is_builtin=row.is_builtin,
        conditions=list(definition.get("conditions") or []),
        definition=definition,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _sync(db: Session, engine: AlertEngine) -> None:
    rule_service.sync_engine_rules(db, engine)


def _validation_detail(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or 'rule'}: {err['msg']}"
            for err in exc.errors()[:5]
        )
    return str(exc)


@router.get("", response_model=RuleListResponse)
def list_rules(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    enabled: Annotated[bool | None, Query()] = None,
    event_type: Annotated[str | None, Query(max_length=64)] = None,
    severity: Annotated[str | None, Query(max_length=16)] = None,
) -> RuleListResponse:
    """List rules in evaluation order (highest priority first)."""
    del user
    rows = rule_service.list_rule_rows(db)
    if enabled is not None:
        rows = [row for row in rows if row.enabled is enabled]
    if event_type:
        rows = [row for row in rows if row.event_type == event_type]
    if severity:
        rows = [row for row in rows if row.severity == severity]
    return RuleListResponse(items=[_rule_out(row) for row in rows], total=len(rows))


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    body: RuleDefinition,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> RuleOut:
    """Create a custom rule and hot-reload the alert engine."""
    if db.get(Rule, body.id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"قانونی با شناسه «{body.id}» از قبل وجود دارد",
        )
    is_builtin = body.id in rule_service.default_rule_ids()
    row = rule_service.definition_to_row(body, is_builtin=is_builtin)
    db.add(row)
    record_audit(
        db,
        action="rule.create",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=row.id,
        detail={"name": row.name},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    _sync(db, engine)
    return _rule_out(row)


@router.get("/export", response_model=RuleExportResponse)
def export_rules(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[RuleFormat, Query()] = "yaml",
) -> RuleExportResponse:
    """Export every persisted rule as a YAML or JSON document."""
    del user
    definitions = rule_service.effective_rules(db)
    return RuleExportResponse(format=format, content=dump_rules_document(definitions, fmt=format))


@router.post("/import", response_model=RuleImportResponse)
def import_rules(
    body: RuleImportRequest,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> RuleImportResponse:
    """Import YAML/JSON rules (upsert by id, or replace the whole set)."""
    try:
        definitions = parse_rules_document(body.content, fmt=body.format)
    except (ValueError, yaml.YAMLError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"سند قوانین نامعتبر است: {_validation_detail(exc)}",
        ) from exc
    rule_service.replace_or_upsert_rules(db, definitions, replace=body.replace)
    record_audit(
        db,
        action="rule.import",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=None,
        detail={
            "replace": body.replace,
            "imported": len(definitions),
            "ids": [item.id for item in definitions],
        },
        ip=client_ip(request),
    )
    db.commit()
    _sync(db, engine)
    rows = rule_service.list_rule_rows(db)
    return RuleImportResponse(imported=len(definitions), rules=[_rule_out(row) for row in rows])


@router.post("/reset", response_model=RuleResetResponse)
def reset_rules(
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> RuleResetResponse:
    """Restore the built-in default rule set."""
    rule_service.reset_rules(db)
    record_audit(
        db,
        action="rule.reset",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=None,
        detail={},
        ip=client_ip(request),
    )
    db.commit()
    _sync(db, engine)
    rows = rule_service.list_rule_rows(db)
    return RuleResetResponse(rules=[_rule_out(row) for row in rows])


@router.get("/{rule_id}", response_model=RuleOut)
def get_rule(
    rule_id: str,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> RuleOut:
    """Return one rule by id."""
    del user
    row = db.get(Rule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قانون پیدا نشد")
    return _rule_out(row)


@router.put("/{rule_id}", response_model=RuleOut)
def replace_rule(
    rule_id: str,
    body: RuleDefinition,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> RuleOut:
    """Replace a rule definition entirely (id must match the path)."""
    if body.id != rule_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="شناسه بدنه باید با شناسه مسیر یکسان باشد",
        )
    row = db.get(Rule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قانون پیدا نشد")
    rule_service.apply_definition(row, body)
    record_audit(
        db,
        action="rule.update",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=row.id,
        detail={"mode": "replace", "name": row.name},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    _sync(db, engine)
    return _rule_out(row)


@router.patch("/{rule_id}", response_model=RuleOut)
def patch_rule(
    rule_id: str,
    body: RulePatch,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> RuleOut:
    """Partially update a rule (e.g. toggle ``enabled``) and hot-reload."""
    row = db.get(Rule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قانون پیدا نشد")
    current = rule_service.row_to_definition(row)
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    try:
        updated = RuleDefinition.model_validate({**current.model_dump(), **changes})
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"تغییرات نامعتبر است: {_validation_detail(exc)}",
        ) from exc
    rule_service.apply_definition(row, updated)
    record_audit(
        db,
        action="rule.update",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=row.id,
        detail={"mode": "patch", "changed": changes},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    _sync(db, engine)
    return _rule_out(row)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    engine: Annotated[AlertEngine, Depends(get_alert_engine)],
) -> Response:
    """Delete a rule by id and hot-reload the alert engine."""
    row = db.get(Rule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قانون پیدا نشد")
    record_audit(
        db,
        action="rule.delete",
        actor=user.username,
        actor_role=user.role,
        resource_type="rule",
        resource_id=rule_id,
        detail={"name": row.name},
        ip=client_ip(request),
    )
    db.delete(row)
    db.commit()
    _sync(db, engine)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
