"""Playbook CRUD, YAML/JSON import-export, manual runs and run history (Phase 4)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_action_hub, get_current_user, require_admin
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.engines.playbook_models import (
    PlaybookDefinition,
    dump_playbooks_document,
    parse_playbooks_document,
)
from app.models.alert import Alert
from app.models.response import Playbook, PlaybookRun
from app.models.user import User
from app.schemas import (
    ActionOut,
    PlaybookExportResponse,
    PlaybookImportRequest,
    PlaybookImportResponse,
    PlaybookListResponse,
    PlaybookOut,
    PlaybookPatch,
    PlaybookResetResponse,
    PlaybookRunListResponse,
    PlaybookRunOut,
    PlaybookRunRequest,
    PlaybookRunResponse,
)
from app.services import playbook_service
from app.services.action_service import ActionError
from app.services.audit_service import client_ip, record_audit
from app.services.ws_hub import ActionHub

router = APIRouter(prefix="/api/v1/playbooks", tags=["playbooks"])

ExportFormat = Literal["yaml", "json"]


def _playbook_out(row: Playbook) -> PlaybookOut:
    definition = playbook_service.row_to_definition(row)
    return PlaybookOut(
        id=row.id,
        name=row.name,
        description=row.description,
        enabled=row.enabled,
        priority=row.priority,
        auto_approve=row.auto_approve,
        is_builtin=row.is_builtin,
        trigger=definition.trigger.model_dump(mode="json"),
        actions=[spec.model_dump(mode="json") for spec in definition.actions],
        definition=dict(row.definition or {}),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _validation_detail(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or 'playbook'}: {err['msg']}"
            for err in exc.errors()[:5]
        )
    return str(exc)


def _get_row(db: Session, playbook_id: str) -> Playbook:
    row = db.get(Playbook, playbook_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="پلی‌بوک پیدا نشد")
    return row


def _audit(
    db: Session,
    *,
    action: str,
    user: User,
    request: Request,
    resource_id: str | None,
    detail: dict[str, Any],
    host_id: str | None = None,
) -> None:
    record_audit(
        db,
        action=action,
        actor=user.username,
        actor_role=user.role,
        resource_type="playbook",
        resource_id=resource_id,
        host_id=host_id,
        detail=detail,
        ip=client_ip(request),
    )


@router.get("", response_model=PlaybookListResponse)
def list_playbooks(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookListResponse:
    """List playbooks in execution order (highest priority first)."""
    del user
    rows = playbook_service.list_playbook_rows(db)
    return PlaybookListResponse(items=[_playbook_out(row) for row in rows], total=len(rows))


@router.post("", response_model=PlaybookOut, status_code=status.HTTP_201_CREATED)
def create_playbook(
    body: PlaybookDefinition,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookOut:
    """Create a custom playbook."""
    if db.get(Playbook, body.id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"پلی‌بوک با شناسه «{body.id}» از قبل وجود دارد",
        )
    is_builtin = body.id in playbook_service.default_playbook_ids()
    row = playbook_service.definition_to_row(body, is_builtin=is_builtin)
    db.add(row)
    _audit(
        db,
        action="playbook.create",
        user=user,
        request=request,
        resource_id=row.id,
        detail={"name": row.name},
    )
    db.commit()
    db.refresh(row)
    return _playbook_out(row)


@router.get("/export", response_model=PlaybookExportResponse)
def export_playbooks(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[ExportFormat, Query()] = "yaml",
) -> PlaybookExportResponse:
    """Export every playbook as a YAML or JSON document."""
    del user
    rows = playbook_service.list_playbook_rows(db)
    definitions = [playbook_service.row_to_definition(row) for row in rows]
    content = dump_playbooks_document(definitions, fmt=format)
    return PlaybookExportResponse(format=format, content=content, count=len(definitions))


@router.post("/import", response_model=PlaybookImportResponse)
def import_playbooks(
    body: PlaybookImportRequest,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookImportResponse:
    """Validate and upsert playbooks from a YAML/JSON document."""
    try:
        definitions = parse_playbooks_document(body.content, body.format)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=_validation_detail(exc),
        ) from exc
    if not body.overwrite:
        existing = [item.id for item in definitions if db.get(Playbook, item.id) is not None]
        if existing:
            names = ", ".join(sorted(existing))
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"پلی‌بوک‌های موجود: {names} (overwrite=true برای جایگزینی)",
            )
    ids = playbook_service.default_playbook_ids()
    for definition in definitions:
        row = db.get(Playbook, definition.id)
        if row is None:
            db.add(playbook_service.definition_to_row(definition, is_builtin=definition.id in ids))
        else:
            playbook_service.apply_definition(row, definition)
    _audit(
        db,
        action="playbook.import",
        user=user,
        request=request,
        resource_id=None,
        detail={"ids": [item.id for item in definitions], "overwrite": body.overwrite},
    )
    db.commit()
    return PlaybookImportResponse(imported=len(definitions), ids=[item.id for item in definitions])


@router.post("/reset", response_model=PlaybookResetResponse)
def reset_playbooks(
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookResetResponse:
    """Restore built-in playbooks to their shipped (disabled) defaults."""
    restored = playbook_service.seed_default_playbooks(db, overwrite=True)
    _audit(
        db,
        action="playbook.reset",
        user=user,
        request=request,
        resource_id=None,
        detail={"restored": restored},
    )
    db.commit()
    return PlaybookResetResponse(restored=restored)


@router.get("/runs", response_model=PlaybookRunListResponse)
def list_playbook_runs(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    playbook_id: Annotated[str | None, Query(max_length=64)] = None,
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    alert_id: Annotated[str | None, Query(max_length=32)] = None,
    run_status: Annotated[str | None, Query(alias="status", max_length=24)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PlaybookRunListResponse:
    """List playbook executions (newest first)."""
    del user
    rows, total = playbook_service.list_run_rows(
        db,
        playbook_id=playbook_id,
        host_id=host_id,
        alert_id=alert_id,
        status=run_status,
        limit=limit,
        offset=offset,
    )
    return PlaybookRunListResponse(
        items=[PlaybookRunOut.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/runs/{run_id}", response_model=PlaybookRunOut)
def get_playbook_run(
    run_id: int,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookRunOut:
    """Return one playbook execution with step outcomes."""
    del user
    row = db.get(PlaybookRun, run_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="اجرای پلی‌بوک پیدا نشد")
    return PlaybookRunOut.model_validate(row)


@router.get("/{playbook_id}", response_model=PlaybookOut)
def get_playbook(
    playbook_id: str,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookOut:
    """Return one playbook."""
    del user
    return _playbook_out(_get_row(db, playbook_id))


@router.put("/{playbook_id}", response_model=PlaybookOut)
def replace_playbook(
    playbook_id: str,
    body: PlaybookDefinition,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookOut:
    """Replace a playbook definition."""
    if body.id != playbook_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="شناسه در بدنه با شناسه در مسیر یکسان نیست",
        )
    row = _get_row(db, playbook_id)
    playbook_service.apply_definition(row, body)
    _audit(
        db,
        action="playbook.update",
        user=user,
        request=request,
        resource_id=row.id,
        detail={"name": row.name, "enabled": row.enabled},
    )
    db.commit()
    db.refresh(row)
    return _playbook_out(row)


@router.patch("/{playbook_id}", response_model=PlaybookOut)
def patch_playbook(
    playbook_id: str,
    body: PlaybookPatch,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookOut:
    """Toggle/modify a playbook's enabled flag, priority or auto-approval."""
    row = _get_row(db, playbook_id)
    definition = playbook_service.row_to_definition(row)
    changed: dict[str, Any] = {}
    for field in ("enabled", "priority", "auto_approve"):
        value = getattr(body, field)
        if value is not None:
            setattr(definition, field, value)
            changed[field] = value
    playbook_service.apply_definition(row, definition)
    _audit(
        db,
        action="playbook.update",
        user=user,
        request=request,
        resource_id=row.id,
        detail={"changed": changed},
    )
    db.commit()
    db.refresh(row)
    return _playbook_out(row)


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_playbook(
    playbook_id: str,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete a playbook (run history is kept with a null playbook_id)."""
    row = _get_row(db, playbook_id)
    _audit(
        db,
        action="playbook.delete",
        user=user,
        request=request,
        resource_id=row.id,
        detail={"name": row.name},
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{playbook_id}/run", response_model=PlaybookRunResponse)
def run_playbook_endpoint(
    playbook_id: str,
    body: PlaybookRunRequest,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    hub: Annotated[ActionHub, Depends(get_action_hub)],
) -> PlaybookRunResponse:
    """Run a playbook immediately against one host (manual trigger)."""
    row = _get_row(db, playbook_id)
    alert = None
    if body.alert_id is not None:
        alert = db.get(Alert, body.alert_id)
        if alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="هشدار پیدا نشد")
        if alert.host_id != body.host_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="هشدار انتخاب‌شده متعلق به این Agent نیست",
            )
    try:
        run, actions = playbook_service.run_playbook_manual(
            db,
            row=row,
            settings=settings,
            host_id=body.host_id,
            alert=alert,
            actor=user.username,
            actor_role=user.role,
            request_ip=client_ip(request),
            hub=hub,
        )
    except ActionError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    db.commit()
    db.refresh(run)
    return PlaybookRunResponse(
        run=PlaybookRunOut.model_validate(run),
        actions=[ActionOut.model_validate(action) for action in actions],
    )


__all__ = ["router"]
