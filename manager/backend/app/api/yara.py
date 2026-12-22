"""YARA rule management and content scanning endpoints (Phase 5)."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.advanced import YaraRule
from app.models.user import User
from app.schemas import (
    YaraRuleCreate,
    YaraRuleListResponse,
    YaraRuleOut,
    YaraRulePatch,
    YaraScanRequest,
    YaraScanResponse,
)
from app.services import yara_service
from app.services.audit_service import client_ip, record_audit

router = APIRouter(prefix="/api/v1/yara", tags=["yara"])


@router.get("/rules", response_model=YaraRuleListResponse)
def list_yara_rules(
    user: Annotated[User, Depends(require_permission("yara.read"))],
    db: Annotated[Session, Depends(get_db)],
    enabled: Annotated[bool | None, Query()] = None,
    severity: Annotated[Literal["low", "medium", "high", "critical"] | None, Query()] = None,
) -> YaraRuleListResponse:
    """List persisted YARA rules."""
    del user
    rows = list(db.scalars(select(YaraRule).order_by(YaraRule.id)))
    if enabled is not None:
        rows = [row for row in rows if row.enabled is enabled]
    if severity:
        rows = [row for row in rows if row.severity == severity]
    return YaraRuleListResponse(items=[yara_service.rule_out(row) for row in rows], total=len(rows))


@router.post("/rules", response_model=YaraRuleOut, status_code=status.HTTP_201_CREATED)
def create_yara_rule(
    body: YaraRuleCreate,
    request: Request,
    user: Annotated[User, Depends(require_permission("yara.write"))],
    db: Annotated[Session, Depends(get_db)],
) -> YaraRuleOut:
    """Validate and store a new YARA rule."""
    if db.get(YaraRule, body.id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"قاعده YARA با شناسه «{body.id}» از قبل وجود دارد",
        )
    try:
        yara_service.compile_source(body.source)
    except yara_service.YaraDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"سورس YARA نامعتبر است: {exc}",
        ) from exc
    row = YaraRule(
        id=body.id,
        name=body.name,
        description=body.description,
        source=body.source,
        enabled=body.enabled,
        severity=body.severity,
        tags=list(body.tags),
        is_builtin=False,
    )
    db.add(row)
    record_audit(
        db,
        action="yara.rule_create",
        actor=user.username,
        actor_role=user.role,
        resource_type="yara_rule",
        resource_id=row.id,
        detail={"name": row.name, "severity": row.severity},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return yara_service.rule_out(row)


@router.get("/rules/{rule_id}", response_model=YaraRuleOut)
def get_yara_rule(
    rule_id: str,
    user: Annotated[User, Depends(require_permission("yara.read"))],
    db: Annotated[Session, Depends(get_db)],
) -> YaraRuleOut:
    """Return one YARA rule."""
    del user
    row = db.get(YaraRule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قاعده YARA یافت نشد")
    return yara_service.rule_out(row)


@router.put("/rules/{rule_id}", response_model=YaraRuleOut)
def replace_yara_rule(
    rule_id: str,
    body: YaraRuleCreate,
    request: Request,
    user: Annotated[User, Depends(require_permission("yara.write"))],
    db: Annotated[Session, Depends(get_db)],
) -> YaraRuleOut:
    """Replace a YARA rule completely."""
    if body.id != rule_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="شناسه بدنه درخواست باید با شناسه مسیر یکسان باشد",
        )
    row = db.get(YaraRule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قاعده YARA یافت نشد")
    try:
        yara_service.compile_source(body.source)
    except yara_service.YaraDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"سورس YARA نامعتبر است: {exc}",
        ) from exc
    row.name = body.name
    row.description = body.description
    row.source = body.source
    row.enabled = body.enabled
    row.severity = body.severity
    row.tags = list(body.tags)
    record_audit(
        db,
        action="yara.rule_update",
        actor=user.username,
        actor_role=user.role,
        resource_type="yara_rule",
        resource_id=row.id,
        detail={"mode": "replace", "name": row.name},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return yara_service.rule_out(row)


@router.patch("/rules/{rule_id}", response_model=YaraRuleOut)
def patch_yara_rule(
    rule_id: str,
    body: YaraRulePatch,
    request: Request,
    user: Annotated[User, Depends(require_permission("yara.write"))],
    db: Annotated[Session, Depends(get_db)],
) -> YaraRuleOut:
    """Partially update a YARA rule."""
    row = db.get(YaraRule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قاعده YARA یافت نشد")
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if "source" in changes:
        try:
            yara_service.compile_source(changes["source"])
        except yara_service.YaraDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"سورس YARA نامعتبر است: {exc}",
            ) from exc
    for field, value in changes.items():
        if field == "tags":
            row.tags = list(value)
        else:
            setattr(row, field, value)
    record_audit(
        db,
        action="yara.rule_update",
        actor=user.username,
        actor_role=user.role,
        resource_type="yara_rule",
        resource_id=row.id,
        detail={"mode": "patch", "changed": sorted(changes.keys())},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return yara_service.rule_out(row)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_yara_rule(
    rule_id: str,
    request: Request,
    user: Annotated[User, Depends(require_permission("yara.write"))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete a YARA rule."""
    row = db.get(YaraRule, rule_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="قاعده YARA یافت نشد")
    record_audit(
        db,
        action="yara.rule_delete",
        actor=user.username,
        actor_role=user.role,
        resource_type="yara_rule",
        resource_id=row.id,
        detail={"name": row.name},
        ip=client_ip(request),
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/scan", response_model=YaraScanResponse)
def scan_with_yara(
    body: YaraScanRequest,
    user: Annotated[User, Depends(require_permission("yara.scan"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> YaraScanResponse:
    """Scan submitted text or base64-encoded bytes against enabled YARA rules."""
    del user
    try:
        return yara_service.scan_content(
            db,
            content=body.content,
            encoding=body.encoding,
            rule_ids=body.rule_ids,
            settings=settings,
        )
    except yara_service.YaraLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except yara_service.YaraDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
