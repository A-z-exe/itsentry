"""Multi-tenant workspace management endpoints (Phase 5)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.agent import Agent
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas import TenantCreate, TenantListResponse, TenantOut, TenantPatch
from app.services.audit_service import client_ip, record_audit
from app.services.tenant_service import tenant_to_out

router = APIRouter(prefix="/api/v1/tenants", tags=["tenants"])


@router.get("", response_model=TenantListResponse)
def list_tenants(
    user: Annotated[User, Depends(require_permission("tenants.read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TenantListResponse:
    """List tenants; non-administrators only see their own tenant."""
    query = select(Tenant)
    if user.role != "admin":
        query = query.where(Tenant.id == user.tenant_id)
    total = int(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    rows = list(db.scalars(query.order_by(Tenant.id).limit(limit).offset(offset)))
    return TenantListResponse(
        items=[tenant_to_out(db, row) for row in rows],
        total=total,
    )


@router.get("/{tenant_id}", response_model=TenantOut)
def get_tenant(
    tenant_id: str,
    user: Annotated[User, Depends(require_permission("tenants.read"))],
    db: Annotated[Session, Depends(get_db)],
) -> TenantOut:
    """Return one tenant (non-administrators may only read their own)."""
    if user.role != "admin" and user.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="دسترسی به داده‌های مستأجر دیگر مجاز نیست",
        )
    row = db.get(Tenant, tenant_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="مستأجر یافت نشد")
    return tenant_to_out(db, row)


@router.post("", response_model=TenantOut, status_code=status.HTTP_201_CREATED)
def create_tenant(
    body: TenantCreate,
    request: Request,
    user: Annotated[User, Depends(require_permission("tenants.manage"))],
    db: Annotated[Session, Depends(get_db)],
) -> TenantOut:
    """Create a new isolated tenant (admin only)."""
    if db.get(Tenant, body.id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"مستأجری با شناسه «{body.id}» از قبل وجود دارد",
        )
    row = Tenant(
        id=body.id,
        name=body.name,
        description=body.description,
        is_active=body.is_active,
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        action="tenant.create",
        actor=user.username,
        actor_role=user.role,
        resource_type="tenant",
        resource_id=row.id,
        detail={"name": row.name},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return tenant_to_out(db, row)


@router.patch("/{tenant_id}", response_model=TenantOut)
def update_tenant(
    tenant_id: str,
    body: TenantPatch,
    request: Request,
    user: Annotated[User, Depends(require_permission("tenants.manage"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TenantOut:
    """Update tenant metadata or activation state."""
    row = db.get(Tenant, tenant_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="مستأجر یافت نشد")
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if (
        tenant_id == settings.default_tenant_id
        and settings.multi_tenant_enabled
        and changes.get("is_active") is False
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="مستأجر پیش‌فرض را نمی‌توان غیرفعال کرد",
        )
    for field, value in changes.items():
        setattr(row, field, value)
    record_audit(
        db,
        action="tenant.update",
        actor=user.username,
        actor_role=user.role,
        resource_type="tenant",
        resource_id=row.id,
        detail={"changed": sorted(changes.keys())},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return tenant_to_out(db, row)


@router.delete("/{tenant_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_tenant(
    tenant_id: str,
    request: Request,
    user: Annotated[User, Depends(require_permission("tenants.manage"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Response:
    """Delete an empty, non-default tenant."""
    row = db.get(Tenant, tenant_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="مستأجر یافت نشد")
    if tenant_id == settings.default_tenant_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="مستأجر پیش‌فرض قابل حذف نیست",
        )
    agents = int(
        db.scalar(select(func.count()).select_from(Agent).where(Agent.tenant_id == tenant_id)) or 0
    )
    users = int(
        db.scalar(select(func.count()).select_from(User).where(User.tenant_id == tenant_id)) or 0
    )
    if agents or users:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="مستأجر دارای Agent یا کاربر است و قابل حذف نیست",
        )
    record_audit(
        db,
        action="tenant.delete",
        actor=user.username,
        actor_role=user.role,
        resource_type="tenant",
        resource_id=row.id,
        detail={"name": row.name},
        ip=client_ip(request),
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
