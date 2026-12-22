"""RBAC roles/matrix and user management endpoints (Phase 5)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.rbac import (
    PERMISSIONS,
    ROLE_DESCRIPTIONS,
    ROLE_PERMISSIONS,
    ROLES,
    permissions_for_role,
)
from app.core.security import hash_password
from app.core.utils import utcnow
from app.db.session import get_db
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas import (
    RbacMatrixResponse,
    RoleOut,
    UserCreate,
    UserListResponse,
    UserOut,
    UserPatch,
)
from app.services.audit_service import client_ip, record_audit

router = APIRouter(prefix="/api/v1/rbac", tags=["rbac"])


@router.get("/roles", response_model=list[RoleOut])
def list_roles(
    user: Annotated[User, Depends(require_permission("rbac.read"))],
) -> list[RoleOut]:
    """List every RBAC role with its permissions."""
    del user
    return [
        RoleOut(
            role=role,
            description=ROLE_DESCRIPTIONS.get(role, ""),
            permissions=sorted(ROLE_PERMISSIONS[role]),
        )
        for role in ROLES
    ]


@router.get("/permissions", response_model=RbacMatrixResponse)
def permission_matrix(
    user: Annotated[User, Depends(require_permission("rbac.read"))],
) -> RbacMatrixResponse:
    """Return the full role/permission matrix and the caller's permissions."""
    return RbacMatrixResponse(
        roles=[
            RoleOut(
                role=role,
                description=ROLE_DESCRIPTIONS.get(role, ""),
                permissions=sorted(ROLE_PERMISSIONS[role]),
            )
            for role in ROLES
        ],
        permissions=list(PERMISSIONS),
        current_role=user.role,
        current_permissions=sorted(permissions_for_role(user.role)),
    )


@router.get("/users", response_model=UserListResponse)
def list_users(
    user: Annotated[User, Depends(require_permission("rbac.read"))],
    db: Annotated[Session, Depends(get_db)],
    tenant_id: Annotated[str | None, Query(max_length=64)] = None,
    role: Annotated[str | None, Query(max_length=32)] = None,
) -> UserListResponse:
    """List users (administrators see all; other roles see their tenant)."""
    query = select(User)
    if user.role != "admin":
        if tenant_id and tenant_id != user.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="دسترسی به داده‌های مستأجر دیگر مجاز نیست",
            )
        tenant_id = user.tenant_id
    if tenant_id:
        query = query.where(User.tenant_id == tenant_id)
    if role:
        query = query.where(User.role == role)
    rows = list(db.scalars(query.order_by(User.id)))
    return UserListResponse(
        items=[UserOut.model_validate(row) for row in rows],
        total=len(rows),
    )


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    request: Request,
    actor: Annotated[User, Depends(require_permission("rbac.manage"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserOut:
    """Create a new dashboard user (admin only)."""
    existing = db.scalar(select(User).where(User.username == body.username))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"نام کاربری «{body.username}» از قبل وجود دارد",
        )
    tenant = db.get(Tenant, body.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"مستأجر «{body.tenant_id}» یافت نشد یا غیرفعال است",
        )
    row = User(
        username=body.username,
        hashed_password=hash_password(body.password),
        role=body.role,
        tenant_id=body.tenant_id,
        is_active=body.is_active,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        action="rbac.user_create",
        actor=actor.username,
        actor_role=actor.role,
        resource_type="user",
        resource_id=str(row.id),
        detail={"username": row.username, "role": row.role, "tenant_id": row.tenant_id},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return UserOut.model_validate(row)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    body: UserPatch,
    request: Request,
    actor: Annotated[User, Depends(require_permission("rbac.manage"))],
    db: Annotated[Session, Depends(get_db)],
) -> UserOut:
    """Update a user's role, tenant, activation state or password."""
    row = db.get(User, user_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="کاربر یافت نشد")
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if "tenant_id" in changes:
        tenant = db.get(Tenant, changes["tenant_id"])
        if tenant is None or not tenant.is_active:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"مستأجر «{changes['tenant_id']}» یافت نشد یا غیرفعال است",
            )
    if row.id == actor.id:
        if changes.get("is_active") is False:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="نمی‌توانید حساب کاربری خود را غیرفعال کنید",
            )
        if "role" in changes and changes["role"] != row.role:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="نمی‌توانید نقش حساب کاربری خود را تغییر دهید",
            )
        if "tenant_id" in changes and changes["tenant_id"] != row.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="نمی‌توانید مستأجر حساب کاربری خود را تغییر دهید",
            )
    if "password" in changes:
        row.hashed_password = hash_password(changes.pop("password"))
    for field, value in changes.items():
        setattr(row, field, value)
    record_audit(
        db,
        action="rbac.user_update",
        actor=actor.username,
        actor_role=actor.role,
        resource_type="user",
        resource_id=str(row.id),
        detail={"username": row.username, "changed": sorted(body.model_fields_set)},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(row)
    return UserOut.model_validate(row)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    request: Request,
    actor: Annotated[User, Depends(require_permission("rbac.manage"))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    """Delete a dashboard user (administrators cannot delete themselves)."""
    row = db.get(User, user_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="کاربر یافت نشد")
    if row.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="نمی‌توانید حساب کاربری خود را حذف کنید",
        )
    record_audit(
        db,
        action="rbac.user_delete",
        actor=actor.username,
        actor_role=actor.role,
        resource_type="user",
        resource_id=str(row.id),
        detail={"username": row.username, "tenant_id": row.tenant_id},
        ip=client_ip(request),
    )
    db.delete(row)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
