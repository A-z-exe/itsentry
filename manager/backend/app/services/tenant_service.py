"""Tenant bootstrap and serialization helpers (Phase 5)."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.agent import Agent
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas import TenantOut


def seed_default_tenant(settings: Settings) -> bool:
    """Ensure the configured default tenant exists."""
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        if db.get(Tenant, settings.default_tenant_id) is not None:
            return False
        db.add(
            Tenant(
                id=settings.default_tenant_id,
                name=settings.default_tenant_name,
                description="Default workspace created during bootstrap",
                is_active=True,
            )
        )
        db.commit()
    return True


def tenant_to_out(db: Session, tenant: Tenant) -> TenantOut:
    """Serialize a tenant with agent and user counts."""
    agents = int(
        db.scalar(select(func.count()).select_from(Agent).where(Agent.tenant_id == tenant.id)) or 0
    )
    users = int(
        db.scalar(select(func.count()).select_from(User).where(User.tenant_id == tenant.id)) or 0
    )
    return TenantOut(
        id=tenant.id,
        name=tenant.name,
        description=tenant.description,
        is_active=tenant.is_active,
        created_at=tenant.created_at,
        agents_count=agents,
        users_count=users,
    )


__all__ = ["seed_default_tenant", "tenant_to_out"]
