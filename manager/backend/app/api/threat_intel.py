"""Threat-intelligence lookup, cache and status endpoints (Phase 5)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_threat_intel_service, require_permission
from app.db.session import get_db
from app.models.advanced import ThreatIntelCache
from app.models.user import User
from app.schemas import (
    ThreatIntelCacheListResponse,
    ThreatIntelCacheOut,
    ThreatIntelLookupRequest,
    ThreatIntelLookupResponse,
    ThreatIntelStatusResponse,
)
from app.services.audit_service import client_ip, record_audit
from app.services.threat_intel_service import ThreatIntelService

router = APIRouter(prefix="/api/v1/threat-intel", tags=["threat-intel"])


@router.get("/status", response_model=ThreatIntelStatusResponse)
def threat_intel_status(
    user: Annotated[User, Depends(require_permission("threat_intel.read"))],
    db: Annotated[Session, Depends(get_db)],
    service: Annotated[ThreatIntelService, Depends(get_threat_intel_service)],
) -> ThreatIntelStatusResponse:
    """Show provider availability and cache statistics."""
    del user
    return ThreatIntelStatusResponse(**service.status(db))


@router.post("/lookup", response_model=ThreatIntelLookupResponse)
def threat_intel_lookup(
    body: ThreatIntelLookupRequest,
    user: Annotated[User, Depends(require_permission("threat_intel.read"))],
    db: Annotated[Session, Depends(get_db)],
    service: Annotated[ThreatIntelService, Depends(get_threat_intel_service)],
) -> ThreatIntelLookupResponse:
    """Enrich an IP/domain/hash/URL from configured threat-intelligence feeds."""
    del user
    return service.lookup(
        db,
        body.indicator,
        sources=list(body.sources) if body.sources else None,
        force=body.force,
    )


@router.get("/cache", response_model=ThreatIntelCacheListResponse)
def threat_intel_cache(
    user: Annotated[User, Depends(require_permission("threat_intel.read"))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ThreatIntelCacheListResponse:
    """List cached provider verdicts, newest first."""
    del user
    total = int(db.scalar(select(func.count()).select_from(ThreatIntelCache)) or 0)
    rows = list(
        db.scalars(
            select(ThreatIntelCache)
            .order_by(ThreatIntelCache.checked_at.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return ThreatIntelCacheListResponse(
        items=[ThreatIntelCacheOut.model_validate(row) for row in rows],
        total=total,
    )


@router.delete("/cache")
def clear_threat_intel_cache(
    request: Request,
    user: Annotated[User, Depends(require_permission("threat_intel.manage"))],
    db: Annotated[Session, Depends(get_db)],
    service: Annotated[ThreatIntelService, Depends(get_threat_intel_service)],
) -> dict[str, int]:
    """Clear every cached threat-intelligence verdict (admin only)."""
    deleted = service.clear_cache(db)
    record_audit(
        db,
        action="threat_intel.cache_clear",
        actor=user.username,
        actor_role=user.role,
        resource_type="threat_intel",
        resource_id="cache",
        detail={"deleted": deleted},
        ip=client_ip(request),
        commit=True,
    )
    return {"deleted": deleted}
