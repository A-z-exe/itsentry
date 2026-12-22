"""MITRE ATT&CK coverage endpoints (Phase 5)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_tenant_id, require_permission
from app.db.session import get_db
from app.models.user import User
from app.schemas import MitreMappingOut, MitreSummaryResponse
from app.services import mitre_service

router = APIRouter(prefix="/api/v1/mitre", tags=["mitre"])


@router.get("/summary", response_model=MitreSummaryResponse)
def mitre_summary(
    user: Annotated[User, Depends(require_permission("mitre.read"))],
    db: Annotated[Session, Depends(get_db)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
) -> MitreSummaryResponse:
    """Return ATT&CK coverage statistics across stored alerts."""
    del user
    return MitreSummaryResponse(**mitre_service.summary(db, tenant_id=tenant_id))


@router.get("/catalog", response_model=list[MitreMappingOut])
def mitre_catalog(
    user: Annotated[User, Depends(require_permission("mitre.read"))],
) -> list[MitreMappingOut]:
    """Return the static event/alert category to ATT&CK technique catalog."""
    del user
    return [MitreMappingOut(**item) for item in mitre_service.catalog()]
