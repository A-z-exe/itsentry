"""Compliance summaries and PDF report endpoints (Phase 5)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import get_tenant_id, require_permission
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.user import User
from app.schemas import (
    ComplianceControlOut,
    ComplianceFrameworkOut,
    ComplianceMetrics,
    ComplianceReportRequest,
    ComplianceSummaryResponse,
)
from app.services import compliance_service
from app.services.audit_service import client_ip, record_audit

router = APIRouter(prefix="/api/v1/compliance", tags=["compliance"])

Framework = Literal["iso27001", "gdpr"]


@router.get("/frameworks", response_model=list[ComplianceFrameworkOut])
def list_frameworks(
    user: Annotated[User, Depends(require_permission("compliance.read"))],
    settings: Annotated[Settings, Depends(get_settings)],
) -> list[ComplianceFrameworkOut]:
    """List supported compliance frameworks."""
    del user
    return [
        ComplianceFrameworkOut(
            id=fw_id,
            name=meta["name"],
            description=meta["description"],
            controls_count=(
                len(compliance_service._ISO_CONTROLS)
                if fw_id == "iso27001"
                else len(compliance_service._GDPR_CONTROLS)
            ),
        )
        for fw_id, meta in compliance_service.FRAMEWORKS.items()
    ]


@router.get("/summary", response_model=ComplianceSummaryResponse)
def compliance_summary(
    user: Annotated[User, Depends(require_permission("compliance.read"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    framework: Annotated[Framework, Query()] = "iso27001",
    since: Annotated[datetime | None, Query()] = None,
    until: Annotated[datetime | None, Query()] = None,
) -> ComplianceSummaryResponse:
    """Return compliance controls, live metrics and a score."""
    del user
    data = compliance_service.compliance_summary(
        db,
        settings,
        framework=framework,
        since=since,
        until=until,
        tenant_id=tenant_id,
    )
    return ComplianceSummaryResponse(
        framework=data["framework"],
        framework_name=data["framework_name"],
        organization=data["organization"],
        generated_at=data["generated_at"],
        controls=[ComplianceControlOut(**item) for item in data["controls"]],
        metrics=ComplianceMetrics(**data["metrics"]),
        compliance_score=data["compliance_score"],
    )


@router.post("/report")
def compliance_report(
    body: ComplianceReportRequest,
    request: Request,
    user: Annotated[User, Depends(require_permission("compliance.generate"))],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    tenant_id: Annotated[str, Depends(get_tenant_id)],
) -> Response:
    """Generate a PDF compliance report (ISO 27001 or GDPR)."""
    data = compliance_service.compliance_summary(
        db,
        settings,
        framework=body.framework,
        since=body.since,
        until=body.until,
        tenant_id=tenant_id,
    )
    pdf = compliance_service.build_compliance_pdf(data)
    record_audit(
        db,
        action="compliance.report_generate",
        actor=user.username,
        actor_role=user.role,
        resource_type="compliance",
        resource_id=data["framework"],
        detail={
            "framework": data["framework"],
            "tenant_id": tenant_id,
            "bytes": len(pdf),
            "score": data["compliance_score"],
        },
        ip=client_ip(request),
        commit=True,
    )
    filename = f"sentinel-{data['framework']}-compliance.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
