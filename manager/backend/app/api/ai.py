"""AI assistant endpoints: incident summaries, daily report, chat and anomalies."""

from datetime import date
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_llm, get_notifier
from app.core.config import Settings, get_settings
from app.core.utils import utcnow
from app.db.session import get_db
from app.models.alert import Alert
from app.models.user import User
from app.schemas import (
    AIStatusResponse,
    AnomalyListResponse,
    AnomalyOut,
    AnomalyScanResponse,
    ChatRequest,
    ChatResponse,
    DailyReportOut,
    IncidentSummaryRequest,
    IncidentSummaryResponse,
)
from app.services.ai_service import (
    build_chat_context,
    chat_with_assistant,
    generate_daily_report,
    load_incident_events,
    summarize_incident,
)
from app.services.anomaly_service import list_anomaly_rows, scan_anomalies
from app.services.llm import LLMClient, LLMError
from app.services.telegram import TelegramNotifier

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


@router.get("/status", response_model=AIStatusResponse)
def ai_status(
    user: Annotated[User, Depends(get_current_user)],
    llm: Annotated[LLMClient, Depends(get_llm)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AIStatusResponse:
    """Report the active AI provider and anomaly/report settings (no secrets)."""
    del user
    info = llm.status()
    return AIStatusResponse(
        provider=info["provider"],
        enabled=info["enabled"],
        model=info["model"],
        base_url=info["base_url"],
        api_key_configured=info["api_key_configured"],
        anomaly={
            "enabled": settings.anomaly_enabled,
            "method": settings.anomaly_method_name,
            "interval_sec": settings.anomaly_interval_sec,
            "min_samples": settings.anomaly_min_samples,
            "threshold": settings.anomaly_zscore_threshold,
        },
        daily_report={
            "enabled": settings.daily_report_enabled,
            "hour_utc": settings.daily_report_hour_utc,
        },
    )


@router.post("/incidents/{alert_id}/summary", response_model=IncidentSummaryResponse)
def incident_summary(
    alert_id: str,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    llm: Annotated[LLMClient, Depends(get_llm)],
    body: Annotated[IncidentSummaryRequest | None, Body()] = None,
) -> IncidentSummaryResponse:
    """Return (and cache on the alert) an AI summary of the incident."""
    del user
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="هشدار پیدا نشد")
    force = bool(body.force) if body is not None else False
    if alert.ai_summary and not force:
        return IncidentSummaryResponse(
            alert_id=alert.id,
            summary=alert.ai_summary,
            provider="cached",
            model="",
            cached=True,
            events_considered=0,
            generated_at=utcnow(),
        )
    events = load_incident_events(db, alert)
    result = summarize_incident(events, alert, llm=llm, now=utcnow())
    alert.ai_summary = result.summary
    db.commit()
    return IncidentSummaryResponse(
        alert_id=alert.id,
        summary=result.summary,
        provider=result.provider,
        model=result.model,
        cached=False,
        events_considered=result.events_considered,
        generated_at=result.generated_at,
    )


@router.get("/reports/daily", response_model=DailyReportOut)
def daily_report(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    llm: Annotated[LLMClient, Depends(get_llm)],
    settings: Annotated[Settings, Depends(get_settings)],
    report_date: Annotated[date | None, Query(alias="date")] = None,
) -> DailyReportOut:
    """Daily report for ``date`` (UTC, default yesterday) with stats and narrative."""
    del user
    report = generate_daily_report(db, day=report_date, llm=llm, settings=settings, now=utcnow())
    return DailyReportOut(**report)


@router.post("/chat", response_model=ChatResponse)
def assistant_chat(
    body: ChatRequest,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    llm: Annotated[LLMClient, Depends(get_llm)],
) -> ChatResponse:
    """Ask the AI assistant a question, optionally grounded in a platform snapshot."""
    del user
    if not llm.enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ارائه‌دهنده هوش مصنوعی فعال نیست؛ SENTINEL_AI_PROVIDER را تنظیم کنید",
        )
    context = build_chat_context(db) if body.use_context else None
    try:
        result = chat_with_assistant(llm, body.message, history=body.history, context=context)
    except LLMError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"ارتباط با ارائه‌دهنده هوش مصنوعی ناموفق بود: {exc}",
        ) from exc
    return ChatResponse(
        reply=result.reply,
        provider=result.provider,
        model=result.model,
        used_context=result.used_context,
    )


@router.post("/anomalies/scan", response_model=AnomalyScanResponse)
async def scan_traffic_anomalies(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    notifier: Annotated[TelegramNotifier, Depends(get_notifier)],
) -> AnomalyScanResponse:
    """Run one deterministic anomaly scan over stored ``network.sample`` events."""
    del user
    if not settings.anomaly_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="تشخیص ناهنجاری غیرفعال است"
        )
    summary = await scan_anomalies(db, settings=settings, notifier=notifier, now=utcnow())
    return AnomalyScanResponse(
        hosts_scanned=summary.hosts_scanned,
        scanned_events=summary.scanned_events,
        anomalies_created=summary.anomalies_created,
        alerts_created=summary.alerts_created,
    )


@router.get("/anomalies", response_model=AnomalyListResponse)
def list_anomalies(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    alert_id: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AnomalyListResponse:
    """List detected traffic anomalies (newest first)."""
    del user
    rows, total = list_anomaly_rows(
        db, host_id=host_id, alert_id=alert_id, limit=limit, offset=offset
    )
    return AnomalyListResponse(
        items=[AnomalyOut.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


__all__ = ["router"]
