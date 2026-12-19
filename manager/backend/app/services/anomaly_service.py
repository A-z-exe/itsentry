"""Database-backed traffic anomaly scanning for ``network.sample`` events.

The scan is stateless and idempotent: for every host the latest
``anomaly_max_samples`` samples inside the lookback window (relative to the
host's newest sample) are replayed in chronological order. The first
``anomaly_min_samples`` samples seed the baseline; every later sample is scored
against the baseline of normal samples only. Already-detected events are
skipped via the unique ``anomalies.event_id`` column, so repeated scans never
produce duplicate anomalies or alerts.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.utils import utcnow
from app.engines.alert_engine import make_alert_id
from app.engines.anomaly import AnomalyResult, detect_anomaly, extract_features
from app.models.alert import Alert
from app.models.anomaly import Anomaly
from app.models.event import Event
from app.services.telegram import TelegramNotifier

logger = logging.getLogger(__name__)

NETWORK_SAMPLE_EVENT = "network.sample"
ANOMALY_ALERT_CATEGORY = "TRAFFIC_ANOMALY"
ANOMALY_ALERT_SEVERITY = "high"
ANOMALY_RULE_ID = "ai-traffic-anomaly"


@dataclass(frozen=True)
class ScanSummary:
    """Counters returned by a single anomaly scan pass."""

    hosts_scanned: int = 0
    scanned_events: int = 0
    anomalies_created: int = 0
    alerts_created: int = 0


def _host_events(db: Session, host_id: str, settings: Settings) -> list[Event]:
    """Recent ``network.sample`` events for one host in chronological order."""
    newest = db.scalar(
        select(func.max(Event.ts)).where(
            Event.host_id == host_id, Event.type == NETWORK_SAMPLE_EVENT
        )
    )
    if newest is None:
        return []
    statement = select(Event).where(Event.host_id == host_id, Event.type == NETWORK_SAMPLE_EVENT)
    if settings.anomaly_lookback_hours > 0:
        cutoff = newest - timedelta(hours=settings.anomaly_lookback_hours)
        statement = statement.where(Event.ts >= cutoff)
    rows = list(
        db.scalars(
            statement.order_by(Event.ts.desc(), Event.id.desc()).limit(
                max(1, settings.anomaly_max_samples)
            )
        )
    )
    rows.reverse()
    return rows


def _anomaly_detail(event: Event, result: AnomalyResult, features: dict[str, float]) -> dict:
    return {
        "event_id": event.id,
        "method": result.method,
        "score": result.score,
        "reasons": list(result.reasons),
        "features": features,
        "rule_id": ANOMALY_RULE_ID,
        "rule_name": "تشخیص ناهنجاری ترافیک (AI)",
    }


def _plan_host(
    db: Session,
    host_id: str,
    settings: Settings,
) -> tuple[int, list[tuple[Event, AnomalyResult, dict[str, float]]]]:
    """Replay one host's samples; return (scored_events, anomaly_candidates)."""
    events = _host_events(db, host_id, settings)
    if not events:
        return 0, []
    event_ids = [event.id for event in events]
    existing = set(db.scalars(select(Anomaly.event_id).where(Anomaly.event_id.in_(event_ids))))
    min_samples = max(2, settings.anomaly_min_samples)
    baseline_cap = max(min_samples, settings.anomaly_baseline_max)
    baseline: list[dict[str, float]] = []
    scored = 0
    candidates: list[tuple[Event, AnomalyResult, dict[str, float]]] = []
    for event in events:
        if event.id in existing:
            continue
        features = extract_features(event.payload)
        if len(baseline) < min_samples:
            baseline.append(features)
            continue
        scored += 1
        result = detect_anomaly(
            features,
            baseline,
            method=settings.anomaly_method_name,
            threshold=settings.anomaly_zscore_threshold,
        )
        if result.is_anomaly:
            candidates.append((event, result, features))
        else:
            baseline.append(features)
            if len(baseline) > baseline_cap:
                baseline = baseline[-baseline_cap:]
    return scored, candidates


async def scan_anomalies(
    db: Session,
    *,
    settings: Settings | None = None,
    notifier: TelegramNotifier | None = None,
    now: datetime | None = None,
    hub: Any = None,
) -> ScanSummary:
    """Scan stored ``network.sample`` events and persist new anomalies + alerts."""
    cfg = settings or get_settings()
    detected_at = now or utcnow()
    host_ids = list(
        db.scalars(
            select(Event.host_id)
            .where(Event.type == NETWORK_SAMPLE_EVENT)
            .distinct()
            .order_by(Event.host_id.asc())
        )
    )
    hosts_scanned = 0
    scanned_events = 0
    anomalies_created = 0
    alerts_created = 0
    for host_id in host_ids:
        hosts_scanned += 1
        scored, candidates = _plan_host(db, host_id, cfg)
        scanned_events += scored
        if not candidates:
            continue
        # Skip events that already have an alert/anomaly (defensive; unique index).
        candidate_ids = [event.id for event, _, _ in candidates]
        already = set(
            db.scalars(select(Anomaly.event_id).where(Anomaly.event_id.in_(candidate_ids)))
        )
        for event, result, features in candidates:
            if event.id in already:
                continue
            alert = Alert(
                id=make_alert_id(event.ts),
                ts=event.ts,
                severity=ANOMALY_ALERT_SEVERITY,
                category=ANOMALY_ALERT_CATEGORY,
                host_id=host_id,
                user=event.user,
                detail=_anomaly_detail(event, result, features),
                notification_status="pending",
            )
            db.add(alert)
            anomaly = Anomaly(
                event_id=event.id,
                host_id=host_id,
                ts=event.ts,
                detected_at=detected_at,
                method=result.method,
                score=result.score,
                features=features,
                reasons=list(result.reasons),
                alert_id=alert.id,
                created_at=detected_at,
            )
            db.add(anomaly)
            db.flush()
            alert.detail = {**alert.detail, "anomaly_id": anomaly.id}
            if notifier is not None:
                alert.notification_status = await notifier.send_alert(alert)
            from app.services.playbook_service import run_matching_playbooks

            run_matching_playbooks(db, alert=alert, settings=cfg, now=detected_at, hub=hub)
            anomalies_created += 1
            alerts_created += 1
        db.flush()
    if anomalies_created:
        db.commit()
        logger.info(
            "Traffic anomalies detected",
            extra={
                "extra_fields": {
                    "anomalies": anomalies_created,
                    "hosts": hosts_scanned,
                    "method": cfg.anomaly_method_name,
                }
            },
        )
    return ScanSummary(
        hosts_scanned=hosts_scanned,
        scanned_events=scanned_events,
        anomalies_created=anomalies_created,
        alerts_created=alerts_created,
    )


def list_anomaly_rows(
    db: Session,
    *,
    host_id: str | None = None,
    alert_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Anomaly], int]:
    """Return anomalies newest-first plus the filtered total."""
    filters: list[Any] = []
    if host_id:
        filters.append(Anomaly.host_id == host_id)
    if alert_id:
        filters.append(Anomaly.alert_id == alert_id)
    total = db.scalar(select(func.count()).select_from(Anomaly).where(*filters)) or 0
    rows = list(
        db.scalars(
            select(Anomaly)
            .where(*filters)
            .order_by(Anomaly.ts.desc(), Anomaly.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return rows, int(total)


__all__ = [
    "ANOMALY_ALERT_CATEGORY",
    "ANOMALY_ALERT_SEVERITY",
    "ANOMALY_RULE_ID",
    "NETWORK_SAMPLE_EVENT",
    "ScanSummary",
    "list_anomaly_rows",
    "scan_anomalies",
]
