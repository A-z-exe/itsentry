"""Sentinel Manager FastAPI application factory."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text

from app import __version__
from app.api import (
    actions,
    agents,
    ai,
    alerts,
    audit,
    auth,
    compliance,
    events,
    mitre,
    playbooks,
    rbac,
    rules,
    stats,
    tenants,
    threat_intel,
    yara,
)
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.engines.alert_engine import build_engine_from_settings
from app.models.user import User
from app.schemas import HealthResponse
from app.services.agent_service import sweep_offline_agents
from app.services.ai_service import DailyReportScheduler
from app.services.anomaly_service import scan_anomalies
from app.services.llm import build_llm_client
from app.services.playbook_service import seed_default_playbooks
from app.services.rule_service import seed_default_rules, sync_engine_rules
from app.services.telegram import TelegramNotifier
from app.services.tenant_service import seed_default_tenant
from app.services.threat_intel_service import ThreatIntelService
from app.services.ws_hub import ActionHub
from app.services.yara_service import seed_default_yara_rules

logger = logging.getLogger(__name__)

DEFAULT_ADMIN_PASSWORD = "change-me-admin-password"


def seed_admin(settings: Settings) -> bool:
    """Create the bootstrap admin user when the users table is empty."""
    with SessionLocal() as db:
        if db.scalar(select(User.id).limit(1)) is not None:
            return False
        admin = User(
            username=settings.admin_username,
            hashed_password=hash_password(settings.admin_password),
            role="admin",
            tenant_id=settings.default_tenant_id,
            is_active=True,
        )
        db.add(admin)
        db.commit()
    if settings.admin_password == DEFAULT_ADMIN_PASSWORD:
        logger.warning(
            "Bootstrap admin uses the default password; change SENTINEL_ADMIN_PASSWORD immediately"
        )
    logger.info(
        "Bootstrap admin created", extra={"extra_fields": {"username": settings.admin_username}}
    )
    return True


async def _offline_sweeper(interval_sec: int, timeout_sec: int) -> None:
    """Periodically mark silent agents as offline."""
    while True:
        await asyncio.sleep(max(1, interval_sec))
        try:
            updated = await asyncio.to_thread(_sweep_once, timeout_sec)
            if updated:
                logger.info(
                    "Agents marked offline",
                    extra={"extra_fields": {"count": updated}},
                )
        except Exception:  # pragma: no cover - defensive background loop
            logger.exception("Offline sweeper iteration failed")


def _sweep_once(timeout_sec: int) -> int:
    with SessionLocal() as db:
        return sweep_offline_agents(db, timeout_sec)


async def _anomaly_sweeper(app: FastAPI, interval_sec: int) -> None:
    """Periodically scan stored ``network.sample`` events for traffic anomalies."""
    while True:
        await asyncio.sleep(max(1, interval_sec))
        try:
            cfg: Settings = app.state.settings
            if not cfg.anomaly_enabled:
                continue
            with SessionLocal() as db:
                summary = await scan_anomalies(
                    db, settings=cfg, notifier=app.state.notifier, hub=app.state.action_hub
                )
            if summary.anomalies_created:
                logger.info(
                    "Anomaly scan created alerts",
                    extra={
                        "extra_fields": {
                            "anomalies": summary.anomalies_created,
                            "hosts": summary.hosts_scanned,
                        }
                    },
                )
        except Exception:  # pragma: no cover - defensive background loop
            logger.exception("Anomaly scan iteration failed")


async def _daily_report_loop(app: FastAPI, scheduler: DailyReportScheduler, check_sec: int) -> None:
    """Periodically check whether the daily report is due and send it."""
    while True:
        await asyncio.sleep(max(1, check_sec))
        try:
            scheduler.notifier = app.state.notifier
            await scheduler.maybe_send_daily_report()
        except Exception:  # pragma: no cover - defensive background loop
            logger.exception("Daily report iteration failed")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        Base.metadata.create_all(bind=engine)
        seed_default_tenant(cfg)
        seed_admin(cfg)
        app.state.action_hub.bind_loop(asyncio.get_running_loop())
        with SessionLocal() as db:
            seed_default_rules(db)
            sync_engine_rules(db, app.state.alert_engine)
            seed_default_playbooks(db)
            seed_default_yara_rules(db)
            db.commit()
        sweeper = asyncio.create_task(
            _offline_sweeper(cfg.sweeper_interval_sec, cfg.heartbeat_timeout_sec)
        )
        anomaly_task = asyncio.create_task(_anomaly_sweeper(app, cfg.anomaly_interval_sec))
        scheduler = DailyReportScheduler(
            settings=cfg,
            session_factory=SessionLocal,
            llm_factory=lambda: app.state.llm,
            notifier=app.state.notifier,
        )
        report_task = asyncio.create_task(
            _daily_report_loop(app, scheduler, cfg.daily_report_check_sec)
        )
        tasks = (sweeper, anomaly_task, report_task)
        try:
            yield
        finally:
            app.state.action_hub.bind_loop(None)
            for task in tasks:
                task.cancel()
            for task in tasks:
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title="Sentinel Manager API",
        description="پلتفرم امنیت سازمانی Sentinel — EDR + SIEM + Honeypot",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.alert_engine = build_engine_from_settings(cfg)
    app.state.notifier = TelegramNotifier(cfg)
    app.state.llm = build_llm_client(cfg)
    app.state.action_hub = ActionHub()
    app.state.threat_intel = ThreatIntelService(cfg)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth.router)
    app.include_router(auth.agent_auth_router)
    app.include_router(agents.router)
    app.include_router(events.router)
    app.include_router(alerts.router)
    app.include_router(rules.router)
    app.include_router(stats.router)
    app.include_router(ai.router)
    app.include_router(actions.router)
    app.include_router(actions.agent_router)
    app.include_router(actions.ws_router)
    app.include_router(playbooks.router)
    app.include_router(audit.router)
    app.include_router(threat_intel.router)
    app.include_router(yara.router)
    app.include_router(compliance.router)
    app.include_router(mitre.router)
    app.include_router(rbac.router)
    app.include_router(tenants.router)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled server error",
            extra={"extra_fields": {"path": request.url.path, "method": request.method}},
        )
        return JSONResponse(status_code=500, content={"detail": "خطای داخلی سرور"})

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        """Liveness/readiness probe (no authentication)."""
        database = "ok"
        try:
            with SessionLocal() as db:
                db.execute(text("SELECT 1"))
        except Exception:
            database = "error"
        notifier: TelegramNotifier = app.state.notifier
        return HealthResponse(
            status="ok" if database == "ok" else "degraded",
            version=__version__,
            database=database,
            telegram=notifier.mode,
        )

    return app


app = create_app()
