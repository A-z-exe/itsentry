"""Shared pytest fixtures. Environment is configured before importing the app."""

import os
import tempfile
from collections.abc import Generator
from pathlib import Path

import pytest

_TMP_DIR = Path(tempfile.mkdtemp(prefix="sentinel_backend_test_")).as_posix()
os.environ["SENTINEL_DATABASE_URL"] = f"sqlite:///{_TMP_DIR}/test.db"
os.environ["SENTINEL_JWT_SECRET"] = "test-jwt-secret-0123456789abcdef0123456789abcdef"
os.environ["SENTINEL_ADMIN_USERNAME"] = "admin"
os.environ["SENTINEL_ADMIN_PASSWORD"] = "admin-test-password"
os.environ["SENTINEL_AGENT_API_KEY"] = "test-agent-key"
os.environ["SENTINEL_TELEGRAM_BOT_TOKEN"] = ""
os.environ["SENTINEL_TELEGRAM_CHAT_ID"] = ""
os.environ["SENTINEL_TELEGRAM_DRY_RUN"] = "true"
os.environ["SENTINEL_TRAFFIC_SPIKE_MB_MIN"] = "10"
os.environ["SENTINEL_TRAFFIC_WINDOW_SEC"] = "60"
os.environ["SENTINEL_ALERT_COOLDOWN_SEC"] = "60"
os.environ["SENTINEL_HEARTBEAT_TIMEOUT_SEC"] = "120"
os.environ["SENTINEL_SWEEPER_INTERVAL_SEC"] = "3600"
os.environ["SENTINEL_LOG_LEVEL"] = "WARNING"
os.environ["SENTINEL_ENV"] = "test"
os.environ["SENTINEL_AI_PROVIDER"] = "disabled"
os.environ["SENTINEL_OPENAI_API_KEY"] = ""
os.environ["SENTINEL_ANOMALY_ENABLED"] = "true"
os.environ["SENTINEL_ANOMALY_METHOD"] = "hybrid"
os.environ["SENTINEL_ANOMALY_INTERVAL_SEC"] = "3600"
os.environ["SENTINEL_ANOMALY_MIN_SAMPLES"] = "10"
os.environ["SENTINEL_ANOMALY_ZSCORE_THRESHOLD"] = "3.5"
os.environ["SENTINEL_DAILY_REPORT_ENABLED"] = "false"
os.environ["SENTINEL_DAILY_REPORT_CHECK_SEC"] = "3600"
os.environ["SENTINEL_RESPONSE_ENABLED"] = "true"
os.environ["SENTINEL_ACTION_CONFIRMATION_TTL_SEC"] = "300"
os.environ["SENTINEL_ACTION_DELIVERY_TTL_SEC"] = "3600"
os.environ["SENTINEL_ACTION_CONFIRM_REQUIRED_KINDS"] = (
    "kill_process,network_isolate,quarantine_file,screen_capture"
)
os.environ["SENTINEL_PLAYBOOK_ENABLED"] = "true"
os.environ["SENTINEL_MAX_ACTION_RESULT_BYTES"] = "2000000"
os.environ["SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS"] = "4000"
os.environ["SENTINEL_THREAT_INTEL_ENABLED"] = "false"
os.environ["SENTINEL_ABUSEIPDB_API_KEY"] = ""
os.environ["SENTINEL_VIRUSTOTAL_API_KEY"] = ""
os.environ["SENTINEL_YARA_ENABLED"] = "true"
os.environ["SENTINEL_COMPLIANCE_ENABLED"] = "true"
os.environ["SENTINEL_COMPLIANCE_ORG_NAME"] = "Sentinel Security"
os.environ["SENTINEL_MULTI_TENANT_ENABLED"] = "true"
os.environ["SENTINEL_DEFAULT_TENANT_ID"] = "default"
os.environ["SENTINEL_DEFAULT_TENANT_NAME"] = "Default Tenant"

from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.core.utils import utcnow  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app, seed_admin  # noqa: E402
from app.models.agent import Agent  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.anomaly import Anomaly  # noqa: E402
from app.models.event import Event  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.llm import LLMClient  # noqa: E402
from app.services.telegram import TelegramNotifier  # noqa: E402
from app.services.tenant_service import seed_default_tenant  # noqa: E402
from app.services.threat_intel_service import ThreatIntelService  # noqa: E402
from app.services.ws_hub import ActionHub  # noqa: E402

TEST_AGENT_KEY = "test-agent-key"
TEST_ADMIN_USER = "admin"
TEST_ADMIN_PASSWORD = "admin-test-password"


@pytest.fixture(autouse=True)
def _clean_state() -> Generator[None, None, None]:
    """Fresh schema + seeded admin + default engine/notifier for every test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    seed_default_tenant(get_settings())
    seed_admin(get_settings())
    app.state.alert_engine.reset()
    app.state.notifier = TelegramNotifier(get_settings())
    app.state.llm = LLMClient(get_settings())
    app.state.action_hub = ActionHub()
    app.state.threat_intel = ThreatIntelService(get_settings())
    yield


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def settings() -> Settings:
    return get_settings()


@pytest.fixture
def db_session() -> Generator:
    with SessionLocal() as session:
        yield session


@pytest.fixture
def admin_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": TEST_ADMIN_USER, "password": TEST_ADMIN_PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture
def analyst_headers(client: TestClient) -> dict[str, str]:
    with SessionLocal() as db:
        db.add(
            User(
                username="analyst",
                hashed_password=hash_password("analyst-test-password"),
                role="analyst",
                is_active=True,
                created_at=utcnow(),
            )
        )
        db.commit()
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst", "password": "analyst-test-password"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.fixture
def agent_headers() -> dict[str, str]:
    return {"X-Agent-Key": TEST_AGENT_KEY}


def make_heartbeat(host_id: str = "PC-TEST-01", **overrides: object) -> dict:
    payload = {
        "host_id": host_id,
        "machine": host_id,
        "os": "windows",
        "os_ver": "10.0.22631",
        "ip": "10.0.0.42",
        "uptime_sec": 1000,
        "agent_version": "0.1.0",
        "user": "ali",
    }
    payload.update(overrides)
    return payload


def register_agent(
    client: TestClient,
    headers: dict[str, str],
    host_id: str = "PC-TEST-01",
    **overrides: object,
) -> dict:
    resp = client.post(
        "/api/v1/agents/heartbeat",
        json=make_heartbeat(host_id, **overrides),
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def send_events(
    client: TestClient,
    headers: dict[str, str],
    host_id: str,
    events: list[dict],
):
    return client.post(
        "/api/v1/agents/events",
        json={"host_id": host_id, "events": events},
        headers=headers,
    )


__all__ = [
    "Agent",
    "Alert",
    "Anomaly",
    "Event",
    "SessionLocal",
    "TEST_ADMIN_PASSWORD",
    "TEST_ADMIN_USER",
    "TEST_AGENT_KEY",
    "app",
    "make_heartbeat",
    "register_agent",
    "send_events",
]
