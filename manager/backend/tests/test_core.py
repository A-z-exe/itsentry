"""Unit tests for core helpers: security, utils, config and logging."""

import json
import logging
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import Settings
from app.core.logging import JsonFormatter, log_event
from app.core.security import (
    TokenError,
    create_access_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.core.utils import normalize_utc, utcnow


def test_password_hash_and_verify():
    hashed = hash_password("s3cret-pass")
    assert hashed != "s3cret-pass"
    assert verify_password("s3cret-pass", hashed) is True
    assert verify_password("wrong", hashed) is False
    assert verify_password("x", "not-a-bcrypt-hash") is False


def test_create_access_token_rejects_unknown_scope():
    with pytest.raises(ValueError):
        create_access_token("someone", scope="root")


def test_token_roundtrip_and_claims():
    token = create_access_token("ali", scope="agent", host_id="PC-1")
    payload = decode_token(token)
    assert payload["sub"] == "ali"
    assert payload["scope"] == "agent"
    assert payload["host_id"] == "PC-1"


def test_decode_token_reports_errors():
    with pytest.raises(TokenError):
        decode_token("garbage")
    expired = create_access_token("ali", scope="user", uid=1, expires_minutes=-5)
    with pytest.raises(TokenError):
        decode_token(expired)
    # Signed with another secret
    other = Settings(jwt_secret="another-secret-0123456789abcdef0123456789abcdef")
    foreign = create_access_token("ali", scope="user", uid=1, settings=other)
    with pytest.raises(TokenError):
        decode_token(foreign)


def test_decode_token_rejects_unknown_scope_claim():
    import jwt

    settings = Settings()
    token = jwt.encode(
        {"sub": "x", "scope": "root", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    with pytest.raises(TokenError):
        decode_token(token, settings)


def test_normalize_utc_and_utcnow():
    assert normalize_utc(None) is None
    naive = datetime(2026, 1, 1, 10, 0, 0)
    assert normalize_utc(naive) == naive
    aware = datetime(2026, 1, 1, 13, 30, 0, tzinfo=timezone(timedelta(hours=3, minutes=30)))
    assert normalize_utc(aware) == datetime(2026, 1, 1, 10, 0, 0)
    assert utcnow().tzinfo is None


def test_settings_properties_and_production_flag():
    cfg = Settings(
        env="production",
        cors_origins="http://a.test, ,http://b.test",
        suspicious_processes="nc.exe, Ncat ,mimikatz.exe",
    )
    assert cfg.is_production is True
    assert cfg.cors_origin_list == ["http://a.test", "http://b.test"]
    assert cfg.suspicious_process_list == ["nc.exe", "ncat", "mimikatz.exe"]
    assert Settings().is_production is False


def test_json_formatter_includes_extra_and_exception():
    formatter = JsonFormatter()
    try:
        raise RuntimeError("kaboom")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            "test.logger", logging.ERROR, __file__, 1, "failed %s", ("now",), sys.exc_info()
        )
    record.extra_fields = {"host": "PC-1"}  # type: ignore[attr-defined]
    data = json.loads(formatter.format(record))
    assert data["level"] == "ERROR"
    assert data["logger"] == "test.logger"
    assert data["message"] == "failed now"
    assert data["host"] == "PC-1"
    assert "RuntimeError: kaboom" in data["exc_info"]
    assert "ts" in data


def test_log_event_is_safe_when_extra_fields_reserved(caplog):
    logger = logging.getLogger("sentinel.test")
    with caplog.at_level(logging.INFO, logger="sentinel.test"):
        log_event(logger, logging.INFO, "hello", count=2)
    assert caplog.records
    assert caplog.records[-1].getMessage() == "hello"
