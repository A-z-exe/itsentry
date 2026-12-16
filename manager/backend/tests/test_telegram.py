"""Telegram notifier tests using a fake httpx client (no network)."""

from datetime import datetime
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import Settings
from app.services.telegram import (
    STATUS_DRY_RUN,
    STATUS_FAILED,
    STATUS_SENT,
    STATUS_SKIPPED,
    TelegramNotifier,
    format_alert_message,
)


def _alert(**overrides):
    base = {
        "id": "ALT-20261216-ABCDEF",
        "ts": datetime(2026, 12, 16, 9, 41, 23),
        "severity": "critical",
        "category": "HONEYPOT_TOUCHED",
        "host_id": "PC-ENG-07",
        "user": "ali",
        "detail": {"port": 22, "canary": "ssh"},
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict:
        return self._payload


class _FakeClient:
    def __init__(self, response=None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[dict] = []

    async def post(self, url: str, json: dict, timeout=None):  # noqa: A002
        self.calls.append({"url": url, "json": json, "timeout": timeout})
        if self.error is not None:
            raise self.error
        return self.response


def _configured(**overrides) -> Settings:
    values = {
        "telegram_bot_token": "123:TOKEN",
        "telegram_chat_id": "-100123",
        "telegram_dry_run": False,
    }
    values.update(overrides)
    return Settings(**values)


def test_format_message_contains_fields_and_emoji():
    text = format_alert_message(_alert())
    assert text.startswith("🔴 هشدار Sentinel")
    assert "ALT-20261216-ABCDEF" in text
    assert "HONEYPOT_TOUCHED" in text
    assert "PC-ENG-07" in text
    assert "2026-12-16 09:41:23" in text
    assert '"port": 22' in text
    assert "ali" in text


def test_format_message_unknown_severity_and_truncation():
    long_detail = {"blob": "x" * 5000}
    text = format_alert_message(
        _alert(
            severity="weird",
            user=None,
            ts=None,
            detail=long_detail,
            id="A" * 300,
            host_id="H" * 300,
        )
    )
    assert text.startswith("⚪ هشدار Sentinel")
    assert "…" in text
    detail_line = next(line for line in text.splitlines() if line.startswith("جزئیات:"))
    assert len(detail_line) < 400
    assert "زمان (UTC): -" in text


def test_unconfigured_is_skipped_and_disabled():
    notifier = TelegramNotifier(Settings(telegram_bot_token="", telegram_chat_id=""))
    assert notifier.configured is False
    assert notifier.mode == "disabled"


def test_mode_reports_dry_run_and_configured():
    assert TelegramNotifier(_configured(telegram_dry_run=True)).mode == "dry_run"
    assert TelegramNotifier(_configured()).mode == "configured"


@pytest.mark.asyncio
async def test_send_skipped_when_not_configured():
    fake = _FakeClient(response=_FakeResponse(200, {"ok": True}))
    notifier = TelegramNotifier(Settings(telegram_bot_token="", telegram_chat_id=""), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_SKIPPED
    assert fake.calls == []


@pytest.mark.asyncio
async def test_send_dry_run_does_not_call_network():
    fake = _FakeClient(response=_FakeResponse(200, {"ok": True}))
    notifier = TelegramNotifier(_configured(telegram_dry_run=True), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_DRY_RUN
    assert fake.calls == []


@pytest.mark.asyncio
async def test_send_success():
    fake = _FakeClient(response=_FakeResponse(200, {"ok": True}))
    notifier = TelegramNotifier(_configured(), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_SENT
    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["url"] == "https://api.telegram.org/bot123:TOKEN/sendMessage"
    assert call["json"]["chat_id"] == "-100123"
    assert "هشدار Sentinel" in call["json"]["text"]


@pytest.mark.asyncio
async def test_send_api_rejected_is_failed():
    fake = _FakeClient(response=_FakeResponse(400, {"ok": False}))
    notifier = TelegramNotifier(_configured(), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_FAILED

    fake_ok_false = _FakeClient(response=_FakeResponse(200, {"ok": False}))
    notifier2 = TelegramNotifier(_configured(), client=fake_ok_false)
    assert await notifier2.send_alert(_alert()) == STATUS_FAILED


@pytest.mark.asyncio
async def test_send_network_error_is_failed_and_never_raises():
    fake = _FakeClient(error=httpx.ConnectError("boom"))
    notifier = TelegramNotifier(_configured(), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_FAILED


@pytest.mark.asyncio
async def test_send_invalid_json_is_failed():
    class _BadJson(_FakeResponse):
        def json(self) -> dict:
            raise ValueError("not json")

    fake = _FakeClient(response=_BadJson(200, {}))
    notifier = TelegramNotifier(_configured(), client=fake)
    assert await notifier.send_alert(_alert()) == STATUS_FAILED
