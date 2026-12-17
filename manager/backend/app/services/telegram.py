"""Telegram alert notifications.

Sending never raises: failures are logged and reported via a status string so
that event ingestion is never blocked by an external outage. With
``SENTINEL_TELEGRAM_DRY_RUN=true`` (default) messages are logged only.
"""

import json
import logging
from typing import Any

import httpx

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "warning": "🔵",
}

# Status values persisted on Alert.notification_status
STATUS_SENT = "sent"
STATUS_DRY_RUN = "dry_run"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"

MAX_DETAIL_CHARS = 350
MAX_FIELD_CHARS = 100


def _short(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    text = str(value if value is not None else "-").replace("\n", " ").replace("\r", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_alert_message(alert: Any) -> str:
    """Build a plain-text Persian Telegram message for an alert."""
    emoji = SEVERITY_EMOJI.get(alert.severity, "⚪")
    try:
        detail = json.dumps(alert.detail or {}, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        detail = "{}"
    if len(detail) > MAX_DETAIL_CHARS:
        detail = detail[: MAX_DETAIL_CHARS - 1] + "…"
    ts = alert.ts.strftime("%Y-%m-%d %H:%M:%S") if alert.ts else "-"
    lines = [
        f"{emoji} هشدار Sentinel",
        f"شناسه: {_short(alert.id)}",
        f"دسته: {_short(alert.category)}",
        f"شدت: {_short(alert.severity)}",
        f"سیستم: {_short(alert.host_id)}",
        f"کاربر: {_short(alert.user or '-')}",
        f"زمان (UTC): {ts}",
        f"جزئیات: {detail}",
    ]
    return "\n".join(lines)


class TelegramNotifier:
    """Sends alert messages through the Telegram Bot API."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._client = client

    @property
    def configured(self) -> bool:
        return bool(self._settings.telegram_bot_token and self._settings.telegram_chat_id)

    @property
    def mode(self) -> str:
        """Return ``dry_run``, ``configured`` or ``disabled`` for /health."""
        if not self.configured:
            return "disabled"
        return "dry_run" if self._settings.telegram_dry_run else "configured"

    async def send_text(self, text: str, *, extra: dict[str, Any] | None = None) -> str:
        """Send (or dry-run) a plain-text message; always returns a status string."""
        fields = dict(extra or {})
        if not self.configured:
            return STATUS_SKIPPED
        if self._settings.telegram_dry_run:
            logger.info(
                "Telegram dry-run: message not sent",
                extra={"extra_fields": {**fields, "chars": len(text)}},
            )
            return STATUS_DRY_RUN

        url = f"https://api.telegram.org/bot{self._settings.telegram_bot_token}/sendMessage"
        body = {"chat_id": self._settings.telegram_chat_id, "text": text}
        try:
            if self._client is not None:
                response = await self._client.post(url, json=body, timeout=httpx.Timeout(5.0))
            else:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    response = await client.post(url, json=body)
            ok = response.status_code == 200 and bool(response.json().get("ok"))
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning(
                "Telegram send failed",
                extra={"extra_fields": {**fields, "error": type(exc).__name__}},
            )
            return STATUS_FAILED
        if not ok:
            logger.warning(
                "Telegram API rejected message",
                extra={"extra_fields": {**fields, "status_code": response.status_code}},
            )
            return STATUS_FAILED
        return STATUS_SENT

    async def send_alert(self, alert: Any) -> str:
        """Send (or dry-run) an alert; always returns a notification status."""
        return await self.send_text(
            format_alert_message(alert),
            extra={
                "alert_id": alert.id,
                "category": alert.category,
                "severity": alert.severity,
                "host_id": alert.host_id,
            },
        )
