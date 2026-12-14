"""itsentry server — FastAPI + دریافت رویداد از MQTT + موتور هشدار + بوت تلگرام.

اجرا داخل کانتینر: uvicorn app.main:app
پروسه‌ی تلگرام در همان لوپ asyncio اجرا می‌شود (تک‌پروسه، مناسب زیر ۵۰ هاست).
"""

import asyncio
import json
import logging
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

import paho.mqtt.client as mqtt
from aiogram import Bot, Router, types
from aiogram.client.session import AiohttpSession
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse

from . import alert_engine, audit
from .config import settings
from .db import Session, init_db
from .models import Alert, EventRow, Host

log = logging.getLogger("itsentry")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

# ------------------------------------------------------------------ MQTT ingest

_mqtt_client: mqtt.Client | None = None
_alert_queue: asyncio.Queue = asyncio.Queue()
_loop: asyncio.AbstractEventLoop | None = None


def _mqtt_on_message(client, _usr, msg):
    # topic: itsentry/{host_id}/{type}[/sub]
    parts = msg.topic.split("/")
    if len(parts) < 3 or parts[0] != "itsentry":
        return
    host_id, evt_type = parts[1], parts[2]
    try:
        evt = json.loads(msg.payload.decode() or "{}")
    except json.JSONDecodeError:
        log.warning("invalid JSON from %s", host_id)
        return
    evt.setdefault("host_id", host_id)
    evt.setdefault("type", evt_type)
    evt.setdefault("user", "")
    evt.setdefault("payload", {})

    with Session() as s:
        host = s.get(Host, host_id) or Host(id=host_id, machine=evt.get("host_id"))
        host.is_online = 1
        host.last_seen = datetime.utcnow()
        host.user = evt.get("user") or host.user
        p = evt.get("payload") or {}
        if evt_type == "heartbeat":
            host.machine = p.get("machine") or host.machine
            host.os = p.get("os") or host.os
            host.ip = p.get("ip") or host.ip
        s.merge(host)
        s.add(EventRow(host_id=host_id, type=evt_type, payload=json.dumps(p, ensure_ascii=False)))
        s.commit()

    alert = alert_engine.evaluate(evt, p, host_id, evt.get("user", ""))
    if alert is not None and _loop is not None:
        _loop.call_soon_threadsafe(_alert_queue.put_nowait, alert)


def start_mqtt_ingest():
    global _mqtt_client
    _mqtt_client = mqtt.Client(client_id="itsentry-server")
    _mqtt_client.on_message = _mqtt_on_message
    _mqtt_client.connect(settings.mqtt_url.replace("mqtt://", "").split(":")[0],
                         int(settings.mqtt_url.rsplit(":", 1)[-1]) if ":" in settings.mqtt_url else 1883)
    _mqtt_client.subscribe("itsentry/#")
    _mqtt_client.loop_start()
    threading.Thread(target=lambda: _mqtt_client.loop_forever(), daemon=True).start()
    log.info("MQTT ingest started @ %s", settings.mqtt_url)


def _mark_offline_hosts():
    """هاست‌هایی که heartbeat_time برایشان گذشته را آفلاین علامت می‌زند."""
    cutoff = datetime.utcnow() - timedelta(seconds=settings.heartbeat_timeout_sec)
    with Session() as s:
        rows = s.query(Host).filter(Host.last_seen < cutoff, Host.is_online == 1).all()
        for h in rows:
            h.is_online = 0
            log.warning("host offline: %s", h.id)
        s.commit()


# ------------------------------------------------------------------ Telegram bot

router = Router()


@router.message()
async def cmd_start(message: types.Message):
    await message.answer("🛡️ itsentry SOC bot متصل است. هشدارها همین‌جا ارسال می‌شوند.")


async def _run_telegram():
    if not settings.telegram_bot_token:
        log.warning("ITSENTRY_TELEGRAM_BOT_TOKEN خالی است — اعلان‌ها فقط در لاگ ثبت می‌شوند")
        return
    session = AiohttpSession()
    bot = Bot(token=settings.telegram_bot_token, session=session)
    await bot.set_my_commands([
        {"command": "start", "description": "تأیید اتصال بوت"},
    ])
    from aiogram import Dispatcher
    dp = Dispatcher()
    dp.include_router(router)

    async def _dispatch_alerts():
        while True:
            alert: Alert = await _alert_queue.get()
            text = (
                f"🚨 <b>هشدار itsentry</b>\n"
                f"🏷 {alert.id}\n"
                f"⚠️ شدت: {alert.severity} | دسته: {alert.category}\n"
                f"💻 سیستم: {alert.host_id} | 👤 کاربر: {alert.user or '؟'}\n"
                f"📝 {alert.ai_summary}\n"
                f"🕒 {alert.ts:%Y-%m-%d %H:%M:%S} UTC"
            )
            if settings.telegram_chat_id:
                try:
                    await bot.send_message(settings.telegram_chat_id, text)
                except Exception as e:
                    log.error("telegram send failed: %s", e)
            else:
                log.info("no chat_id set — alert text: %s", text)

    tasks = [asyncio.create_task(dp.start_polling(bot)),
             asyncio.create_task(_dispatch_alerts())]
    await asyncio.gather(*tasks)


# ------------------------------------------------------------------ FastAPI app


async def _offline_loop():
    while True:
        await asyncio.sleep(60)
        try:
            asyncio.get_running_loop().run_in_executor(None, _mark_offline_hosts)
        except Exception as e:
            log.warning("offline check: %s", e)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _loop
    _loop = asyncio.get_running_loop()
    init_db()
    start_mqtt_ingest()
    asyncio.create_task(_offline_loop())
    if settings.telegram_bot_token:
        asyncio.create_task(_run_telegram())
    yield
    if _mqtt_client:
        _mqtt_client.loop_stop()


app = FastAPI(title="itsentry", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health():
    ok, _ = audit.verify_chain()
    return {"status": "ok", "audit_chain_valid": ok}


@app.get("/api/hosts")
def list_hosts():
    with Session() as s:
        rows = s.query(Host).order_by(Host.id).all()
        return [
            {
                "id": h.id, "machine": h.machine, "os": h.os, "user": h.user,
                "ip": h.ip, "online": bool(h.is_online),
                "last_seen": h.last_seen.isoformat() if h.last_seen else None,
            }
            for h in rows
        ]


@app.get("/api/alerts")
def list_alerts(limit: int = Query(50, le=500), category: str | None = None):
    with Session() as s:
        q = s.query(Alert).order_by(Alert.ts.desc()).limit(limit)
        if category:
            q = q.filter(Alert.category == category)
        from .models import alert_to_dict
        return [alert_to_dict(a) for a in q.all()]


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: str):
    with Session() as s:
        a = s.get(Alert, alert_id)
        if not a:
            return JSONResponse({"error": "not found"}, status_code=404)
        a.acknowledged = 1
        s.commit()
    audit.record("alert.acknowledged", {"alert_id": alert_id})
    return {"ok": True, "alert_id": alert_id}


@app.get("/api/events")
def list_events(host_id: str | None = None, limit: int = Query(100, le=1000)):
    with Session() as s:
        q = s.query(EventRow).order_by(EventRow.id.desc()).limit(limit)
        if host_id:
            q = q.filter(EventRow.host_id == host_id)
        return [
            {"id": e.id, "ts": e.ts.isoformat(), "host_id": e.host_id,
             "type": e.type, "payload": json.loads(e.payload or "{}")}
            for e in q.all()
        ]


@app.get("/api/audit/verify")
def verify_audit():
    ok, count = audit.verify_chain()
    return {"chain_valid": ok, "rows": count}


# TODO فاز ۳: live-response (POST /api/hosts/{id}/screen|console) — با آدیت و واترمارک
@app.post("/api/hosts/{host_id}/isolate")
def isolate_host(host_id: str):
    """فاز ۰: ثبت در audit؛ فاز ۲: ارسال دستور امضادار به آژان (WFP block)."""
    audit.record("host.isolate_requested", {"host_id": host_id})
    return {"ok": True, "note": "فاز ۲: ارسال دستور امضادار WFP به آژان"}
