# Sentinel API (v1)

مبنای مسیر: `http://<server>:8000` · مستندات تعاملی: `/docs` (Swagger) و `/redoc`.

## احراز هویت

| نوع | روش | توضیح |
|---|---|---|
| کاربر (Dashboard) | `Authorization: Bearer <user JWT>` | از `POST /api/v1/auth/login`؛ `scope: "user"` |
| Agent | `X-Agent-Key: <SENTINEL_AGENT_API_KEY>` یا `Authorization: Bearer <agent JWT>` | توکن Agent از `POST /api/v1/agents/token`؛ `scope: "agent"` و محدود به `host_id` |

- توکن کاربر فقط روی مسیرهای کاربر (🔒) پذیرفته می‌شود و توکن Agent فقط روی مسیرهای ingest (heartbeat/events). استفاده از توکن Agent روی مسیر کاربر یا برعکس با `401` رد می‌شود.
- در حالت توکن Agent اگر `host_id` درخواست با `host_id` داخل توکن متفاوت باشد پاسخ `403` است.
- ارسال رویداد برای Agentی که هنوز heartbeat نداده است (در حالت توکن Agent) `404` برمی‌گرداند؛ ابتدا heartbeat بفرستید.

### `POST /api/v1/auth/login`
ورودی JSON:
```json
{ "username": "admin", "password": "<password>" }
```
پاسخ `200`:
```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 3600,
  "user": { "id": 1, "username": "admin", "role": "admin", "is_active": true }
}
```
خطاها: `401` اطلاعات ورود نادرست / کاربر غیرفعال · `422` ورودی نامعتبر.
توکن حاوی claimهای `sub` (نام کاربری)، `uid`، `role`، `scope="user"`، `iat`، `exp` است.

### `GET /api/v1/auth/me` 🔒 کاربر
پاسخ: `{ "id": 1, "username": "admin", "role": "admin", "is_active": true }`

### `POST /api/v1/agents/token`
ورودی: `{ "host_id": "PC-ENG-07", "api_key": "<SENTINEL_AGENT_API_KEY>" }`
پاسخ: `{ "access_token": "<agent jwt>", "token_type": "bearer", "expires_in": 3600 }`
توکن کوتاه‌عمر و مقید به `host_id` است (`scope: "agent"`, claim `host_id`). خطا: `401` کلید نامعتبر، `422` ورودی نامعتبر (`host_id` باید الگوی `HostId` را داشته باشد).

## Agent ingest

### `POST /api/v1/agents/heartbeat` (Agent)
هدر: `X-Agent-Key` یا Bearer توکن Agent (در حالت توکن، `host_id` باید با توکن یکی باشد).
```json
{
  "host_id": "PC-ENG-07",
  "machine": "PC-ENG-07",
  "os": "windows",
  "os_ver": "10.0.22631",
  "ip": "10.0.0.42",
  "uptime_sec": 83421,
  "agent_version": "0.1.0"
}
```
پاسخ `200`:
```json
{ "ok": true, "host_id": "PC-ENG-07", "server_time": "2026-12-16T09:41:22+00:00", "next_heartbeat_sec": 30 }
```
فیلد اختیاری `user` (نام کاربر فعال سیستم) هم پذیرفته می‌شود. `next_heartbeat_sec` برابر `SENTINEL_HEARTBEAT_TIMEOUT_SEC // 4` است (پیش‌فرض ۳۰ ثانیه).
Agent جدید در `agents` ساخته (upsert) و `last_seen`/`is_online=true` به‌روزرسانی می‌شود. Agent بعد از `SENTINEL_HEARTBEAT_TIMEOUT_SEC` بدون heartbeat «آفلاین» محسوب می‌شود (هم محاسبه lazily در پاسخ Agentها و هم sweeper پس‌زمینه هر `SENTINEL_SWEEPER_INTERVAL_SEC`).

### `POST /api/v1/agents/events` (Agent)
```json
{
  "host_id": "PC-ENG-07",
  "events": [
    {
      "ts": "2026-12-16T09:41:22Z",
      "type": "network.sample",
      "payload": {
        "total_conns": 42,
        "bytes_sent_delta": 12582912,
        "bytes_recv_delta": 2048,
        "listening_ports": 5,
        "top": [{ "pid": 1234, "name": "chrome.exe", "conns": 12, "remotes": ["1.2.3.4:443"] }]
      }
    },
    {
      "type": "process.suspicious",
      "payload": { "pid": 4321, "name": "powershell.exe", "cmdline": "powershell -enc ...", "username": "CORP\\ali", "risk_score": 2 }
    }
  ]
}
```
- تعداد رویدادها: `1..100` در هر درخواست · `type` با الگوی `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]+)+$` · `timestamp` اختیاری ISO-8601 (naive → UTC).
- پاسخ `200`:
```json
{ "accepted": 2, "alerts_created": [ { "id": "ALT-20261216-A1B2C3", "category": "TRAFFIC_SPIKE", "severity": "warning" } ] }
```
- خطاها: `401` (Agent احراز نشده)، `403` (host_id با توکن ناسازگار)، `404` (Agent ناشناخته در حالت توکن؛ ابتدا heartbeat بفرستید)، `422` (اعتبارسنجی).
- هر رویداد پس از ذخیره به Alert Engine داده می‌شود؛ `alerts_created` فقط هشدارهای تازه‌ساخته‌شده را برمی‌گرداند (هشدارهای در حال cooldown یا رویدادهای بدون قانون در آن نیستند).

## خواندن داده‌ها (کاربر 🔒)

### `GET /api/v1/agents`
پارامترها: `status=online|offline` (اختیاری)، `search` (روی host_id/machine/user/os)، `limit` (پیش‌فرض 100، حداکثر 500)، `offset`.
```json
{
  "items": [
    {
      "id": "PC-ENG-07", "machine": "PC-ENG-07", "os": "windows", "os_ver": "10.0.22631",
      "ip": "10.0.0.42", "user": "ali", "agent_version": "0.1.0",
      "first_seen": "2026-12-16T09:00:00+00:00", "last_seen": "2026-12-16T09:41:22+00:00",
      "online": true, "seconds_since_seen": 12, "events_24h": 143, "open_alerts": 1
    }
  ],
  "total": 1
}
```

### `GET /api/v1/agents/{host_id}`
جزئیات یک Agent (همان فیلدهای `AgentOut`) به‌همراه `recent_events` (۱۰ رویداد آخر) و `active_alerts` (هشدارهای تأییدنشده، حداکثر ۲۰ مورد، جدیدترین اول). `404` اگر Agent وجود نداشته باشد.
```json
{
  "id": "PC-ENG-07", "machine": "PC-ENG-07", "os": "windows", "online": true,
  "seconds_since_seen": 12, "events_24h": 143, "open_alerts": 1,
  "recent_events": [ { "id": 101, "ts": "...", "host_id": "PC-ENG-07", "type": "network.sample", "payload": {}, "user": "ali" } ],
  "active_alerts": [ { "id": "ALT-20261216-A1B2C3", "severity": "warning", "category": "TRAFFIC_SPIKE", "...": "..." } ]
}
```

### `GET /api/v1/events`
پارامترها: `host_id`، `type`، `since` (ISO-8601)، `until` (ISO-8601)، `limit` (پیش‌فرض 100، حداکثر 1000)، `offset`، `order=desc|asc`.
```json
{
  "items": [
    { "id": 101, "ts": "2026-12-16T09:41:22+00:00", "host_id": "PC-ENG-07", "type": "network.sample", "payload": { } }
  ],
  "total": 1, "limit": 100, "offset": 0
}
```

### `GET /api/v1/alerts`
پارامترها: `severity=critical|high|medium|low|warning`، `category`، `host_id`، `acknowledged=true|false`، `since`، `limit` (پیش‌فرض 50، حداکثر 500)، `offset`.
```json
{
  "items": [
    {
      "id": "ALT-20261216-A1B2C3", "ts": "2026-12-16T09:41:23+00:00", "severity": "warning",
      "category": "TRAFFIC_SPIKE", "host_id": "PC-ENG-07", "user": "ali",
      "detail": { "window_sec": 60, "total_bytes": 24117248, "threshold_mb": 100 },
      "ai_summary": "[dry-run] ...", "acknowledged": false, "acknowledged_at": null,
      "notification_status": "dry_run"
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

### `POST /api/v1/alerts/{alert_id}/ack` 🔒 کاربر
پاسخ `200`: `{ "ok": true, "alert": { ... } }` · `404` اگر پیدا نشود.

### `GET /api/v1/stats/overview` 🔒 کاربر
```json
{
  "agents": { "total": 3, "online": 2, "offline": 1 },
  "events": { "last_24h": 512, "total": 2200 },
  "alerts": { "open": 4, "critical": 1, "high": 1, "medium": 1, "warning": 1 },
  "timeline": [ { "ts": "2026-12-16T09:00:00+00:00", "events": 12, "alerts": 1 } ]
}
```

### `GET /health`
بدون احراز هویت: `{ "status": "ok", "version": "0.1.0", "database": "ok", "telegram": "dry_run" | "configured" | "disabled" }`

## کدهای خطا
بدنه خطاهای FastAPI: `{ "detail": "..." }`. برای `422` لیست خطاهای اعتبارسنجی در `detail` برمی‌گردد. خطاهای غیرمنتظره به‌صورت `500` با پیام عمومی و ثبت stack trace در لاگ JSON سرور پاسخ داده می‌شوند.

## قوانین هشدار فاز ۱

| دسته | شدت | شرط |
|---|---|---|
| `TRAFFIC_SPIKE` | `warning` | مجموع `bytes_sent_delta` رویدادهای `network.sample` یک هاست در ۶۰ ثانیه ≥ `SENTINEL_TRAFFIC_SPIKE_MB_MIN` مگابایت |
| `SUSPICIOUS_PROC` | `medium` | رویداد `process.suspicious` |
| `FIM_VIOLATION` | `high` | رویداد `fim.event` |
| `HONEYPOT_TOUCHED` | `critical` | رویداد `honeypot.touch` |
| `PANEL_ACCESS_ATTEMPT` | `critical` | رویداد `policy.violation` |

همه هشدارها با cooldown پیش‌فرض ۶۰ ثانیه به‌ازای `(host_id, category)` ساخته می‌شوند.

## فازهای بعدی (طرح)
- فاز ۲: `/api/v1/rules` (CRUD)، `/api/v1/alerts` توسعه‌یافته · فاز ۳: `/api/v1/ai/incidents/{id}/summary`، `/api/v1/ai/chat` · فاز ۴: `/api/v1/agents/{id}/actions` + WebSocket `/ws/agents/{id}` + `/api/v1/playbooks` · فاز ۵: `/api/v1/threat-intel`، `/api/v1/compliance/report`، `/api/v1/yara/rules`.
