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
    },
    {
      "type": "fim.event",
      "payload": { "path": "/etc/passwd", "action": "modified", "hash": "<sha256>", "previous_hash": "<sha256>", "size": 2048, "sensitive": true }
    },
    {
      "type": "honeypot.touch",
      "payload": { "port": 22, "service": "ssh", "source_ip": "10.0.0.9", "source_port": 51422, "banner": "SSH-2.0-OpenSSH_9.6\r\n", "bytes": 24, "username": "root" }
    },
    {
      "type": "network.connection",
      "payload": { "source_ip": "10.0.0.9", "port": 1001, "local_port": 443, "protocol": "tcp", "scan_detected": false }
    }
  ]
}
```
- رویدادهای فاز ۲: `fim.event` (تغییر فایل با `hash`/`previous_hash` SHA-256 و پرچم `sensitive`)، `honeypot.touch` (اتصال به پورت جعلی همراه با service/banner/username)، `network.connection` (هر اتصال تازه‌ی `(source_ip, port)`؛ پرچم `scan_detected` فقط اطلاع‌رسانی است و تشخیص نهایی با قانون آستانه‌ای سمت سرور است).
- قوانین به‌صورت پیش‌فرض هنگام بالا آمدن سرور در جدول `rules` seed و به موتور تشخیص sync می‌شوند (قابل تغییر از API قوانین).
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
بدون احراز هویت: `{ "status": "ok", "version": "1.0.0", "database": "ok", "telegram": "dry_run" | "configured" | "disabled" }`

## کدهای خطا
بدنه خطاهای FastAPI: `{ "detail": "..." }`. برای `422` لیست خطاهای اعتبارسنجی در `detail` برمی‌گردد. خطاهای غیرمنتظره به‌صورت `500` با پیام عمومی و ثبت stack trace در لاگ JSON سرور پاسخ داده می‌شوند.

## قوانین تشخیص (Rule Engine) — فاز ۲

همه مسیرهای زیر نیازمند JWT کاربر (🔒) هستند. هر تغییر (ایجاد/ویرایش/حذف/import/reset) بلافاصله موتور تشخیص در حال اجرا را sync می‌کند؛ نیازی به ری‌استارت نیست. قوانین پیش‌فرض در `app/engines/default_rules.yaml` قرار دارند و هنگام اولین استارت (یا `POST /reset`) در جدول `rules` نوشته می‌شوند.

### سند قانون

```json
{
  "id": "port-scan",
  "name": "Port Scan",
  "description": "بیش از ۱۰ پورت متمایز از یک مبدأ در ۵ ثانیه",
  "enabled": true,
  "event_type": "network.connection",
  "category": "PORT_SCAN",
  "severity": "high",
  "kind": "threshold",
  "priority": 25,
  "conditions": [{ "field": "protocol", "operator": "equals", "value": "tcp" }],
  "cooldown_sec": 0,
  "aggregate": "distinct",
  "field": "port",
  "group_by": "source_ip",
  "operator": "gt",
  "threshold": 10,
  "window_sec": 5
}
```

| فیلد | توضیح |
|---|---|
| `id` | الگوی `^[a-z][a-z0-9_-]{1,63}$` (در `PUT` باید با `{rule_id}` مسیر یکی باشد) |
| `name`, `description` | نام و توضیح قانون |
| `enabled` | فعال/غیرفعال |
| `event_type` | نوع رویداد با نقطه (مثل `fim.event`) |
| `category` | دسته هشدار، الگوی `^[A-Z][A-Z0-9_]{1,63}$` |
| `severity` | `low` / `medium` / `warning` / `high` / `critical` (ترتیب نمایش: critical > high > medium > warning > low) |
| `kind` | `match` (تطبیق مستقیم شرط‌ها) یا `threshold` (پنجره لغزان) |
| `priority` | عدد صحیح `-1000..1000`؛ ترتیب ارزیابی نزولی بر اساس priority و سپس id |
| `conditions` | حداکثر ۱۰ شرط؛ عملگرها: `equals, not_equals, contains, not_contains, startswith, endswith, regex, in, not_in, gt, gte, lt, lte, exists, not_exists`؛ `case_sensitive` اختیاری |
| `cooldown_sec` | اختیاری؛ اگر > ۰ باشد جایگزین `SENTINEL_ALERT_COOLDOWN_SEC` برای این قانون می‌شود |
| `aggregate` | فقط `threshold`: `distinct` (تعداد مقادیر متمایز `field`)، `count` (تعداد رویدادها) یا `sum` (مجموع `field`) |
| `field`, `group_by` | فقط `threshold`: فیلد تجمیع و فیلد گروه‌بندی (مثل `source_ip`)؛ در `count` فیلد می‌تواند خالی باشد |
| `operator`, `threshold`, `threshold_mb` | فقط `threshold`: عملگرهای `gt, gte, lt, lte`؛ برای `sum` می‌توان به‌جای `threshold` از `threshold_mb` (مگابایت) استفاده کرد |
| `window_sec` | فقط `threshold`: طول پنجره لغزان (ثانیه، > ۰) |

جزئیات هشدار ساخته‌شده (`detail`) در قوانین `match` برابر payload رویداد به‌همراه `rule_id` و `rule_name` است. در قوانین `threshold` فیلدهای `window_sec`، `samples`، `operator`، و در صورت گروه‌بندی `group`/`group_by` اضافه می‌شوند و بسته به `aggregate`: `distinct` → `distinct_count`, `threshold`, `values` (حداکثر ۵۰ مقدار)؛ `sum` → `total_bytes` و `threshold_mb` (یا `threshold`)؛ `count` → `count` و `threshold`.

### مسیرها

| متد و مسیر | توضیح |
|---|---|
| `GET /api/v1/rules` | لیست قوانین به ترتیب ارزیابی؛ فیلترهای اختیاری `enabled=true|false`، `event_type`، `severity`. پاسخ: `{ "items": [RuleOut...], "total": n }` |
| `POST /api/v1/rules` | ایجاد قانون جدید؛ پاسخ `201` با `RuleOut`؛ `409` اگر id تکراری باشد |
| `GET /api/v1/rules/export?format=yaml|json` | خروجی سند قوانین: `{ "format": "yaml", "content": "rules:\n  - ..." }` (پیش‌فرض `yaml`) |
| `POST /api/v1/rules/import` | ورودی `{ "content": "...", "format": "auto"|"yaml"|"json", "replace": false }`؛ فرمت `auto` با تلاش YAML سپس JSON تشخیص می‌دهد. پاسخ `{ "imported": n, "rules": [...] }`؛ سند نامعتبر → `422`. با `replace=true` قوانین قبلی (از جمله built-inها) با سند جدید جایگزین می‌شوند |
| `POST /api/v1/rules/reset` | بازگردانی قوانین پیش‌فرض built-in؛ پاسخ `{ "ok": true, "rules": [...] }` |
| `GET /api/v1/rules/{rule_id}` | یک قانون؛ `404` اگر نباشد |
| `PUT /api/v1/rules/{rule_id}` | جایگزینی کامل قانون (id در بدنه باید با مسیر یکی باشد، وگرنه `422`) |
| `PATCH /api/v1/rules/{rule_id}` | ویرایش جزئی: `name`, `description`, `enabled`, `severity`, `priority`, `conditions`؛ نتیجه با تعریف فعلی merge و کامل اعتبارسنجی می‌شود |
| `DELETE /api/v1/rules/{rule_id}` | حذف قانون؛ پاسخ `204` بدون بدنه؛ `404` اگر نباشد |

`RuleOut`:
```json
{
  "id": "sensitive-file-change", "name": "Sensitive File Change", "description": "...",
  "enabled": true, "event_type": "fim.event", "category": "SENSITIVE_FILE_CHANGE",
  "severity": "critical", "kind": "match", "priority": 30, "is_builtin": true,
  "conditions": [{ "field": "sensitive", "operator": "equals", "value": true, "case_sensitive": false }],
  "definition": { "...": "سند کامل قانون" },
  "created_at": "2026-12-17T00:00:00+00:00", "updated_at": "2026-12-17T00:00:00+00:00"
}
```

قالب سند YAML/JSON: یک لیست از قوانین یا شیء `{ "rules": [ ... ] }`. خطاهای YAML/JSON نامعتبر یا نقض اعتبارسنجی با `detail` فارسی و کد `422` برگردانده می‌شوند. سند با `yaml.safe_load` خوانده می‌شود (بدون اجرای کد).

### قوانین پیش‌فرض (فاز ۲)

| id | دسته | شدت | نوع | شرط |
|---|---|---|---|---|
| `sensitive-file-change` | `SENSITIVE_FILE_CHANGE` | `critical` | match | `fim.event` با `sensitive == true` |
| `file-integrity-change` | `FIM_VIOLATION` | `high` | match | `fim.event` با `sensitive != true` |
| `suspicious-process` | `SUSPICIOUS_PROC` | `medium` | match | `process.suspicious` |
| `honeypot-touch` | `HONEYPOT_TOUCHED` | `critical` | match | `honeypot.touch` |
| `panel-access-attempt` | `PANEL_ACCESS_ATTEMPT` | `critical` | match | `policy.violation` |
| `port-scan` | `PORT_SCAN` | `high` | threshold | `network.connection`، `distinct port` گروه‌بندی `source_ip`، `> 10` در پنجره ۵ ثانیه |
| `traffic-spike` | `TRAFFIC_SPIKE` | `warning` | threshold | `network.sample`، `sum bytes_sent_delta`، `>= SENTINEL_TRAFFIC_SPIKE_MB_MIN` مگابایت در `SENTINEL_TRAFFIC_WINDOW_SEC` ثانیه |

- ترتیب ارزیابی: `sensitive-file-change` (30)، `honeypot-touch` (30)، `panel-access-attempt` (30)، `port-scan` (25)، `file-integrity-change` (20)، `suspicious-process` (20)، `traffic-spike` (10).
- cooldown: مقدار `cooldown_sec` قانون اگر > ۰ باشد، وگرنه `SENTINEL_ALERT_COOLDOWN_SEC`؛ به‌ازای `(host_id, category)`.
- پنجره‌های لغزان در حافظه نگهداری می‌شوند؛ ری‌استارت سرور آن‌ها را خالی می‌کند.

## هوش مصنوعی و تشخیص ناهنجاری — فاز ۳

همه مسیرهای زیر نیازمند JWT کاربر (🔒) هستند. ارائه‌دهنده LLM با `SENTINEL_AI_PROVIDER` انتخاب می‌شود: `disabled` (پیش‌فرض، بدون تماس خارجی)، `openai` (یا هر endpoint سازگار با OpenAI) یا `ollama`. کلید API هرگز در پاسخ‌ها یا لاگ‌ها برگردانده نمی‌شود.

### `GET /api/v1/ai/status`
وضعیت ارائه‌دهنده و تنظیمات ناهنجاری/گزارش روزانه (بدون هیچ secret):
```json
{
  "provider": "openai", "enabled": true, "model": "gpt-4o-mini",
  "base_url": "https://api.openai.com/v1", "api_key_configured": true,
  "anomaly": { "enabled": true, "method": "hybrid", "interval_sec": 60, "min_samples": 12, "threshold": 3.5 },
  "daily_report": { "enabled": false, "hour_utc": 7 }
}
```
در حالت `disabled` مقادیر `model` و `base_url` برابر `null` و `enabled=false` هستند.

### `POST /api/v1/ai/incidents/{alert_id}/summary`
خلاصه حادثه بر اساس هشدار و رویدادهای مرتبط همان میزبان در بازه اطراف زمان هشدار. بدنه اختیاری: `{ "force": false }`.
```json
{
  "alert_id": "ALT-20261216-A1B2C3", "summary": "…", "provider": "openai",
  "model": "gpt-4o-mini", "cached": false, "events_considered": 16,
  "generated_at": "2026-12-16T10:00:00+00:00"
}
```
- نتیجه در `alert.ai_summary` ذخیره می‌شود؛ فراخوانی بعدی بدون `force` همان مقدار را با `provider: "cached"`، `model: ""`، `cached: true` و `events_considered: 0` برمی‌گرداند و LLM را صدا نمی‌زند.
- با `force: true` خلاصه دوباره تولید و جایگزین می‌شود.
- اگر LLM غیرفعال یا در دسترس نباشد، خلاصه قالبی فارسی با `provider: "fallback"` و `model: ""` برمی‌گردد (خطا نمی‌دهد).
- `404` با `detail: "هشدار پیدا نشد"` اگر هشدار وجود نداشته باشد.

### `GET /api/v1/ai/reports/daily?date=YYYY-MM-DD`
گزارش یک روز کامل UTC (پیش‌فرض: دیروز). پاسخ `DailyReportOut`:
```json
{
  "date": "2026-12-16", "generated_at": "2026-12-17T07:00:00+00:00",
  "provider": "openai", "model": "gpt-4o-mini", "narrative": "…",
  "stats": {
    "date": "2026-12-16",
    "events": { "total": 25, "active_hosts": 1, "by_type": { "network.sample": 25 }, "by_host": { "PC-01": 25 }, "timeline": [ { "hour": 0, "events": 0, "alerts": 0 } ] /* 24 entries: hour 0..23 */ },
    "alerts": { "total": 1, "open": 1, "acknowledged": 0, "by_severity": { "high": 1 }, "by_category": { "TRAFFIC_ANOMALY": 1 } },
    "anomalies": { "total": 1, "by_host": { "PC-01": 1 } },
    "agents": { "total": 1 }
  }
}
```
`narrative` از LLM تولید می‌شود و در نبود آن/خطای LLM، متن قالبی فارسی با `provider: "fallback"` است. `stats` همیشه از دیتابیس محاسبه می‌شود. تاریخ نامعتبر → `422`.

### `POST /api/v1/ai/chat`
بدنه (فقط همین فیلدها مجاز است):
```json
{ "message": "وضعیت امنیتی چیست؟", "history": [ { "role": "user", "content": "سلام" } ], "use_context": true }
```
- `message`: ۱ تا ۴۰۰۰ نویسه · `history`: حداکثر ۲۰ پیام با `role` در `user|assistant` و `content` ۱ تا ۲۰۰۰ نویسه (۱۰ پیام آخر برای LLM ارسال می‌شود) · `use_context`: پیش‌فرض `true`؛ در صورت true یک snapshot از پلتفرم (Agentها، هشدارهای باز، ناهنجاری‌ها، آمار ۲۴ ساعته) داخل بلوک داده نامعتمد به system prompt اضافه می‌شود.
```json
{ "reply": "…", "provider": "openai", "model": "gpt-4o-mini", "used_context": true }
```
- `503` اگر ارائه‌دهنده فعال نباشد: `"ارائه‌دهنده هوش مصنوعی فعال نیست؛ SENTINEL_AI_PROVIDER را تنظیم کنید"`.
- `502` اگر تماس با LLM شکست بخورد: `"ارتباط با ارائه‌دهنده هوش مصنوعی ناموفق بود: {علت}"`.

### `POST /api/v1/ai/anomalies/scan`
اجرای یک اسکن قطعی (deterministic) روی رویدادهای `network.sample` ذخیره‌شده. پاسخ:
```json
{ "hosts_scanned": 1, "scanned_events": 13, "anomalies_created": 1, "alerts_created": 1 }
```
- برای هر میزبان نمونه‌های `network.sample` در پنجره `SENTINEL_ANOMALY_LOOKBACK_HOURS` (نسبت به جدیدترین نمونه) به ترتیب زمانی بازپخش می‌شوند؛ baseline تا رسیدن به `SENTINEL_ANOMALY_MIN_SAMPLES` ساخته می‌شود و نمونه‌های ناهنجار به baseline اضافه نمی‌شوند.
- روش‌ها: `zscore`، `isolation_forest` (Isolation Forest پیاده‌سازی‌شده در پایتون خالص با seed ثابت) یا `hybrid` (پیش‌فرض؛ OR منطقی دو روش). ویژگی‌ها: `bytes_sent_delta`, `bytes_recv_delta`, `total_conns`, `listening_ports`.
- برای هر ناهنجاری جدید رکورد `anomalies` و یک هشدار با `category: "TRAFFIC_ANOMALY"`، `severity: "high"` و `detail.rule_id: "ai-traffic-anomaly"` ساخته می‌شود (اعلان تلگرام طبق حالت notifier).
- اسکن idempotent است: هر `event_id` فقط یک بار ثبت می‌شود؛ اسکن مجدد `anomalies_created: 0` می‌دهد.
- `409` اگر `SENTINEL_ANOMALY_ENABLED=false` باشد: `"تشخیص ناهنجاری غیرفعال است"`.
- علاوه بر مسیر دستی، یک task پس‌زمینه هر `SENTINEL_ANOMALY_INTERVAL_SEC` ثانیه (پس از اولین انتظار) همین اسکن را اجرا می‌کند.

### `GET /api/v1/ai/anomalies`
پارامترها: `host_id`، `alert_id`، `limit` (۱ تا ۲۰۰، پیش‌فرض ۵۰)، `offset`. جدیدترین اول:
```json
{
  "items": [
    {
      "id": 1, "event_id": 25, "host_id": "PC-01",
      "ts": "2026-12-16T10:24:00+00:00", "detected_at": "2026-12-16T10:25:00+00:00",
      "method": "hybrid", "score": 22078.03,
      "features": { "bytes_sent_delta": 950000.0, "bytes_recv_delta": 1000.0, "total_conns": 250.0, "listening_ports": 3.0 },
      "reasons": ["…"], "alert_id": "ALT-20261216-8E339E"
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

### هشدارهای ناهنجاری
هشدارهای ساخته‌شده با `GET /api/v1/alerts?category=TRAFFIC_ANOMALY` قابل دریافت‌اند؛ `detail` شامل `event_id, method, score, reasons, features, rule_id, rule_name, anomaly_id` است. متن خلاصه AI پس از تولید در فیلد `ai_summary` همان هشدار دیده می‌شود.

## پاسخ به حادثه (Response) — فاز ۴

همه مسیرهای این بخش نیازمند JWT کاربر (🔒) هستند مگر آن‌که با «Agent» مشخص شده باشند. تغییرات (ایجاد/تأیید/لغو/صدور مجدد توکن اقدام، ایجاد/ویرایش/حذف/import/reset/اجرای پلی‌بوک و تغییر قوانین) فقط برای نقش `admin` مجاز است؛ کاربر `analyst` دسترسی خواندنی دارد و روی این مسیرها و `GET /api/v1/audit` پاسخ `403` با `detail: "این عملیات فقط برای مدیران مجاز است"` می‌گیرد. مسیرهای Agent با `X-Agent-Key` یا Agent JWT (مقید به همان `host_id`) احراز هویت می‌شوند.

### انواع اقدام و پارامترها

| `kind` | حساس (تأیید دو مرحله‌ای) | پارامترها | توضیح |
|---|---|---|---|
| `kill_process` | ✅ | `pid` (عدد صحیح ۴ تا ۲۱۴۷۴۸۳۶۴۷، الزامی)، `name` (اختیاری، حداکثر ۲۵۵)، `force` (بولین اختیاری) | خاتمه پردازه روی Agent |
| `network_isolate` | ✅ | `allow_manager` (بولین)، `reason` (حداکثر ۲۵۵) | قطع شبکه میزبان (نیازمند گیت Agent) |
| `network_restore` | — | — | بازگردانی شبکه |
| `screen_capture` | ✅ | `monitor` (۰ تا ۱۶)، `format` (`png`/`jpeg`)، `max_width` (۶۴ تا ۱۶۳۸۴) | تصویر صفحه (نیازمند Pillow) |
| `quarantine_file` | ✅ | `path` (الزامی، حداکثر ۱۰۲۴)، `reason` (اختیاری، حداکثر ۲۵۵) | انتقال فایل به قرنطینه |
| `restore_file` | — | `quarantine_id` (الزامی، حداکثر ۱۲۸) | بازگردانی فایل از قرنطینه |

- پارامترهای اضافی/نامعتبر یا نوع ناشناخته → `422` (اعتبارسنجی Pydantic) یا `400` (خطای `ActionParamError` در سرویس)؛ پارامترهای رشته‌ای trim می‌شوند و `params` پاک‌سازی‌شده ذخیره می‌شود.
- لیست حساس پیش‌فرض با `SENTINEL_ACTION_CONFIRM_REQUIRED_KINDS` قابل تغییر است (پیش‌فرض `kill_process,network_isolate,quarantine_file,screen_capture`).
- با `SENTINEL_RESPONSE_ENABLED=false` ایجاد اقدام (دستی یا از پلی‌بوک) با `400` (`response actions are disabled`) رد می‌شود.

### چرخه وضعیت اقدام

```
pending_confirmation ──confirm(توکن درست)──► pending ──agent pending──► delivered ──نتیجه──► completed | failed
        │                                     │
        ├─ cancel ─► cancelled                ├─ cancel ─► cancelled
        └─ انقضای مهلت تأیید ─► expired       └─ انقضای مهلت تحویل ─► expired
```

- اقدامات حساس در وضعیت `pending_confirmation` ساخته می‌شوند و توکن یک‌بارمصرف (۳۲ بایت تصادفی `secrets.token_urlsafe(24)`) فقط یک بار در پاسخ ایجاد یا صدور مجدد برگردانده می‌شود. در دیتابیس فقط SHA-256 توکن ذخیره می‌شود و توکن هرگز در `ActionOut`، push وب‌سوکت، رویدادها یا لاگ‌ها نمی‌آید.
- اقدامات غیرحساس مستقیماً `pending` می‌شوند و `confirmation_token: null` برمی‌گردانند.
- مهلت تأیید `SENTINEL_ACTION_CONFIRMATION_TTL_SEC` (پیش‌فرض ۳۰۰ ثانیه) و مهلت تحویل `SENTINEL_ACTION_DELIVERY_TTL_SEC` (پیش‌فرض ۳۶۰۰ ثانیه) است. اقدامات منقضی در اولین لیست/تأیید/تحویل/ثبت نتیجه به `expired` تبدیل می‌شوند.
- صدور مجدد توکن (`POST /{id}/confirmation-token`) توکن قبلی را باطل می‌کند (هش جایگزین می‌شود) و فقط روی اقدام در وضعیت `pending_confirmation` مجاز است؛ در غیر این صورت `409`.
- `confirm` روی اقدام `cancelled`/`completed`/`expired` یا هر وضعیت غیرمنتظر `409` می‌دهد؛ توکن اشتباه/کهنه/منقضی‌شده `400` (`کد تأیید نامعتبر است`)؛ اگر مهلت تأیید در لحظه تأیید گذشته باشد اقدام `expired` شده و `409` برمی‌گردد. اقدام `pending_confirmation` که مهلتش گذشته باشد نیز در `confirm` ابتدا `expired` و سپس `409` می‌شود.
- `cancel` فقط از وضعیت‌های `pending_confirmation` یا `pending` مجاز است (`409` در غیر این صورت) و توکن تأیید را پاک می‌کند.

### `ActionOut` (نمای اقدام)

```json
{
  "id": "act_3f9c2a7b1d4e5f60", "host_id": "PC-ENG-07", "kind": "kill_process",
  "params": { "pid": 1234, "name": "notepad.exe" },
  "status": "completed", "source": "manual",
  "alert_id": "ALT-20261219-A1B2C3", "playbook_id": null, "playbook_run_id": null,
  "requested_by": "admin", "requested_role": "admin",
  "confirmed_by": "admin", "confirmed_at": "2026-12-19T10:00:05+00:00",
  "created_at": "2026-12-19T10:00:00+00:00",
  "delivered_at": "2026-12-19T10:00:07+00:00", "completed_at": "2026-12-19T10:00:08+00:00",
  "expires_at": "2026-12-19T11:00:00+00:00", "confirmation_expires_at": null,
  "result": { "pid": 1234, "name": "notepad.exe", "terminated": true, "dry_run": false },
  "error": null
}
```

- `source`: `manual` (ساخت دستی) یا `playbook`. `requested_by`: نام کاربر سازنده یا `system` (برای playbook). `confirmed_by`: نام کاربر تأییدکننده یا `playbook:auto_approve` (برای اقدامات حساس پلی‌بوک با `auto_approve=true`).
- `params` در اقدامات پلی‌بوک پس از رندر تمپلیت ذخیره می‌شود.

### مسیرهای اقدام (کاربر)

| متد و مسیر | دسترسی | توضیح |
|---|---|---|
| `GET /api/v1/actions` | 🔒 | لیست اقدامات (جدیدترین اول)؛ فیلترهای `host_id`، `kind`، `status`؛ صفحه‌بندی `limit` (۱ تا ۲۰۰، پیش‌فرض ۵۰) و `offset`. پاسخ: `{ "items": [ActionOut], "total": n, "limit": 50, "offset": 0 }`. پیش از پاسخ، اقدامات منقضی به `expired` تبدیل می‌شوند |
| `POST /api/v1/actions` | 🔒 admin | ورودی `{ "host_id", "kind", "params": {...}, "alert_id": null }` (فیلد اضافی ممنوع → `422`). پاسخ `201`: `{ "action": ActionOut, "confirmation_token": "<token>" \| null, "confirmation_expires_at": "..." \| null }`. خطاها: `400` پارامتر/تنظیمات نامعتبر یا `alert_id` متعلق به میزبان دیگر (`"هشدار انتخاب‌شده متعلق به این Agent نیست"`)، `403` غیرمدیر، `404` Agent یا هشدار ناشناخته (`"Agent پیدا نشد"` / `"هشدار پیدا نشد"`)، `422` ورودی نامعتبر. اگر اقدام مستقیم `pending` شود بلافاصله از طریق WebSocket به Agent همان میزبان push می‌شود |
| `GET /api/v1/actions/{action_id}` | 🔒 | یک اقدام؛ `404` (`"اقدام پیدا نشد"`) اگر نباشد |
| `POST /api/v1/actions/{action_id}/confirmation-token` | 🔒 admin | صدور مجدد توکن تأیید؛ توکن قبلی باطل می‌شود. پاسخ `200`: `{ "action": ActionOut, "confirmation_token": "<token>", "confirmation_expires_at": "..." }`. `404` اگر نباشد، `409` اگر در وضعیت `pending_confirmation` نباشد |
| `POST /api/v1/actions/{action_id}/confirm` | 🔒 admin | ورودی `{ "token": "<token>" }`. با توکن درست اقدام `pending` و `confirmed_by/confirmed_at` ثبت و push وب‌سوکت انجام می‌شود؛ پاسخ `200` با `ActionOut`. `400` توکن نامعتبر/کهنه، `404` اقدام ناشناخته، `409` وضعیت نامعتبر یا انقضای مهلت |
| `POST /api/v1/actions/{action_id}/cancel` | 🔒 admin | لغو اقدام در انتظار؛ پاسخ `200` با `ActionOut` (`status: "cancelled"`، `error: "cancelled by <username>"`). `404` ناموجود، `409` در وضعیت غیرقابل‌لغو |

### تحویل و نتیجه از سمت Agent

| متد و مسیر | دسترسی | توضیح |
|---|---|---|
| `GET /api/v1/agents/{host_id}/actions/pending` | Agent | اقدامات `pending` همان میزبان به ترتیب `created_at, id`؛ همه را به `delivered` تبدیل و `delivered_at` را ثبت می‌کند. پاسخ: `{ "host_id": "...", "actions": [ { "id", "kind", "params", "alert_id", "playbook_id", "created_at", "expires_at" } ] }`. `403` اگر `host_id` با توکن Agent نخواند، `404` اگر Agent ثبت نشده باشد |
| `POST /api/v1/agents/{host_id}/actions/{action_id}/result` | Agent | ورودی `{ "status": "completed" \| "failed", "result": {...}, "error": null }` (فیلد اضافی ممنوع). پاسخ `200` با `ActionOut`. `404` اقدام ناشناخته، `409` اگر اقدام متعلق به میزبان دیگر باشد یا در وضعیت `pending_confirmation`/`expired`/`cancelled` باشد (`"این اقدام دیگر قابل تکمیل نیست"`)، `400` اگر `status` مجاز نباشد یا اندازه `result` از `SENTINEL_MAX_ACTION_RESULT_BYTES` (پیش‌فرض ۲٬۰۰۰٬۰۰۰ بایت) بیشتر شود |

- ثبت نتیجه **idempotent** است: اگر اقدام قبلاً `completed`/`failed` باشد همان اقدام بدون تغییر برگردانده می‌شود (رویداد/ممیزی تکراری ساخته نمی‌شود).
- ثبت نتیجه یک رویداد `response.action_result` برای همان `host_id` با payload زیر می‌سازد (خلاصه `result` با `SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS`، پیش‌فرض ۴۰۰۰ نویسه، بریده می‌شود و رشته‌های بلندتر از ۲۵۶ نویسه با `<N chars>` خلاصه می‌شوند):
```json
{
  "action_id": "act_3f9c2a7b1d4e5f60", "kind": "kill_process", "status": "completed",
  "source": "manual", "alert_id": null, "playbook_id": null, "error": null,
  "result": { "pid": 1234, "name": "notepad.exe", "terminated": true, "dry_run": false }
}
```
- همچنین یک رکورد ممیزی `action.result` با `actor: "agent:<host_id>"`، `actor_role: "agent"` و `outcome` برابر `success` (برای `completed`) یا `failure` (برای `failed`) ثبت می‌شود.

### WebSocket دستورات real-time

`WS /api/v1/ws/agents/{host_id}?token=<agent JWT>` (یا هدر `Authorization: Bearer <agent JWT>`).

- توکن باید Agent JWT با `scope="agent"` و `host_id` برابر مسیر باشد؛ در غیر این صورت (نبود/نامعتبر بودن توکن `4401`، توکن کاربر یا `host_id` ناهمخوان `4403`، Agent ناشناخته `4404`) اتصال پیش از accept بسته می‌شود و handshake با HTTP `403` رد می‌شود.
- پس از اتصال، سرور پیام `{ "type": "connected", "host_id": "...", "pending_actions": n }` را می‌فرستد (`pending_actions` تعداد اقدامات `pending` بدون علامت‌زدن آن‌ها).
- پیام‌های کلاینت → سرور:
  - `{ "type": "ping" }` → پاسخ `{ "type": "pong" }`
  - `{ "type": "result", "action_id": "...", "status": "completed"|"failed", "result": {...}, "error": null }` → همان اعتبارسنجی و ثبت ایدمپوتنت مسیر REST؛ پاسخ `{ "type": "result_ack", "action_id": "...", "ok": true, "status": "completed" }` یا در خطا `{ "type": "result_ack", "action_id": "...", "ok": false, "detail": "..." }`
- پیام‌های سرور → Agent: `{ "type": "action", "action": { id, host_id, kind, params, status, alert_id, playbook_id, created_at, expires_at } }` بلافاصله پس از ایجاد اقدام `pending` (دستی غیرحساس)، تأیید اقدام حساس یا ایجاد اقدام توسط پلی‌بوک. این snapshot هرگز توکن یا هش توکن تأیید را ندارد.
- خطاها: JSON نامعتبر → `{ "type": "error", "detail": "invalid JSON message" }`؛ پیام غیرشیء → `"message must be an object"`؛ نوع ناشناخته → `"unsupported message type"`؛ پیام `result` ناقص → `"result messages require action_id and status completed|failed"`.
- WebSocket جایگزین polling نیست: Agent همچنان می‌تواند با `GET .../actions/pending` اقدامات را دریافت و با REST نتیجه را ثبت کند.

### Playbook (SOAR سبک با YAML)

سند پلی‌بوک (YAML یا JSON) یک شیء `{ "version": 1, "playbooks": [ ... ] }`، یک لیست از پلی‌بوک‌ها یا یک پلی‌بوک تکی است. خواندن با `yaml.safe_load` انجام می‌شود و اعتبارسنجی سخت‌گیرانه (`extra="forbid"`) دارد:

```yaml
version: 1
playbooks:
  - id: quarantine-suspicious-process   # ^[a-z][a-z0-9_-]{1,63}$
    name: "قرنطینه پروسه مشکوک"
    description: "..."
    enabled: false                      # پیش‌فرض true برای ساخت دستی؛ built-inها false
    priority: 90                        # -1000 تا 1000
    auto_approve: false                 # اگر true، اقدامات حساس بدون تأیید دستی صف می‌شوند
    trigger:
      categories: [SUSPICIOUS_PROC]     # خالی = هر دسته‌ای
      severities: [high, critical]      # خالی = هر شدتی (critical|high|medium|warning|low)
    actions:                            # ۱ تا ۱۰ اقدام
      - kind: kill_process
        params: { pid: "{{detail.pid}}" }   # تمپلیت از زمینه هشدار/میزبان
```

- تمپلیت‌ها به شکل `{{detail.pid}}`، `{{alert.id}}`، `{{alert.category}}`، `{{alert.severity}}`، `{{host_id}}`، `{{user}}` و... از زمینه `{host_id, user, detail, alert}` رندر می‌شوند؛ تمپلیت حل‌نشده باعث شکست همان step می‌شود (عمق تودرتویی حداکثر ۸).
- در اجرای خودکار (هنگام ساخت هشدار جدید در ingest یا اسکن ناهنجاری): همه پلی‌بوک‌های `enabled` به ترتیب `priority` نزولی سپس `id` بررسی می‌شوند؛ اگر `trigger` با `(category, severity)` هشدار مطابقت کند، پلی‌بوک اجرا می‌شود. هر اقدام ساخته‌شده `source: "playbook"`، `requested_by: "system"`، `requested_role: "playbook"` دارد و در صورت `auto_approve=true` اقدامات حساس با `confirmed_by: "playbook:auto_approve"` مستقیماً `pending` می‌شوند؛ در غیر این صورت `pending_confirmation` می‌مانند. این رفتار با `SENTINEL_PLAYBOOK_ENABLED=false` یا `SENTINEL_RESPONSE_ENABLED=false` غیرفعال می‌شود.
- وضعیت‌های `PlaybookRun`: `completed` (همه اقدامات ساخته شد)، `partial` (برخی ساخته شد)، `failed` (هیچ اقدامی ساخته نشد؛ `error` شامل خطاها). هر step در `steps` با `kind`/`status` (`queued` یا `failed`) و در صورت موفقیت `action_id`/`action_status` ثبت می‌شود. حذف پلی‌بوک، تاریخچه اجرا را با `playbook_id: null` نگه می‌دارد.

**پلی‌بوک‌های پیش‌فرض (built-in، هنگام seed غیرفعال):**

| id | اولویت | trigger | اقدامات |
|---|---|---|---|
| `auto-isolate-critical` | 100 | دسته‌های `SUSPICIOUS_PROC`, `SENSITIVE_FILE_CHANGE`, `HONEYPOT_TOUCHED`, `PANEL_ACCESS_ATTEMPT` با شدت `critical` | `network_isolate` (`allow_manager: true`) |
| `quarantine-suspicious-process` | 90 | `SUSPICIOUS_PROC` با شدت `high` یا `critical` | `kill_process` (`pid: "{{detail.pid}}"`) و `network_isolate` |

**نمونه `PlaybookOut`:**

```json
{
  "id": "quarantine-suspicious-process", "name": "قرنطینه پروسه مشکوک", "description": "...",
  "enabled": false, "priority": 90, "auto_approve": true, "is_builtin": true,
  "trigger": { "categories": ["SUSPICIOUS_PROC"], "severities": ["high", "critical"] },
  "actions": [ { "kind": "kill_process", "params": { "pid": "{{detail.pid}}" } }, { "kind": "network_isolate", "params": {} } ],
  "definition": { "...": "سند کامل پلی‌بوک" },
  "created_at": "2026-12-19T10:00:00+00:00", "updated_at": "2026-12-19T10:00:00+00:00"
}
```

**نمونه `PlaybookRunOut`:**

```json
{
  "id": 7, "playbook_id": "quarantine-suspicious-process", "playbook_name": "قرنطینه پروسه مشکوک",
  "alert_id": "ALT-20261219-A1B2C3", "host_id": "PC-ENG-07", "status": "completed", "trigger": "alert",
  "steps": [
    { "kind": "kill_process", "status": "queued", "action_id": "act_...", "action_status": "pending" },
    { "kind": "network_isolate", "status": "queued", "action_id": "act_...", "action_status": "pending" }
  ],
  "actions_created": 2, "error": null,
  "started_at": "2026-12-19T10:00:00+00:00", "finished_at": "2026-12-19T10:00:00+00:00"
}
```

| متد و مسیر | دسترسی | توضیح |
|---|---|---|
| `GET /api/v1/playbooks` | 🔒 | همه پلی‌بوک‌ها به ترتیب اجرا (`priority` نزولی، `id` صعودی): `{ "items": [PlaybookOut], "total": n }` |
| `POST /api/v1/playbooks` | 🔒 admin | ایجاد پلی‌بوک با بدنه `PlaybookDefinition`؛ پاسخ `201` با `PlaybookOut`، `409` اگر `id` تکراری باشد، `422` ورودی نامعتبر |
| `GET /api/v1/playbooks/export?format=yaml\|json` | 🔒 | خروجی همه پلی‌بوک‌ها: `{ "format": "yaml", "content": "version: 1\nplaybooks:\n...", "count": n }` (`json` ساختار `{"version": 1, "playbooks": [...]}`) |
| `POST /api/v1/playbooks/import` | 🔒 admin | ورودی `{ "content": "...", "format": "auto"\|"yaml"\|"json", "overwrite": false }`؛ `auto` با `{`/`[` ابتدای متن JSON را تشخیص می‌دهد وگرنه YAML. پاسخ `200`: `{ "imported": n, "ids": [...] }`. `409` اگر پلی‌بوکی از قبل وجود داشته باشد و `overwrite=false` (`"پلی‌بوک‌های موجود: ... (overwrite=true برای جایگزینی)"`)؛ `422` برای YAML/JSON نامعتبر، شناسه تکراری داخل سند یا نقض اعتبارسنجی؛ `409`/`422` بدون ثبت ممیزی. با `overwrite=true` رکورد موجود به‌روزرسانی می‌شود |
| `POST /api/v1/playbooks/reset` | 🔒 admin | بازگردانی پلی‌بوک‌های built-in به مقادیر پیش‌فرض (غیرفعال)؛ پاسخ `{ "restored": 2 }` |
| `GET /api/v1/playbooks/{playbook_id}` | 🔒 | یک پلی‌بوک؛ `404` (`"پلی‌بوک پیدا نشد"`) |
| `PUT /api/v1/playbooks/{playbook_id}` | 🔒 admin | جایگزینی کامل تعریف؛ `id` بدنه باید با مسیر یکی باشد وگرنه `400`؛ `404` ناموجود، `422` نامعتبر |
| `PATCH /api/v1/playbooks/{playbook_id}` | 🔒 admin | ویرایش جزئی `{ "enabled"?, "priority"?, "auto_approve"? }`؛ پاسخ `200` با `PlaybookOut` |
| `DELETE /api/v1/playbooks/{playbook_id}` | 🔒 admin | حذف پلی‌بوک؛ پاسخ `204` بدون بدنه؛ `404` ناموجود |
| `POST /api/v1/playbooks/{playbook_id}/run` | 🔒 admin | اجرای دستی روی یک میزبان: `{ "host_id": "PC-ENG-01", "alert_id": null }`؛ اجرا حتی برای پلی‌بوک غیرفعال مجاز است. پاسخ `200`: `{ "run": PlaybookRunOut, "actions": [ActionOut] }`. `404` پلی‌بوک/هشدار ناشناخته، `400` `alert_id` متعلق به میزبان دیگر (`"هشدار انتخاب‌شده متعلق به این Agent نیست"`) یا خطای اجرا (از جمله Agent ناشناخته/response غیرفعال). `steps`/`run` حتی در صورت شکست برخی اقدامات با `200` برگردانده می‌شوند |
| `GET /api/v1/playbooks/runs` | 🔒 | تاریخچه اجرا (جدیدترین اول)؛ فیلترهای `playbook_id`، `host_id`، `alert_id`، `status`، صفحه‌بندی `limit` (۱ تا ۲۰۰، پیش‌فرض ۵۰) و `offset`. پاسخ: `{ "items": [PlaybookRunOut], "total": n, "limit": 50, "offset": 0 }` |
| `GET /api/v1/playbooks/runs/{run_id}` | 🔒 | یک اجرا؛ `404` (`"اجرای پلی‌بوک پیدا نشد"`) |

### Audit Log (ممیزی)

هر عملیات مدیریتی/حساس با `actor`، `actor_role`، `action`، `resource_type`/`resource_id`، `host_id`، `outcome` (`success`|`failure`|`denied`)، `detail` (JSON، حداکثر ۴۰۰۰ نویسه) و `ip` (اولین hop در `X-Forwarded-For` یا آدرس کلاینت) ثبت می‌شود:

| action | توضیح |
|---|---|
| `action.create`, `action.confirm`, `action.cancel`, `action.confirmation_token`, `action.result` | چرخه اقدام؛ تلاش‌های ناموفق/ردشده نیز با `outcome: "failure"` یا `"denied"` ثبت می‌شوند (مثلاً `alert host mismatch` → `denied`) |
| `playbook.create`, `playbook.update`, `playbook.delete`, `playbook.import`, `playbook.reset`, `playbook.run` | مدیریت و اجرای پلی‌بوک؛ `playbook.run` شامل `run_id`، `trigger`، `status`، `actions_created` و `step_statuses` است |
| `rule.create`, `rule.update`, `rule.delete`, `rule.import`, `rule.reset` | تغییر قوانین تشخیص (فقط admin؛ خواندن قوانین برای همه کاربران احراز هویت‌شده آزاد است) |
| `alert.ack` | تأیید هشدار توسط کاربر |

### `GET /api/v1/audit`

فقط `admin` (کاربر `analyst` → `403`). پارامترهای اختیاری: `actor` (حداکثر ۶۴)، `action` (۶۴)، `resource_type` (۳۲)، `host_id` (۶۴)، `outcome` (`success|failure|denied`)، `since`/`until` (ISO-8601 UTC)، `limit` (۱ تا ۵۰۰، پیش‌فرض ۱۰۰)، `offset`. جدیدترین اول:

```json
{
  "items": [
    {
      "id": 35, "ts": "2026-12-19T10:00:08+00:00", "actor": "admin", "actor_role": "admin",
      "action": "action.confirm", "resource_type": "agent_action", "resource_id": "act_3f9c2a7b1d4e5f60",
      "host_id": "PC-ENG-07", "outcome": "success",
      "detail": { "kind": "kill_process", "requested_by": "admin" }, "ip": "127.0.0.1"
    }
  ],
  "total": 35, "limit": 100, "offset": 0
}
```

## فاز ۵ (طرح)
- `/api/v1/threat-intel`، `/api/v1/compliance/report`، `/api/v1/yara/rules`.
