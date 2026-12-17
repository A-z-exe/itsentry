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
بدون احراز هویت: `{ "status": "ok", "version": "0.3.0", "database": "ok", "telegram": "dry_run" | "configured" | "disabled" }`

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

## فازهای بعدی (طرح)
- فاز ۴: `/api/v1/agents/{id}/actions` + WebSocket `/ws/agents/{id}` + `/api/v1/playbooks` · فاز ۵: `/api/v1/threat-intel`، `/api/v1/compliance/report`، `/api/v1/yara/rules`.
