# Sentinel Architecture

## 1. اهداف طراحی

Sentinel یک پلتفرم امنیت سازمانی یکپارچه (EDR سبک + SIEM + Honeypot) برای شبکه‌های تا حدود ۵۰ سیستم است.

- **سادگی قابل نگهداری**: FastAPI + PostgreSQL + Redis؛ بدون Kafka/Elastic در این مقیاس.
- **امنیت پیش‌فرض**: هیچ secret در کد نیست؛ پیکربندی از محیط (`.env`)؛ JWT برای کاربران و Agent؛ mTLS اختیاری در لایه انتقال.
- **تست‌پذیری**: جمع‌آوری، تشخیص و کلاینت API به توابع/کلاس‌های قابل تزریق شکسته شده‌اند.
- **تکامل تدریجی روی `itsentry`**: پایپ‌لاین MQTT موجود در `server/` و Agentهای قدیمی حفظ شده و سرویس‌های Sentinel در کنار آن‌ها اضافه می‌شوند.

## 2. نمای کلی اجزا

```
                    ┌──────────────────────── Manager ─────────────────────────┐
                    │  frontend (React + Vite + Tailwind، RTL فارسی)           │
                    │        │ /api (fetch + JWT Bearer)                        │
                    │        ▼                                                  │
                    │  backend (FastAPI)                                        │
                    │   ├── api/        auth, agents, events, alerts, stats,    │
                    │   │               rules, ai, actions (+ agent/WS),         │
                    │   │               playbooks, audit                          │
                    │   ├── core/       config, security, logging               │
                    │   ├── models/     SQLAlchemy ORM (users, agents, events,  │
                    │   │               alerts, rules, anomalies, responses,    │
                    │   │               audit_logs)                              │
                    │   ├── services/   telegram, rule_service, llm,             │
                    │   │               ai_service, anomaly_service,             │
                    │   │               action_service, playbook_service,        │
                    │   │               audit_service, ws_hub (ActionHub)        │
                    │   ├── engines/    rule_models, rule_engine,               │
                    │   │               default_rules.yaml, alert_engine,       │
                    │   │               anomaly, action_models,                 │
                    │   │               playbook_models, default_playbooks.yaml │
                    │   └── db/         engine, session, base                   │
                    │        │                                                  │
                    │  PostgreSQL  ◄──►  Redis (آینده: صف/کش)                   │
                    │        │  background tasks: offline sweeper, anomaly scan,│
                    │        │  daily report scheduler                          │
                    │        └──► LLM (OpenAI-compatible HTTP API یا Ollama)    │
                    └───────────────────────────────────────────────────────────┘
                       ▲ REST/JSON (HTTPS؛ mTLS اختیاری)   ▲ WebSocket /api/v1/ws/agents/{host_id}
                    ┌─────────────┴───────────────────────┴──────────────────┐
                    │  agent/sentinel_agent                                    │
                    │   main.py (threads + stop)                               │
                    │   modules/network_monitor                                 │
                    │   modules/process_monitor                                 │
                    │   modules/file_integrity                                  │
                    │   modules/honeypot                                        │
                    │   modules/port_scan                                       │
                    │   modules/actions (ActionExecutor: kill/isolate/capture/  │
                    │                    quarantine/restore، polling)           │
                    │   utils/api_client (JWT)                                  │
                    └──────────────────────────────────────────────────────────┘
```

### اجزای legacy (حفظ‌شده)
| مسیر | توضیح |
|---|---|
| `server/` | سرور FastAPI قدیمی itsentry: ingest از MQTT، alert engine، aiogram/Telegram، audit زنجیره‌ای |
| `agent-posix/` | Agent پایتونی قدیمی روی MQTT (network/fim/honeypot) |
| `agent-win/` | Agent ویندوزی C# روی MQTT |
| `honeypot/fake_panel.py` | پنل ادمین فیک برای honeypot شبکه‌ای |
| `schema/events.md` | سکیمه مشترک رویدادهای MQTT |

این اجزا در `docker-compose.yml` ریشه زیر پروفایل `legacy` قرار دارند و در فاز ۲ به Rule Engine جدید وصل می‌شوند.

## 3. جریان داده (فاز ۱ — MVP)

1. **Agent** هر `heartbeat_interval_sec` (پیش‌فرض ۳۰ ثانیه) `POST /api/v1/agents/heartbeat` می‌زند:
   `{host_id, machine, os, os_ver, ip, uptime_sec, agent_version}`.
2. **Agent** هر `net_interval_sec` (۱۰ ثانیه) با `psutil` یک `network.sample` جمع می‌کند:
   تعداد اتصال‌ها، top talkers به‌ازای PID، و دلتای بایت‌های ارسالی/دریافتی.
3. **Agent** هر `process_interval_sec` (۱۵ ثانیه) پروسه‌ها را اسکن می‌کند:
   `process.snapshot` (تعداد کل + بالاترین امتیاز خطر) و برای هر پروسه‌ی مشکوک `process.suspicious`.
4. رویدادها به‌صورت دسته‌ای (`batch_size`) به `POST /api/v1/agents/events` ارسال می‌شوند.
5. **Backend** رویدادها را در `events` ذخیره و به موتور تشخیص (`alert_engine` → `rule_engine`) می‌دهد.
6. **Rule Engine** قوانین فعال با `event_type` یکسان را به ترتیب اولویت ارزیابی می‌کند (شرط‌های `match` یا پنجره لغزان `threshold`). برای هر تطابق، **Alert Engine** با اعمال cooldown، `Alert` را در `alerts` ثبت و از طریق `services/telegram.py` به تلگرام ارسال می‌کند (یا در `dry_run` فقط لاگ می‌کند).
7. **Dashboard** با JWT کاربر را احراز می‌کند و Agentها/رویدادها/هشدارها/آمار/قوانین را نمایش می‌دهد.

### جریان داده فاز ۲ — Detection

علاوه بر `network.sample` و `process.suspicious`، Agent سه ماژول تشخیصی جدید را در threadهای مستقل اجرا می‌کند:

- **FIM (`file_integrity.py`)**: در شروع یک baseline از هش SHA-256 فایل‌های زیر `fim_paths` می‌سازد (در حافظه و اختیاراً فایل JSON با `fim_baseline_file`). با `watchdog` (در صورت نصب/امکان‌پذیری) رویدادهای فایل‌سیستم را با debounce دریافت می‌کند و در غیر این صورت هر `fim_interval_sec` پوش‌اسکن دوره‌ای انجام می‌دهد. برای هر تغییر `fim.event` با `action` (`created|modified|deleted`)، `hash`، `previous_hash`، `size` و `sensitive` منتشر می‌شود. `sensitive` وقتی true است که مسیر با یکی از `fim_sensitive_patterns` (پیش‌فرض `/etc`، `/usr/bin`، `/usr/sbin`، `/bin`، `/sbin` و معادل‌های ویندوزی) مطابقت کند.
- **Honeypot (`honeypot.py`)**: روی پورت‌های جعلی `honeypot_ports` (پیش‌فرض 22، 23، 445، 3389) listener خام TCP می‌سازد، برای هر سرویس banner ساده می‌فرستد، حداکثر ۵۱۲ بایت ورودی مهاجم را می‌خواند، نام کاربری را با الگو استخراج می‌کند و `honeypot.touch` با `port, service, source_ip, source_port, banner, bytes, username` منتشر می‌کند. اگر بایند یک پورت (مثلاً به‌دلیل دسترسی یا اشغال بودن) شکست بخورد، لاگ شده و بقیه پورت‌ها ادامه می‌دهند.
- **Port Scan (`port_scan.py`)**: هر `port_scan_interval_sec` اتصال‌های فعال TCP را با `psutil` می‌خواند و برای هر `(source_ip, port)` تازه یک `network.connection` با `source_ip, port, local_port, protocol, scan_detected` منتشر می‌کند. تشخیص نهایی با قانون آستانه‌ای `port-scan` سمت سرور است (`distinct port` گروه‌بندی `source_ip`، بیش از ۱۰ پورت در ۵ ثانیه → `PORT_SCAN`).
- رویدادهای FIM/Honeypot/Port Scan از همان صف مشترک و sender دسته‌ای (با retry/backoff) ارسال می‌شوند.

### سکیمه رویداد REST

```jsonc
{
  "ts": "2026-12-16T09:41:22Z",       // اختیاری؛ سرور در نبودش زمان فعلی UTC را می‌گذارد
  "type": "network.sample",           // ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$
  "payload": { "total_conns": 42, "bytes_sent_delta": 1048576, "...": "..." }
}
```

انواع رویداد (فاز ۱، ۲ و ۴):
| type | payload | هشدار پیش‌فرض |
|---|---|---|
| `network.sample` | `total_conns, top[], bytes_sent_delta, bytes_recv_delta, listening_ports` | `TRAFFIC_SPIKE` (warning) اگر مجموع `bytes_sent_delta` در پنجره `traffic_window_sec` ≥ `traffic_spike_mb_min` مگابایت |
| `process.suspicious` | `pid, name, cmdline?, username?, risk_score` | `SUSPICIOUS_PROC` (medium) |
| `process.snapshot` | `total, suspicious_count, top_risk[]` | — (فقط ذخیره) |
| `fim.event` | `path, action, hash, previous_hash, size, sensitive` | `SENSITIVE_FILE_CHANGE` (critical) اگر `sensitive=true`، در غیر این صورت `FIM_VIOLATION` (high) |
| `honeypot.touch` | `port, service, source_ip, source_port, banner, bytes, username` | `HONEYPOT_TOUCHED` (critical) |
| `network.connection` | `source_ip, port, local_port, protocol, scan_detected` | `PORT_SCAN` (high) اگر > ۱۰ پورت متمایز از یک `source_ip` در ۵ ثانیه |
| `policy.violation` | `target, pid, proc` | `PANEL_ACCESS_ATTEMPT` (critical) |
| `response.action_result` | `action_id, kind, status, source, alert_id, playbook_id, error, result` (فاز ۴ — ثبت سمت سرور هنگام دریافت نتیجه از Agent؛ ورودی مستقیم Agent نیست و `result` بر اساس `SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS` خلاصه می‌شود) | — (فقط ثبت و Audit) |

### جریان داده فاز ۳ — AI و تشخیص ناهنجاری

- **کلاینت LLM (`services/llm.py`)**: یک کلاینت همگام (`httpx`) با پیکربندی `SENTINEL_AI_PROVIDER=disabled|openai|ollama`. برای OpenAI (یا هر endpoint سازگار) `POST {OPENAI_BASE_URL}/chat/completions` با هدر `Authorization: Bearer` (فقط اگر کلید تنظیم شده باشد) و برای Ollama `POST {OLLAMA_BASE_URL}/api/chat` با `stream: false` صدا زده می‌شود. خطاها به `LLMError` با پیام‌های کوتاه و بدون افشای کلید تبدیل می‌شوند؛ کلاینت در `app.state.llm` قرار دارد و در تست‌ها با `httpx.MockTransport` جایگزین می‌شود.
- **سرویس AI (`services/ai_service.py`)**: خلاصه حادثه (`summarize_incident`)، آمار و گزارش روزانه (`build_daily_stats` / `generate_daily_report`)، زمینه پلتفرم (`build_chat_context`) و گفتگو (`chat_with_assistant`). همه promptهای سیستمی فارسی‌اند و محتوای غیرقابل‌اعتماد (رویدادها/هشدارها/زمینه) داخل تگ‌های `<untrusted_events>…</untrusted_events>` قرار می‌گیرد (جداکننده‌ها از متن ورودی حذف می‌شوند). خلاصه حادثه و گزارش روزانه در صورت غیرفعال/در دسترس نبودن LLM به متن قالبی فارسی (`provider: "fallback"`) برمی‌گردند تا داشبورد و برنامه زمان‌بندی‌شده بدون LLM هم کار کنند. Chat در حالت غیرفعال `LLMError("AI provider is disabled")` می‌دهد (API → `503`).
- **تشخیص ناهنجاری (`engines/anomaly.py` + `services/anomaly_service.py`)**: کاملاً offline و پایتون خالص (بدون numpy/sklearn). چهار ویژگی از `network.sample` استخراج می‌شود: `bytes_sent_delta`, `bytes_recv_delta`, `total_conns`, تعداد `listening_ports`. روش‌ها: `zscore` (انحراف معیار/میانگین baseline)، `isolation_forest` (جنگل ۵۰ درختی با seed ثابت و نمونه‌گیری محدود) و `hybrid` (OR؛ امتیاز IF به مقیاس Z-score نگاشت می‌شود). در هر اسکن، نمونه‌های `network.sample` هر میزبان در پنجره `anomaly_lookback_hours` نسبت به جدیدترین نمونه، به ترتیب زمانی بازپخش می‌شوند؛ baseline از samples عادی (غیرناهنجار) تا سقف `anomaly_baseline_max` ساخته می‌شود و حداقل `anomaly_min_samples` نمونه لازم است. هر `event_id` فقط یک بار ثبت می‌شود (idempotent) و برای هر ناهنجاری جدید یک `Anomaly` + `Alert` با دسته `TRAFFIC_ANOMALY`، شدت `high` و `detail.rule_id="ai-traffic-anomaly"` ساخته و به notifier (تلگرام) سپرده می‌شود.
- **زمان‌بندها در `lifespan` (`main.py`)**: علاوه بر offline sweeper، دو task پس‌زمینه اختیاری اجرا می‌شوند: `_anomaly_sweeper` هر `anomaly_interval_sec` (پس از اولین انتظار) اسکن ناهنجاری را با notifier اجرا می‌کند، و `_daily_report_loop` هر `daily_report_check_sec` بررسی می‌کند و در صورت فعال بودن `daily_report_enabled` و رسیدن ساعت UTC به `daily_report_hour_utc`، گزارش روز قبل را یک بار در روز به تلگرام می‌فرستد (با ثبت آخرین روز ارسال‌شده). taskها در خاموشی cancel می‌شوند.
- **API (`api/ai.py`, پیشوند `/api/v1/ai`)**: وضعیت، خلاصه حادثه با کش روی `alerts.ai_summary` و `force`، گزارش روزانه، chat و اجرا/لیست ناهنجاری‌ها؛ همه با JWT کاربر.

### جریان داده فاز ۴ — Response (اقدام راه دور، پلی‌بوک، WebSocket و Audit)

- **ثبت اقدام (`agent_actions`)**: کاربر admin با `POST /api/v1/actions` یک اقدام برای یک Agent ثبت می‌کند (`host_id`, `kind`, `params`, `alert_id` اختیاری). `engines/action_models.py` نوع و پارامترها را سخت‌گیرانه اعتبارسنجی می‌کند: `kill_process` (`pid` ≥ 4)، `network_isolate` (`allow_manager`, `reason`), `network_restore`, `screen_capture` (`monitor 0..16`, `format png|jpeg`, `max_width 64..16384`), `quarantine_file` (`path`, `reason`), `restore_file` (`quarantine_id`). TTL تحویل با `SENTINEL_ACTION_DELIVERY_TTL_SEC` (پیش‌فرض ۳۶۰۰ ثانیه) کنترل می‌شود و اقدامات منقضی `expired` می‌شوند.
- **تأیید دو مرحله‌ای**: انواع حساس (پیش‌فرض `kill_process`, `network_isolate`, `quarantine_file`, `screen_capture`؛ قابل تنظیم با `SENTINEL_ACTION_CONFIRM_REQUIRED_KINDS`) در وضعیت `pending_confirmation` ساخته می‌شوند. توکن تصادفی فقط یک بار در پاسخ create یا `POST /{id}/confirmation-token` برگردانده می‌شود و در دیتابیس تنها هش SHA-256 آن ذخیره می‌شود (`confirmation_token_hash`). `POST /{id}/confirm {token}` با توکن درست اقدام را به `pending` می‌برد؛ توکن اشتباه/منقضی `400`، وضعیت نامعتبر `409`، عدم وجود `404`؛ صدور مجدد توکن قبلی را باطل می‌کند (`confirmation_expires_at` با `SENTINEL_ACTION_CONFIRMATION_TTL_SEC`، پیش‌فرض ۳۰۰ ثانیه). اقدامات غیرحساس مستقیماً `pending` می‌شوند. `POST /{id}/cancel` از وضعیت‌های pending قابل انجام است.
- **تحویل و WebSocket**: `services/ws_hub.py` (`ActionHub`) اتصال‌های WebSocket Agents را روی `WS /api/v1/ws/agents/{host_id}` (توکن Agent در query یا هدر `Authorization: Bearer`) نگهداری می‌کند؛ توکن نامعتبر/نبود توکن `4401`، توکن غیر-Agent یا `host_id` ناهمخوان `4403`، Agent ناشناخته `4404` (پیش از accept، handshake با HTTP `403` رد می‌شود). با اتصال، پیام `connected` و با ثبت/تأیید اقدام `pending`، پیام `action` (snapshot بدون `confirmation_token_hash`) push می‌شود؛ `ping`→`pong` و پیام `result`→`result_ack` پشتیبانی می‌شود. Agent داخلی از polling کوتاه `GET /api/v1/agents/{host_id}/actions/pending` استفاده می‌کند (تبدیل `pending` به `delivered`) و نتیجه را با `POST /api/v1/agents/{host_id}/actions/{action_id}/result` ثبت می‌کند؛ heartbeat نیز در صورت وجود اقدام `pending_actions` برگردانده و thread `actions` Agent را بیدار می‌کند.
- **اجرا در Agent (`modules/actions.py`)**: `ActionExecutor` گیت‌های ایمنی `remote_actions_enabled` (پیش‌فرض false؛ `SENTINEL_REMOTE_ACTIONS_ENABLED`)، `dry_run_actions` (شبیه‌سازی بدون اثر جانبی) و برای جداسازی شبکه `allow_network_isolation` را اعمال می‌کند. `kill_process` با `psutil` واقعی است (PID خود Agent، PID < 4 و PID ناموجود رد می‌شوند)؛ `quarantine_file` فایل را به `quarantine_dir` با متادیتای SHA-256 منتقل می‌کند و `restore_file` فقط با تطبیق هش و بدون بازنویسی فایل موجود برمی‌گرداند؛ `screen_capture` به Pillow نیاز دارد (در نبود آن خطای capability برمی‌گرداند)؛ `network_isolate` در ویندوز قوانین Windows Firewall با انقضای `isolation_max_sec` می‌سازد و `close()` تایمر را لغو و قوانین را پاک می‌کند (در تست/E2E با `dry_run` یا گیت غیرفعال). خطاها به‌صورت `{"status": "failed", "error": "..."}` برگردانده می‌شوند و Agent متوقف نمی‌شود.
- **ثبت نتیجه**: `services/action_service.py:record_action_result` ایدمپوتنت است؛ وضعیت اقدام را `completed`/`failed` می‌کند، یک رویداد `response.action_result` در `events` (با خلاصه‌سازی نتیجه بر اساس `SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS`) و یک رکورد Audit با `action.result` و `actor="agent:<host_id>"` ثبت می‌کند. اندازه نتیجه از `SENTINEL_MAX_ACTION_RESULT_BYTES` (پیش‌فرض ۲٬۰۰۰٬۰۰۰ بایت) بیشتر پذیرفته نمی‌شود.
- **پلی‌بوک (`playbooks`, `playbook_runs`)**: `engines/default_playbooks.yaml` دو پلی‌بوک built-in غیرفعال (`auto-isolate-critical` با اولویت ۱۰۰ و `quarantine-suspicious-process` با اولویت ۹۰، هر دو `auto_approve: true`) دارد که هنگام استارت seed می‌شوند و API `/api/v1/playbooks` امکان CRUD، import/export (YAML/JSON با `yaml.safe_load`)، reset و اجرا را می‌دهد. هنگام هشدار جدید (در `api/agents.py` و `services/anomaly_service.py`) تابع `run_matching_playbooks` پلی‌بوک‌های فعالِ سازگار را به ترتیب اولویت اجرا می‌کند: پارامترها با زمینه هشدار/میزبان رندر می‌شوند (`{{detail.pid}}`)، اقدامات با `source="playbook"`, `requested_by="system"` ساخته می‌شوند و اگر `auto_approve` باشد مستقیماً `pending` (با `confirmed_by="playbook:auto_approve"`) و در غیر این صورت `pending_confirmation` می‌شوند. اجرای دستی `POST /{id}/run` حتی برای پلی‌بوک غیرفعال مجاز است.
- **Audit log (`audit_logs`)**: `services/audit_service.py:record_audit` همه mutationهای مدیریتی/امنیتی را با actor، نقش، نام اقدام، منبع، host، outcome (`success`/`failure`/`denied`), detail و IP کلاینت ثبت می‌کند: `action.create/confirm/cancel/confirmation_token/result`، `playbook.create/update/delete/import/reset/run`، `rule.create/update/delete/import/reset`، `alert.ack`. `GET /api/v1/audit` فقط برای admin با فیلترهای actor/action/resource_type/host_id/outcome/بازه زمانی و صفحه‌بندی است. درخواست‌هایی که پیش از handler با `401`/`403` رد می‌شوند در audit ثبت نمی‌شوند.
- **RBAC**: خواندن actions/playbooks/rules/alerts/ai برای هر کاربر احراز هویت‌شده مجاز است؛ همه mutationها (اقدامات، پلی‌بوک‌ها، قوانین، تأیید هشدار) و Audit فقط admin (`require_admin` → `403`).

## 4. مدل داده (فاز ۱ تا ۴)

| جدول | ستون‌های کلیدی |
|---|---|
| `users` | `id`, `username` (unique), `hashed_password` (bcrypt), `role` (`admin`/`analyst`), `is_active`, `created_at` |
| `agents` | `id` (host_id), `machine`, `os`, `os_ver`, `ip`, `user`, `agent_version`, `first_seen`, `last_seen`, `is_online` |
| `events` | `id` (auto), `ts`, `host_id` (index), `type` (index), `payload` (JSON), `created_at` |
| `alerts` | `id` (`ALT-YYYYMMDD-XXXXXX`), `ts`, `severity`, `category`, `host_id`, `user`, `detail` (JSON), `ai_summary`, `acknowledged`, `acknowledged_at`, `notification_status` |
| `rules` | `id` (PK, الگوی قانون)، `name`, `description`, `enabled` (index)، `event_type` (index)، `category` (index)، `severity` (index)، `kind` (`match`/`threshold`)، `priority`، `definition` (JSON سند کامل)، `is_builtin`، `created_at`، `updated_at` |
| `anomalies` | `id` (auto)، `event_id` (unique FK → `events.id`، CASCADE، index)، `host_id` (FK → `agents.id`، index)، `ts` (index)، `detected_at`، `method`، `score`، `features` (JSON)، `reasons` (JSON)، `alert_id` (FK → `alerts.id`، SET NULL)، `created_at` |
| `agent_actions` | `id` (`act_<hex>`)، `host_id` (FK → `agents.id`، index)، `kind` (index)، `params` (JSON)، `status` (index)، `source` (`manual`/`playbook`)، `alert_id`، `playbook_id`، `playbook_run_id`، `requested_by`، `requested_role`، `confirmed_by`، `confirmed_at`، `confirmation_token_hash` (SHA-256؛ توکن خام هرگز ذخیره نمی‌شود)، `confirmation_expires_at`، `created_at`، `delivered_at`، `completed_at`، `expires_at`، `result` (JSON)، `error` |
| `playbooks` | `id` (PK)، `name`، `description`، `enabled` (index)، `priority`، `auto_approve`، `definition` (JSON سند کامل شامل `trigger` و `actions`)، `is_builtin`، `created_at`، `updated_at` |
| `playbook_runs` | `id` (auto)، `playbook_id` (nullable)، `playbook_name`، `alert_id` (index)، `host_id` (index)، `status`، `trigger` (`alert`/`manual`)، `steps` (JSON)، `actions_created`، `error`، `started_at`، `finished_at` |
| `audit_logs` | `id` (auto)، `ts` (index)، `actor` (index)، `actor_role`، `action` (index)، `resource_type`، `resource_id`، `host_id` (index)، `outcome` (index)، `detail` (JSON)، `ip` |

زمان‌ها در دیتابیس UTC بدون timezone ذخیره می‌شوند (`utcnow`). مهاجرت‌ها با Alembic در `manager/backend/alembic/versions/` نگهداری می‌شوند (`0001_initial`، `0002_rules`، `0003_ai`، `0004_response`).

## 5. ساختار Backend

```
manager/backend/
├── app/
│   ├── main.py               # ساخت FastAPI، lifespan (sweeper آفلاین، اسکن ناهنجاری، گزارش روزانه)، CORS، seed ادمین/قوانین/پلی‌بوک، sync موتور، app.state.llm و app.state.action_hub
│   ├── api/                  # routerها: auth.py, agents.py, events.py, alerts.py, stats.py, rules.py, ai.py, actions.py (+ agent/WS)، playbooks.py, audit.py, deps.py
│   ├── core/                 # config.py (Pydantic Settings)، security.py (JWT/bcrypt)، logging.py، utils.py
│   ├── models/               # user.py, agent.py, event.py, alert.py, rule.py, anomaly.py, response.py (AgentAction, Playbook, PlaybookRun, AuditLog)
│   ├── engines/              # rule_models.py, rule_engine.py, alert_engine.py, default_rules.yaml, anomaly.py, action_models.py, playbook_models.py, default_playbooks.yaml
│   ├── services/             # telegram.py, rule_service.py, llm.py, ai_service.py, anomaly_service.py, action_service.py, playbook_service.py, audit_service.py, ws_hub.py
│   └── db/                   # base.py, session.py
├── alembic/                  # env.py + versions/0001_initial.py, 0002_rules.py, 0003_ai.py, 0004_response.py
└── tests/                    # conftest.py + تست‌های API/Engine/Rules/Telegram/LLM/AI/Anomaly/Actions/Playbooks/Audit
```

### طراحی موتور تشخیص (Rule Engine) — فاز ۲
- **سند قانون (`rule_models.py`)**: Pydantic؛ `RuleDefinition` شامل `id`, `event_type`, `category`, `severity`, `kind`, `priority`, `conditions` (حداکثر ۱۰ شرط با ۱۶ عملگر) و برای `threshold` فیلدهای `aggregate` (`distinct|count|sum`), `field`, `group_by`, `operator`, `threshold`/`threshold_mb`, `window_sec` است. `parse_rules_document`/`dump_rules_document` سند YAML/JSON (لیست یا `{rules: [...]}`) را می‌خوانند/می‌نویسند و خطاها را به `ValueError` قابل‌نمایش تبدیل می‌کنند.
- **قوانین پیش‌فرض (`default_rules.yaml`)**: ۷ قانون built-in در YAML؛ هنگام استارت در جدول `rules` seed می‌شوند (و `traffic-spike` با `SENTINEL_TRAFFIC_SPIKE_MB_MIN`/`SENTINEL_TRAFFIC_WINDOW_SEC` تطبیق داده می‌شود).
- **موتور (`RuleEngine`)**: قوانین را به ترتیب `(-priority, id)` نگه می‌دارد؛ برای هر رویداد فقط قوانین فعال با `event_type` یکسان را ارزیابی می‌کند. `match` همه شرط‌ها را با AND بررسی می‌کند (پشتیبانی از فیلدهای تو در تو با نقطه). `threshold` هر `(rule_id, host_id, group)` یک deque مرتب از `(ts, value)` دارد؛ پنجره با `window_sec` هرس می‌شود، رویدادهای قدیمی‌تر از پنجره یا خارج از ترتیب زمانی باعث خطا نمی‌شوند و `distinct` مقادیر متمایز را بر اساس کلید رشته‌ای می‌شمارد. `sum` مقادیر منفی را صفر می‌کند.
- **Alert Engine (`alert_engine.py`)**: روی `RuleEngine` سوار است؛ خروجی هر تطابق `AlertDraft` با `detail` شامل payload + `rule_id` + `rule_name` است. cooldown به‌ازای `(host_id, category)` با `SENTINEL_ALERT_COOLDOWN_SEC` اعمال می‌شود و `cooldown_sec` قانون (اگر > ۰) آن را override می‌کند.
- **سرویس قوانین (`rule_service.py`)**: seed/reset/list/upsert قوانین در دیتابیس و ساخت `RuleEngine` همگام از `AlertEngine`. هر mutation در API قوانین بلافاصله `sync_engine_rules` را صدا می‌زند (hot reload بدون ری‌استارت).
- پنجره‌های لغزان در حافظه نگه داشته می‌شوند؛ راه‌اندازی مجدد سرور آن‌ها را خالی می‌کند (قابل قبول برای این مقیاس؛ در آینده می‌تواند Redis-backed شود).
- ارسال تلگرام همگام با timeout کوتاه است تا خطای شبکه مانع ثبت رویداد نشود؛ خطاها لاگ و در `notification_status` ثبت می‌شوند (`sent` / `dry_run` / `skipped` / `failed`).
- قانون `policy.violation` → `PANEL_ACCESS_ATTEMPT` برای هشدارهای policy (مثلاً از legacy fake panel) حفظ شده است.

### طراحی هوش مصنوعی و تشخیص ناهنجاری — فاز ۳
- **`services/llm.py`**: `LLMClient(settings)` با دو پیاده‌سازی سازگار (`openai` / `ollama`) و `status()` که فقط `provider`, `enabled`, `model`, `base_url`, `api_key_configured` را برمی‌گرداند (هرگز خود کلید را). `build_llm_client` در `main.py` ساخته و در `app.state.llm` نگهداری می‌شود. timeout، `max_tokens` و `temperature` از تنظیمات می‌آیند.
- **`services/ai_service.py`**: `load_incident_events` رویدادهای همان میزبان در بازه اطراف هشدار را (حداکثر ۳۰ رویداد) بارگذاری می‌کند؛ `summarize_incident(events, alert, llm=...)` خلاصه را تولید یا fallback می‌سازد. `generate_daily_report(db, day=...)` آمار روز UTC را با `build_daily_stats` محاسبه و متن را از LLM یا قالب فارسی می‌گیرد. `DailyReportScheduler` در حافظه `last_sent_date` را نگه می‌دارد (پس از ری‌استارت ممکن است همان روز دوباره ارسال شود؛ برای ارسال «حداقل یک بار» طراحی شده است). `chat_with_assistant` پیام کاربر + ۱۰ پیام آخر history + (اختیاری) بلوک زمینه را به LLM می‌فرستد.
- **`engines/anomaly.py`**: توابع خالص و بدون I/O (`extract_features`, `zscore_detect`, `iforest_detect`, `detect_anomaly`) با خروجی `AnomalyResult(score, reasons, features)`. Isolation Forest با ۵۰ درخت، زیرنمونه حداکثر ۶۴تایی و seed ثابت پیاده شده و آستانه امتیاز `0.60` دارد.
- **`services/anomaly_service.py`**: `scan_anomalies(db, settings=..., notifier=..., now=...)` برای هر میزبان نمونه‌های lookback را بازپخش می‌کند، `Anomaly` و `Alert` می‌سازد و در responsive API (`POST /anomalies/scan`) یا task پس‌زمینه اجرا می‌شود. در نبود notifier، `notification_status="pending"` ثبت می‌شود.
- **`api/ai.py`**: مسیرهای `/api/v1/ai/*` (status، incident summary با کش/force، reports/daily، chat، anomalies/scan و anomalies). خطاهای LLM در chat به `502` و نبود ارائه‌دهنده به `503` نگاشت می‌شوند.

### طراحی پاسخ به حادثه — فاز ۴
- **`services/action_service.py`**: مالک ماشین وضعیت اقدام (`pending_confirmation` → `pending` → `delivered` → `completed`/`failed`، و `expired`/`cancelled`)، hash توکن تأیید، `expire_stale_actions`، `pending_actions_for_host` (polling Agent؛ با `mark_delivered=True` وضعیت را `delivered` می‌کند)، `record_action_result` ایدمپوتنت، `cancel_action` و `list_actions`. توکن خام فقط در خروجی create/reissue برمی‌گردد و در snapshotها/لاگ‌ها/WebSocket هرگز قرار نمی‌گیرد.
- **`services/playbook_service.py`**: seed/reset/import/export/CRUD پلی‌بوک‌ها و `run_playbook`/`run_matching_playbooks`؛ رندر تمپلیت با `render_templates` و اعتبارسنجی با `validate_action_params`. خطا در یک اقدام/پلی‌بوک باعث ثبت وضعیت `failed`/`partial` در `playbook_runs` می‌شود و اجرای سایر پلی‌بوک‌های سازگار را متوقف نمی‌کند.
- **`services/audit_service.py`**: `record_audit` (افزودن رکورد در همان تراکنش با `db.flush`) و `client_ip` (خواندن `X-Forwarded-For`/`X-Real-IP` با fallback به `request.client.host`).
- **`services/ws_hub.py`**: `ActionHub` نگاشت `host_id → مجموعه WebSocket`؛ `notify` پیام `action` را برای اتصال‌های همان میزبان می‌فرستد و اتصال‌های بسته/خطادار را حذف می‌کند؛ `register`/`unregister`/`connection_count` برای تست.
- **`api/actions.py`**: مسیرهای کاربر (`/api/v1/actions`)، مسیرهای Agent (`/api/v1/agents/{host_id}/actions/pending` و `.../{action_id}/result` با احراز هویت Agent و تطبیق `host_id`) و WebSocket (`/api/v1/ws/agents/{host_id}`). خطاهای دامنه به `400`/`404`/`409` نگاشت می‌شوند.
- **`api/playbooks.py`** و **`api/audit.py`**: CRUD/import/export/reset/run پلی‌بوک و خواندن Audit با فیلتر؛ mutationها و Audit فقط admin.

## 6. Agent

```
agent/sentinel_agent/
├── main.py            # AgentApp: threads (heartbeat/sender/network/process/fim/honeypot/port-scan/actions) + صف + graceful stop
├── config.py          # AgentConfig (Pydantic) + load_config (YAML/JSON) + env override
├── modules/
│   ├── network_monitor.py    # collect_network_sample + loop
│   ├── process_monitor.py    # collect_processes, risk_score, loop
│   ├── file_integrity.py     # sha256، FileIntegrityMonitor (baseline + watchdog/polling)، FimCollector، loop → fim.event
│   ├── honeypot.py           # Honeypot (listenerهای جعلی 22/23/445/3389)، extract_username، loop → honeypot.touch
│   ├── port_scan.py          # collect_connections، PortScanDetector، loop → network.connection
│   └── actions.py            # ActionExecutor برای ۶ نوع اقدام فاز ۴ + گیت‌های ایمنی، quarantine/restore با SHA-256، جداسازی شبکه زمان‌دار
├── utils/
│   ├── api_client.py         # توکن Agent + heartbeat + send_events + pending/result actions + mTLS اختیاری
│   └── logging.py            # JSON logging (stdlib)
└── config.example.yaml
```

- ماژول‌های جمع‌آوری (`collect_*`) خالص و تست‌پذیرند و توابع `psutil` تزریق‌پذیرند.
- هر ماژول تابع `run(config, emit, stop_event)` دارد؛ `emit(type, payload)` رویداد را به صف مشترک می‌دهد و sender دسته‌ای آن را ارسال می‌کند.
- خطاهای شبکه در sender با backoff ساده لاگ می‌شوند و Agent متوقف نمی‌شود.
- هر ماژول فاز ۲ با env قابل فعال/غیرفعال‌سازی است: `SENTINEL_FIM_ENABLED`، `SENTINEL_HONEYPOT_ENABLED`، `SENTINEL_PORT_SCAN_ENABLED` (و `SENTINEL_HONEYPOT_PORTS` برای لیست پورت‌ها). ماژول‌های غیرفعال thread نمی‌گیرند و در حالت فعال از طریق تزریق dependency در تست‌ها بدون I/O واقعی تست می‌شوند.
- FIM در نبود `watchdog` (یا عدم امکان watch) به‌صورت خودکار به polling دوره‌ای بر اساس `fim_interval_sec` برمی‌گردد؛ رویدادهای هم‌زمان با `fim_debounce_sec` ادغام می‌شوند. بایند ناموفق پورت‌های honeypot یا نبود دسترسی به مسیرهای سیستمی فقط لاگ می‌شود.
- ماژول اقدامات فاز ۴ (`modules/actions.py`) به‌صورت thread هشتم daemon (`actions`) اجرا می‌شود و با `remote_actions_enabled` (پیش‌فرض خاموش) فعال می‌شود؛ `dry_run_actions` همه اقدامات را شبیه‌سازی می‌کند و `allow_network_isolation` به‌طور جداگانه جداسازی واقعی شبکه را مجاز می‌کند. پاسخ heartbeat شامل `pending_actions` است و در صورت وجود اقدام، thread فوراً بیدار می‌شود؛ وگرنه هر `command_poll_interval_sec` (env: `SENTINEL_COMMAND_POLL_INTERVAL_SEC`) polling می‌کند. `close()` در خاموشی تایمر جداسازی شبکه را لغو و قوانین را پاک می‌کند. Agent داخلی از WebSocket استفاده نمی‌کند؛ WS سمت Manager برای کلاینت‌های real-time/سازگار فراهم است و Agent با REST polling کار می‌کند.

## 7. تصمیمات معماری (خلاصه)

| تصمیم | دلیل |
|---|---|
| REST/JWT برای Agent جدید به‌جای MQTT | سادگی استقرار، سازگاری با Dashboard/API و تست آسان؛ MQTT قدیمی حفظ شد |
| Agent JWT کوتاه‌عمر + API key | عدم ارسال API key در هر درخواست؛ امکان ابطال با چرخش کلید |
| SQLAlchemy 2.x + Alembic | مهاجرت قابل ردیابی؛ سازگار با PostgreSQL و SQLite در تست |
| Telegram به‌صورت sync با timeout | جلوگیری از پیچیدگی صف در MVP؛ در آینده می‌تواند async/صف شود |
| داشبورد RTL بدون کتابخانه سنگین UI | حجم کم، استقرار ساده در Nginx، Tailwind سریع |
| حفظ legacy در profile جدا | عدم شکستن کارهای قبلی و امکان مهاجرت تدریجی |
| قوانین داده‌محور (YAML/JSON در جدول `rules`) به‌جای if/else در کد | افزودن/ویرایش قانون از داشبورد بدون استقرار مجدد؛ خروجی/ورودی قابل نسخه‌بندی |
| Rule Engine در حافظه + hot reload پس از هر mutation | ارزیابی سریع بدون کوئری دیتابیس در مسیر ingest؛ sync همگام با API |
| پنجره‌های threshold در حافظه | سادگی و کفایت برای ~۵۰ هاست؛ حذف حالت پایدار از دیتابیس |
| `watchdog` با fallback به polling | کارکرد FIM حتی در محیط‌های محدود یا نبود وابستگی اختیاری |
| Honeypot به‌صورت listener خام TCP داخل Agent | بدون سرویس جداگانه؛ داده‌ی تماس مهاجم را به همان خط لوله رویداد می‌آورد |
| ارائه‌دهنده LLM انتخاب‌شده با HTTP سازگار (OpenAI/Ollama) به‌جای SDK | بدون وابستگی سنگین، قابل تست با `httpx.MockTransport`، پشتیبانی از LLM محلی |
| Fallback قالبی برای خلاصه حادثه و گزارش روزانه | کارکرد داشبورد و گزارش زمان‌بندی‌شده حتی بدون LLM یا در قطعی شبکه |
| Anomaly Detection پایتون خالص (Z-score + Isolation Forest) | بدون numpy/sklearn؛ نصب سبک، قابل اجرا offline و deterministic با seed ثابت |
| ذخیره `anomalies` جدا از `alerts` با FK یکتا به `event_id` | idempotency اسکن و امکان تحلیل/گزارش جداگانه ناهنجاری‌ها |
| Taskهای پس‌زمینه asyncio در lifespan | بدون وابستگی به Celery/Redis در این مقیاس؛ cancel تمیز در خاموشی |
| ماشین وضعیت اکشن در دیتابیس + توکن تأیید فقط به‌صورت SHA-256 | جلوگیری از اجرای اقدام حساس بدون تأیید آگاهانه؛ عدم افشای توکن در دیتابیس/لاگ/WS؛ قابلیت audit |
| تحویل اقدام به Agent با polling کوتاه + WebSocket اختیاری Manager | Agent بدون وابستگی اضافه (بدون websockets در Agent) کار می‌کند؛ WS امکان push فوری برای کلاینت‌های real-time را می‌دهد |
| پلی‌بوک YAML با `yaml.safe_load` و پیش‌فرض غیرفعال برای built-inها | جلوگیری از اجرای کد دلخواه؛ مهار خودکار فقط پس از فعال‌سازی آگاهانه ادمین |
| `auto_approve` فقط برای پلی‌بوک‌های صراحتاً تأییدشده | اقدامات خودکار حساس باید قابل ممیزی و محدود به قوانین سازمان باشند |
| جداسازی شبکه با تایمر انقضا در Agent | جلوگیری از قفل‌شدن دائمی میزبان و امکان بازیابی خودکار |
| Audit log در همان تراکنش mutationها | ردگیری تغییرات مدیریتی/امنیتی؛ درخواست‌های ردشده در لایه auth/RBAC پیش از handler ثبت نمی‌شوند |
| همه mutationها فقط admin (`require_admin`) | حداقل دسترسی؛ analyst فقط خواندن actions/playbooks/rules/alerts و AI را دارد |

## 8. استقرار

- `docker compose up -d` → `postgres`, `redis`, `backend` (پورت 8000), `frontend` (پورت 3000، Nginx با پروکسی `/api` به backend).
- `ollama` زیر پروفایل `ai` (`docker compose --profile ai up -d`)؛ برای استفاده از آن `SENTINEL_AI_PROVIDER=ollama` (و در Compose آدرس پیش‌فرض `http://ollama:11434`) تنظیم کنید. برای OpenAI `SENTINEL_AI_PROVIDER=openai` و `SENTINEL_OPENAI_API_KEY` را در `.env` قرار دهید. پیش‌فرض `disabled` است و هیچ تماس خارجی انجام نمی‌شود.
- `emqx` و `itsentry-server` زیر پروفایل `legacy`.
- در تولید: TLS را در Reverse Proxy (Nginx/Traefik) خاتمه دهید، `SENTINEL_TELEGRAM_DRY_RUN=false` و `SENTINEL_ENV=production` قرار دهید و رمزها را از Secret Manager تزریق کنید.
- **فاز ۴ (Response)**: متغیرهای `SENTINEL_RESPONSE_ENABLED=true` (پیش‌فرض)، `SENTINEL_PLAYBOOK_ENABLED=true` (پیش‌فرض)، `SENTINEL_ACTION_CONFIRMATION_TTL_SEC=300`، `SENTINEL_ACTION_DELIVERY_TTL_SEC=3600`، `SENTINEL_ACTION_CONFIRM_REQUIRED_KINDS=kill_process,network_isolate,quarantine_file,screen_capture`، `SENTINEL_MAX_ACTION_RESULT_BYTES=2000000` و `SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS=4000` را در `.env`/Compose تنظیم کنید (در هر دو `docker-compose.yml` ریشه و `manager/docker-compose.yml` موجودند). Reverse Proxy باید مسیر `/api/v1/ws/` را با هدرهای Upgrade پروکسی کند (مثلاً `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";` و timeout مناسب). پلی‌بوک‌های built-in پیش‌فرض غیرفعال‌اند. Agent به‌صورت پیش‌فرض `remote_actions_enabled=false` دارد؛ برای اجرای واقعی اقدامات در Agent (به‌خصوص جداسازی شبکه ویندوز) باید `SENTINEL_REMOTE_ACTIONS_ENABLED=true`، در صورت نیاز `SENTINEL_ALLOW_NETWORK_ISOLATION=true` و دسترسی Administrator برای قوانین Windows Firewall فراهم شود؛ `SENTINEL_DRY_RUN_ACTIONS=true` برای شبیه‌سازی امن است. اسکرین‌شات به Pillow نیاز دارد و در نبود آن اقدام با خطای capability ثبت می‌شود. اجرای E2E کامل بدون Docker با `scripts/e2e_response.py` انجام شده؛ اعتبارسنجی Compose در این محیط با PyYAML (به‌دلیل نبود Docker CLI) انجام می‌شود.
