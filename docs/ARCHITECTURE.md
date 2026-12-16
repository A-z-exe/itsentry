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
                    │   ├── api/        auth, agents, events, alerts, stats     │
                    │   ├── core/       config, security, logging               │
                    │   ├── models/     SQLAlchemy ORM                          │
                    │   ├── services/   telegram                                │
                    │   ├── engines/    alert_engine, (فاز ۲) rule_engine ...   │
                    │   └── db/         engine, session, base                   │
                    │        │                                                  │
                    │  PostgreSQL  ◄──►  Redis (آینده: صف/کش)                   │
                    └───────────────────────────────────────────────────────────┘
                                  ▲ REST/JSON (HTTPS؛ mTLS اختیاری)
                    ┌─────────────┴──────────────┐
                    │  agent/sentinel_agent      │
                    │   main.py (threads + stop) │
                    │   modules/network_monitor  │
                    │   modules/process_monitor  │
                    │   utils/api_client (JWT)   │
                    └────────────────────────────┘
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
5. **Backend** رویدادها را در `events` ذخیره و به `alert_engine.evaluate()` می‌دهد.
6. **Alert Engine** در صورت تطابق، `Alert` را در `alerts` ثبت و از طریق `services/telegram.py` به تلگرام ارسال می‌کند (یا در `dry_run` فقط لاگ می‌کند). برای جلوگیری از سیل هشدار، cooldown به‌ازای `(host_id, category)` اعمال می‌شود.
7. **Dashboard** با JWT کاربر را احراز می‌کند و Agentها/رویدادها/هشدارها/آمار را نمایش می‌دهد.

### سکیمه رویداد REST

```jsonc
{
  "ts": "2026-12-16T09:41:22Z",       // اختیاری؛ سرور در نبودش زمان فعلی UTC را می‌گذارد
  "type": "network.sample",           // ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$
  "payload": { "total_conns": 42, "bytes_sent_delta": 1048576, "...": "..." }
}
```

انواع رویداد فاز ۱:
| type | payload | هشدار |
|---|---|---|
| `network.sample` | `total_conns, top[], bytes_sent_delta, bytes_recv_delta, listening_ports` | `TRAFFIC_SPIKE` (warning) اگر مجموع `bytes_sent_delta` در پنجره ۶۰ ثانیه ≥ `traffic_spike_mb_min` مگابایت |
| `process.suspicious` | `pid, name, cmdline?, username?, risk_score` | `SUSPICIOUS_PROC` (medium) |
| `process.snapshot` | `total, suspicious_count, top_risk[]` | — (فقط ذخیره) |
| `fim.event` | `path, action, sha256, size, proc` | `FIM_VIOLATION` (high) — پایه برای فاز ۲ |
| `honeypot.touch` | `canary, path, action, proc?` | `HONEYPOT_TOUCHED` (critical) |
| `policy.violation` | `target, pid, proc` | `PANEL_ACCESS_ATTEMPT` (critical) |

## 4. مدل داده (فاز ۱)

| جدول | ستون‌های کلیدی |
|---|---|
| `users` | `id`, `username` (unique), `hashed_password` (bcrypt), `role` (`admin`/`analyst`), `is_active`, `created_at` |
| `agents` | `id` (host_id), `machine`, `os`, `os_ver`, `ip`, `user`, `agent_version`, `first_seen`, `last_seen`, `is_online` |
| `events` | `id` (auto), `ts`, `host_id` (index), `type` (index), `payload` (JSON), `created_at` |
| `alerts` | `id` (`ALT-YYYYMMDD-XXXXXX`), `ts`, `severity`, `category`, `host_id`, `user`, `detail` (JSON), `ai_summary`, `acknowledged`, `acknowledged_at`, `notification_status` |

زمان‌ها در دیتابیس UTC بدون timezone ذخیره می‌شوند (`datetime.utcnow`). مهاجرت‌ها با Alembic در `manager/backend/alembic/versions/` نگهداری می‌شوند.

## 5. ساختار Backend

```
manager/backend/
├── app/
│   ├── main.py               # ساخت FastAPI، lifespan، CORS، seed ادمین، sweeper آفلاین
│   ├── api/                  # routerها: auth.py, agents.py, events.py, alerts.py, stats.py, deps.py
│   ├── core/                 # config.py (Pydantic Settings)، security.py (JWT/bcrypt)، logging.py
│   ├── models/               # user.py, agent.py, event.py, alert.py
│   ├── engines/alert_engine.py
│   ├── services/telegram.py
│   └── db/                   # base.py, session.py
├── alembic/                  # env.py + versions/0001_initial.py
└── tests/                    # conftest.py + تست‌های API/Engine/Telegram
```

### طراحی موتور هشدار
- ورودی: `event (type, payload, host_id, user, ts)`.
- قوانین فاز ۱ در کد (`IMMEDIATE_RULES` و پنجره لغزان `TrafficWindow`). در فاز ۲ به `rule_engine.py` مبتنی بر YAML/JSON منتقل و از داشبورد قابل CRUD می‌شود.
- پنجره ترافیک در حافظه نگه داشته می‌شود؛ راه‌اندازی مجدد سرور پنجره را خالی می‌کند (قابل قبول برای MVP؛ در فاز ۲ می‌تواند Redis-backed شود).
- cooldown هر `(host_id, category)` با `SENTINEL_ALERT_COOLDOWN_SEC` قابل تنظیم است.
- ارسال تلگرام همگام با timeout کوتاه است تا خطای شبکه مانع ثبت رویداد نشود؛ خطاها لاگ و در `notification_status` ثبت می‌شوند (`sent` / `dry_run` / `skipped` / `failed`).

## 6. Agent

```
agent/sentinel_agent/
├── main.py            # AgentApp: threads (heartbeat/network/process) + صف رویداد + graceful stop
├── config.py          # AgentConfig (Pydantic) + load_config (YAML/JSON) + env override
├── modules/
│   ├── network_monitor.py    # collect_network_sample + loop
│   └── process_monitor.py    # collect_processes, risk_score, loop
├── utils/
│   ├── api_client.py         # توکن Agent + heartbeat + send_events + mTLS اختیاری
│   └── logging.py            # JSON logging (stdlib)
└── config.example.yaml
```

- ماژول‌های جمع‌آوری (`collect_*`) خالص و تست‌پذیرند و توابع `psutil` تزریق‌پذیرند.
- هر ماژول تابع `run(config, emit, stop_event)` دارد؛ `emit(type, payload)` رویداد را به صف مشترک می‌دهد و sender دسته‌ای آن را ارسال می‌کند.
- خطاهای شبکه در sender با backoff ساده لاگ می‌شوند و Agent متوقف نمی‌شود.
- فازهای بعدی ماژول‌های `file_integrity.py`، `honeypot.py`، `access_logger.py`، `remote_control.py`، `screen_view.py` را اضافه می‌کنند.

## 7. تصمیمات معماری (خلاصه)

| تصمیم | دلیل |
|---|---|
| REST/JWT برای Agent جدید به‌جای MQTT | سادگی استقرار، سازگاری با Dashboard/API و تست آسان؛ MQTT قدیمی حفظ شد |
| Agent JWT کوتاه‌عمر + API key | عدم ارسال API key در هر درخواست؛ امکان ابطال با چرخش کلید |
| SQLAlchemy 2.x + Alembic | مهاجرت قابل ردیابی؛ سازگار با PostgreSQL و SQLite در تست |
| Telegram به‌صورت sync با timeout | جلوگیری از پیچیدگی صف در MVP؛ در فاز ۴ می‌تواند async/صف شود |
| داشبورد RTL بدون کتابخانه سنگین UI | حجم کم، استقرار ساده در Nginx، Tailwind سریع |
| حفظ legacy در profile جدا | عدم شکستن کارهای قبلی و امکان مهاجرت تدریجی |

## 8. استقرار

- `docker compose up -d` → `postgres`, `redis`, `backend` (پورت 8000), `frontend` (پورت 3000، Nginx با پروکسی `/api` به backend).
- `ollama` زیر پروفایل `ai`؛ `emqx` و `itsentry-server` زیر پروفایل `legacy`.
- در تولید: TLS را در Reverse Proxy (Nginx/Traefik) خاتمه دهید، `SENTINEL_TELEGRAM_DRY_RUN=false` و `SENTINEL_ENV=production` قرار دهید و رمزها را از Secret Manager تزریق کنید.
