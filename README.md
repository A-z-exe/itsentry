# 🛡️ Sentinel — پلتفرم امنیت سازمانی یکپارچه

**EDR + SIEM + Honeypot** برای شبکه‌های سازمانی کوچک و متوسط (زیر ~۵۰ سیستم).

- **Agent** (`agent/sentinel_agent`): پایش شبکه و پروسه‌ها، File Integrity Monitor (watchdog + sha256)، Honeypot داخلی (22/23/445/3389) و تشخیص Port Scan (فازهای بعد: Remote Control، فاز ۴)
- **Manager** (`manager/backend` + `manager/frontend`): FastAPI + PostgreSQL + Redis + داشبورد React (فارسی/RTL) + موتور هشدار تلگرام + دستیار AI و تشخیص ناهنجاری ترافیک (فاز ۳)
- **میراث itsentry**: سرور MQTT، Agentهای C#/Python و Honeypot قبلی در `server/`، `agent-win/`، `agent-posix/`، `honeypot/` حفظ شده‌اند (پروفایل `legacy` در داکر).

> مخزن GitHub: <https://github.com/A-z-exe/itsentry> · شاخه اصلی: `main`

## وضعیت فازها

| فاز | عنوان | وضعیت | تگ |
|---|---|---|---|
| ۰ | Bootstrap (اسکلت، بکاپ، مستندات، CI) | ✅ کامل | `v0.0.1-bootstrap` |
| ۱ | MVP (Agent پایه + REST API + JWT + Dashboard + Telegram) | ✅ کامل | `v0.1.0-mvp` |
| ۲ | Detection (Rule Engine + FIM + Honeypot) | ✅ کامل | `v0.2.0-detection` |
| ۳ | AI (Assistant + Anomaly Detection) | ✅ کامل | `v0.3.0-ai` |
| ۴ | Response (Remote Control + Playbook + Audit) | ⬜ | `v0.4.0-response` |
| ۵ | Advanced (Threat Intel + YARA + SOAR + Compliance) | ⬜ | `v1.0.0` |

جزئیات: [`PROGRESS.md`](PROGRESS.md) · چک‌لیست تست: [`TEST_CHECKLIST.html`](TEST_CHECKLIST.html) · تغییرات: [`CHANGELOG.md`](CHANGELOG.md) · مستندات: [`docs/`](docs/)

## معماری (خلاصه)

```
┌──────────────────────── Manager (سرور مرکزی) ────────────────────────┐
│  FastAPI (backend) ── PostgreSQL ── Redis                            │
│    │ JWT (کاربران) + Agent JWT / X-Agent-Key (Agentها)               │
│    │ Rule Engine (YAML/JSON، CRUD API) ──► Alert Engine              │
│    │        └──► Telegram Bot (dry-run قابل تست)                     │
│    │ AI: LLM (OpenAI/Ollama) → خلاصه حادثه · گزارش روزانه · Chat     │
│    │ Anomaly Detection (Z-score / Isolation Forest پیاده‌سازی خالص)   │
│  React + Vite + Tailwind Dashboard (RTL فارسی)                       │
└───────────────────────────▲──────────────────────────────────────────┘
                            │ HTTPS/JSON (REST) [mTLS اختیاری]
┌───────────────────────────┴──────────────────────────────────────────┐
│  agent/sentinel_agent (Python): heartbeat · network_monitor ·        │
│  process_monitor · file_integrity (FIM) · honeypot · port_scan ·     │
│  sender دسته‌ای با retry/backoff (REST + Agent JWT)                   │
│  [فاز ۴+] remote_control · screen_view · access_logger               │
└──────────────────────────────────────────────────────────────────────┘
```

جزئیات کامل: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · API: [`docs/API.md`](docs/API.md) · امنیت: [`docs/SECURITY.md`](docs/SECURITY.md)

## ساختار مخزن

```
sentinel (itsentry)/
├── agent/                 # Agent جدید Sentinel (Python، REST/JWT)
│   ├── sentinel_agent/    # main.py، config.py، modules/ (network/process/file_integrity/honeypot/port_scan)، utils/ (api_client، logging)
│   ├── config.example.yaml
│   ├── Dockerfile
│   └── tests/
├── manager/
│   ├── backend/           # FastAPI، SQLAlchemy، Alembic (alembic/versions)، engines/ (rule_engine + anomaly)، services/ (telegram، llm، ai، anomaly)، tests/
│   ├── frontend/          # React + Vite + TypeScript + Tailwind (صفحات Dashboard، Agents، Events، Alerts، Rules، دستیار AI)
│   └── docker-compose.yml # استک مستقل Manager: postgres، redis، backend، frontend
├── server/                # (legacy) سرور MQTT itsentry
├── agent-win/ agent-posix/ honeypot/ schema/   # (legacy) حفظ‌شده
├── docs/                  # ARCHITECTURE.md، API.md، SECURITY.md
├── scripts/               # backup.sh، backup.ps1، deploy.sh، e2e_mvp.py، e2e_detection.py، e2e_ai.py
├── .github/workflows/     # CI (backend، agent، frontend)
├── PROGRESS.md · TEST_CHECKLIST.html · CHANGELOG.md · README.md
├── .env.example           # همه متغیرهای محیطی (بدون secret واقعی)
└── docker-compose.yml     # استک ریشه (پروفایل‌های ai و legacy)
```

## پیش‌نیازها

- Docker + Docker Compose (روش پیشنهادی)
- Python 3.11+ (توسعه محلی Agent/Backend)
- Node.js 20+ و npm (توسعه Frontend)

## شروع سریع با Docker

```bash
cp .env.example .env
# مقادیر واقعی را در .env بگذارید: SENTINEL_JWT_SECRET، SENTINEL_ADMIN_PASSWORD،
# SENTINEL_AGENT_API_KEY، SENTINEL_TELEGRAM_BOT_TOKEN، SENTINEL_TELEGRAM_CHAT_ID
scripts/deploy.sh          # postgres + redis + backend + frontend
# داشبورد: http://localhost:3000   API docs: http://localhost:8000/docs
```

- ورود اولیه با `SENTINEL_ADMIN_USERNAME` / `SENTINEL_ADMIN_PASSWORD` از `.env` (در اولین استارت ساخته می‌شود؛ فوراً تغییر دهید).
- برای فعال‌کردن Ollama: `scripts/deploy.sh --with-ai` · برای پایپ‌لاین MQTT قدیمی: `--legacy`.
- سرویس‌های استک ریشه: `postgres`، `redis`، `backend` (`:8000`)، `frontend` (`:3000`)؛ پروفایل `ai` شامل `ollama` (`127.0.0.1:11434`) و پروفایل `legacy` شامل `postgres-legacy`، `emqx` و `itsentry-server` است.
- استک مستقل Manager: `cd manager && docker compose up -d --build` (همان سرویس‌ها با build contextهای `./backend` و `./frontend`).
- Nginx داشبورد مسیر `/api/` را به `backend:8000` پروکسی می‌کند؛ بنابراین داشبورد با `/api/v1` نسبی کار می‌کند و نیازی به تنظیم آدرس API در build نیست.

## قابلیت‌های فاز ۱ (MVP)

- **Backend**: FastAPI + SQLAlchemy 2 + Alembic (`0001_initial`)، احراز هویت JWT (کاربر) و Agent (کلید مشترک یا Agent JWT مقید به `host_id`)، ثبت heartbeat/رویدادها، Alert Engine با قوانین پایه (`TRAFFIC_SPIKE`، `SUSPICIOUS_PROC`، `FIM_VIOLATION`، `HONEYPOT_TOUCHED`، `PANEL_ACCESS_ATTEMPT`)، cooldown، اعلان تلگرام (dry-run پیش‌فرض)، sweeper آفلاین‌شدن Agentها، آمار ۲۴ ساعته و `/health`.
- **Agent**: پیکربندی YAML/JSON با override محیطی، heartbeat دوره‌ای، نمونه‌برداری شبکه (`network.sample`)، اسکن پروسه‌ها با امتیاز ریسک (`process.snapshot` / `process.suspicious`)، صف و ارسال دسته‌ای با retry/backoff و ثبت مجدد خودکار در صورت `404`، توقف تمیز روی SIGINT/SIGTERM، mTLS اختیاری.
- **Dashboard**: صفحه ورود، داشبورد آماری با تایم‌لاین ۲۴ ساعته، لیست Agentها با فیلتر وضعیت/جستجو، جزئیات Agent (رویدادها و هشدارهای باز)، رویدادها با فیلتر و صفحه‌بندی، هشدارها با فیلتر سطح/دسته/وضعیت و تأیید هشدار.
- قرارداد کامل API: [`docs/API.md`](docs/API.md).

## قابلیت‌های فاز ۲ (Detection)

- **Rule Engine قابل تنظیم**: قوانین در `app/engines/default_rules.yaml` و جدول `rules` (مهاجرت `0002_rules`). دو نوع قانون: `match` (شرط‌های AND با ۱۶ عملگر) و `threshold` (پنجره لغزان با `distinct`/`count`/`sum`). CRUD کامل از طریق `/api/v1/rules` به‌همراه `export`/`import` (YAML/JSON) و `reset` به پیش‌فرض‌ها؛ هر تغییر بلافاصله در موتور تشخیص hot reload می‌شود. هفت قانون پیش‌فرض: `SENSITIVE_FILE_CHANGE` (critical)، `FIM_VIOLATION` (high)، `SUSPICIOUS_PROC` (medium)، `HONEYPOT_TOUCHED` (critical)، `PANEL_ACCESS_ATTEMPT` (critical)، `PORT_SCAN` (high، > ۱۰ پورت متمایز در ۵ ثانیه از یک مبدأ)، `TRAFFIC_SPIKE` (warning).
- **File Integrity Monitor (Agent)**: baseline SHA-256 از مسیرهای `fim_paths`، پایش با `watchdog` و fallback خودکار به polling، debounce، رویدادهای `created/modified/deleted` با هش قبلی/جدید و پرچم `sensitive` برای مسیرهای حساس (`/etc`، `/usr/bin`، `/usr/sbin`، `/bin`، `/sbin` و معادل‌های ویندوز).
- **Honeypot (Agent)**: listenerهای جعلی TCP روی پورت‌های 22 (SSH)، 23 (Telnet)، 445 (SMB)، 3389 (RDP) با banner، ضبط حداکثر ۵۱۲ بایت ورودی مهاجم، استخراج نام کاربری و ارسال `honeypot.touch` (port, service, source_ip, source_port, banner, bytes, username).
- **Port Scan Detection**: جمع‌آوری اتصال‌های فعال و ارسال `network.connection` برای هر `(source_ip, port)` تازه؛ قانون آستانه‌ای `port-scan` تشخیص «بیش از ۱۰ پورت در ۵ ثانیه» را سمت سرور انجام می‌دهد.
- **Dashboard**: صفحه جدید «قوانین» (`/rules`) برای مشاهده/فیلتر/جستجو، ایجاد و ویرایش فرمی قوانین match و threshold، فعال/غیرفعال‌سازی سریع (PATCH)، حذف با تأیید، بازگردانی پیش‌فرض‌ها و پنل export/import با کپی و بارگذاری متن YAML/JSON؛ صفحه هشدارها با سطح‌بندی رنگی زرد/نارنجی/قرمز (medium = زرد، high = نارنجی، critical = قرمز).
- **ابزار E2E**: `scripts/e2e_detection.py` سناریوی کامل «فایل حساس → تغییر FIM → honeypot → port scan → CRUD قوانین و hot reload → هشدارهای داشبورد» را با سرور و Agent واقعی تست می‌کند.

## قابلیت‌های فاز ۳ (AI و تشخیص ناهنجاری)

- **اتصال به LLM (`app/services/llm.py`)**: پشتیبانی از `openai` (هر endpoint سازگار با OpenAI) و `ollama` با `httpx` همگام؛ انتخاب با `SENTINEL_AI_PROVIDER=disabled|openai|ollama` (پیش‌فرض `disabled` بدون هیچ تماس خارجی). `GET /api/v1/ai/status` وضعیت را بدون افشای کلید برمی‌گرداند. برای Ollama: `docker compose --profile ai up -d` و سپس `SENTINEL_AI_PROVIDER=ollama` (آدرس پیش‌فرض داخل Compose: `http://ollama:11434`).
- **خلاصه خودکار حادثه**: `summarize_incident(events, alert)` + `POST /api/v1/ai/incidents/{alert_id}/summary` — خلاصه فارسی از هشدار و رویدادهای مرتبط همان میزبان؛ نتیجه در `alert.ai_summary` کش می‌شود (`force=true` برای تولید مجدد). در نبود LLM یا خطای آن، خلاصه قالبی فارسی با `provider="fallback"` ساخته می‌شود. دکمه «خلاصه AI» در صفحه هشدارها.
- **گزارش روزانه**: `daily_report()` / `generate_daily_report(db)` + `GET /api/v1/ai/reports/daily?date=YYYY-MM-DD` — آمار کامل روز UTC (رویدادها، هشدارها، ناهنجاری‌ها، Agentها، تایم‌لاین ساعتی) به‌همراه روایت فارسی LLM/fallback. زمان‌بند اختیاری `SENTINEL_DAILY_REPORT_ENABLED=true` گزارش روز قبل را در ساعت `SENTINEL_DAILY_REPORT_HOUR_UTC` (پیش‌فرض ۷) به تلگرام می‌فرستد.
- **تشخیص ناهنجاری ترافیک**: پیاده‌سازی خالص پایتون Z-score و Isolation Forest (۵۰ درخت، seed ثابت) و حالت ترکیبی `hybrid` روی چهار ویژگی `bytes_sent_delta`، `bytes_recv_delta`، `total_conns` و تعداد `listening_ports`. اسکن دستی `POST /api/v1/ai/anomalies/scan` و اسکن دوره‌ای پس‌زمینه؛ هر ناهنجاری یک رکورد در `anomalies` (مهاجرت `0003_ai`) و یک هشدار `TRAFFIC_ANOMALY` (high، `rule_id: ai-traffic-anomaly`) می‌سازد. اسکن idempotent است و نمونه‌های ناهنجار وارد baseline نمی‌شوند.
- **Dashboard**: صفحه «دستیار هوش مصنوعی» (`/assistant`) با سه تب: گفتگو با دستیار (با گزینه استفاده از زمینه پلتفرم و پاک کردن گفتگو)، گزارش روزانه (انتخاب تاریخ + کارت‌های آماری و جدول‌های شمارش)، ناهنجاری‌های ترافیک (لیست، بروزرسانی و دکمه اسکن).
- **امنیت AI**: محتوای غیرقابل‌اعتماد داخل `<untrusted_events>` و حذف جداکننده‌ها؛ کلید فقط در محیط و بدون افشا در status/خطاها؛ Chat فقط برای JWT کاربر و با محدودیت طول؛ جزئیات در [`docs/SECURITY.md`](docs/SECURITY.md).
- **ابزار E2E**: `scripts/e2e_ai.py` با یک سرور جعلی سازگار با OpenAI (بدون اینترنت/کلید واقعی) مسیر status → ingest 25 نمونه ترافیک → اسکن ناهنجاری (و idempotency) → هشدار `TRAFFIC_ANOMALY` → خلاصه حادثه/کش/force → گزارش روزانه → chat با زمینه و history را تست می‌کند.

## اجرا در حالت توسعه (بدون Docker)

```bash
# Backend
cd manager/backend
python -m venv .venv && . .venv/Scripts/activate    # لینوکس/مک: source .venv/bin/activate
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Frontend (ترمینال دیگر)
cd manager/frontend
npm install && npm run dev        # http://localhost:5173 (پروکسی /api به 8000)

# Agent (ترمینال سوم)
cd agent
python -m venv .venv && . .venv/Scripts/activate    # لینوکس/مک: source .venv/bin/activate
pip install -r requirements-dev.txt
cp config.example.yaml config.yaml   # manager_url و api_key را پر کنید
python -m sentinel_agent.main -c config.yaml
```

## تست‌ها

```bash
# Backend
cd manager/backend && pytest --cov=app --cov-report=term-missing
# Agent
cd agent && pytest --cov=sentinel_agent --cov-report=term-missing
# Frontend
cd manager/frontend && npm test -- --run && npm run build
# E2E (Agent → Manager → Alert Engine → Telegram dry-run → Dashboard APIs)
# سرور واقعی uvicorn + پردازه واقعی Agent روی پورت موقت و SQLite موقت اجرا می‌شود (بدون نیاز به Docker یا تلگرام واقعی)
manager/backend/.venv/Scripts/python scripts/e2e_mvp.py     # لینوکس/مک: manager/backend/.venv/bin/python scripts/e2e_mvp.py
# E2E تشخیص (فاز ۲): FIM حساس/عادی → Honeypot → Port Scan → CRUD قوانین → هشدارهای داشبورد
manager/backend/.venv/Scripts/python scripts/e2e_detection.py
# E2E هوش مصنوعی (فاز ۳): LLM جعلی OpenAI → اسکن ناهنجاری → هشدار → خلاصه/کش → گزارش روزانه → Chat
manager/backend/.venv/Scripts/python scripts/e2e_ai.py
```

- در CI (`.github/workflows/ci.yml`): برای هر سه بخش lint/format check، تست‌ها (با coverage) و build فرانت اجرا می‌شود.
- E2E به وابستگی‌های `manager/backend/.venv` نیاز دارد (`uvicorn` + `httpx`) و برای Agent از `agent/.venv` استفاده می‌کند؛ با `SENTINEL_AGENT_PYTHON` می‌توان مسیر Python دیگری داد.

## قوانین کاری پروژه

1. **قبل از هر تغییر** بکاپ: `scripts/backup.sh` (یا `powershell -File scripts/backup.ps1`) → `backups/sentinel_backup_<timestamp>.zip`
2. **هرگز secret در کد ننویس** — فقط `.env` (در `.gitignore`).
3. هر تغییر: CHANGELOG + PROGRESS + TEST_CHECKLIST + تست + commit استاندارد (`feat(module): ...`).
4. هر فاز یک tag: `v0.1.0-mvp`، `v0.2.0-detection`، `v0.3.0-ai`، ...

## اعلان‌های تلگرام

Alert Engine هشدارها را در جدول `alerts` ذخیره می‌کند و در صورت تنظیم `SENTINEL_TELEGRAM_BOT_TOKEN` و `SENTINEL_TELEGRAM_CHAT_ID` (و `SENTINEL_TELEGRAM_DRY_RUN=false`) به تلگرام می‌فرستد. در حالت پیش‌فرض dry-run، متن پیام لاگ می‌شود و هیچ درخواست خارجی ارسال نمی‌شود — مناسب تست و محیط‌های بسته.

## ملاحظات حقوقی

Agent به‌صورت سرویس پس‌زمینه و شفاف اجرا می‌شود (بدون مخفی‌کاری). ماژول‌های مشاهده صفحه/کنترل از راه دور (فاز ۴) فقط در پاسخ به رخداد، با ثبت در audit log و واترمارک فعال می‌شوند و باید در سیاست امنیتی و NDA کارکنان شفاف‌سازی شوند. جزئیات: [`docs/SECURITY.md`](docs/SECURITY.md).
