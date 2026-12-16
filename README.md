# 🛡️ Sentinel — پلتفرم امنیت سازمانی یکپارچه

**EDR + SIEM + Honeypot** برای شبکه‌های سازمانی کوچک و متوسط (زیر ~۵۰ سیستم).

- **Agent** (`agent/sentinel_agent`): پایش شبکه و پروسه‌ها روی سیستم کارکنان (فازهای بعد: FIM، Honeypot، Remote Control)
- **Manager** (`manager/backend` + `manager/frontend`): FastAPI + PostgreSQL + Redis + داشبورد React (فارسی/RTL) + موتور هشدار تلگرام
- **میراث itsentry**: سرور MQTT، Agentهای C#/Python و Honeypot قبلی در `server/`، `agent-win/`، `agent-posix/`، `honeypot/` حفظ شده‌اند (پروفایل `legacy` در داکر).

> مخزن GitHub: <https://github.com/A-z-exe/itsentry> · شاخه اصلی: `main`

## وضعیت فازها

| فاز | عنوان | وضعیت | تگ |
|---|---|---|---|
| ۰ | Bootstrap (اسکلت، بکاپ، مستندات، CI) | ✅ کامل | `v0.0.1-bootstrap` |
| ۱ | MVP (Agent پایه + REST API + JWT + Dashboard + Telegram) | ⏳ در حال اجرا | `v0.1.0-mvp` |
| ۲ | Detection (Rule Engine + FIM + Honeypot) | ⬜ | `v0.2.0-detection` |
| ۳ | AI (Assistant + Anomaly Detection) | ⬜ | `v0.3.0-ai` |
| ۴ | Response (Remote Control + Playbook + Audit) | ⬜ | `v0.4.0-response` |
| ۵ | Advanced (Threat Intel + YARA + SOAR + Compliance) | ⬜ | `v1.0.0` |

جزئیات: [`PROGRESS.md`](PROGRESS.md) · چک‌لیست تست: [`TEST_CHECKLIST.html`](TEST_CHECKLIST.html) · تغییرات: [`CHANGELOG.md`](CHANGELOG.md) · مستندات: [`docs/`](docs/)

## معماری (خلاصه)

```
┌──────────────────────── Manager (سرور مرکزی) ────────────────────────┐
│  FastAPI (backend) ── PostgreSQL ── Redis                            │
│    │ JWT (کاربران) + Agent JWT / X-Agent-Key (Agentها)               │
│    │ Alert Engine ──► Telegram Bot (dry-run قابل تست)                │
│  React + Vite + Tailwind Dashboard (RTL فارسی)                       │
└───────────────────────────▲──────────────────────────────────────────┘
                            │ HTTPS/JSON (REST) [mTLS اختیاری]
┌───────────────────────────┴──────────────────────────────────────────┐
│  agent/sentinel_agent (Python): heartbeat · network · process        │
│  [فاز ۲+] file_integrity · honeypot · access_logger                  │
│  [فاز ۴+] remote_control · screen_view                               │
└──────────────────────────────────────────────────────────────────────┘
```

جزئیات کامل: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · API: [`docs/API.md`](docs/API.md) · امنیت: [`docs/SECURITY.md`](docs/SECURITY.md)

## ساختار مخزن

```
sentinel (itsentry)/
├── agent/                 # Agent جدید Sentinel (Python، REST/JWT)
│   ├── sentinel_agent/    # main.py، config.py، modules/، utils/
│   └── tests/
├── manager/
│   ├── backend/           # FastAPI، SQLAlchemy، Alembic، engines/، tests/
│   ├── frontend/          # React + Vite + TypeScript + Tailwind
│   └── docker-compose.yml # استک کامل: postgres، redis، backend، frontend
├── server/                # (legacy) سرور MQTT itsentry
├── agent-win/ agent-posix/ honeypot/ schema/   # (legacy) حفظ‌شده
├── docs/                  # ARCHITECTURE.md، API.md، SECURITY.md
├── scripts/               # backup.sh، backup.ps1، deploy.sh
├── .github/workflows/     # CI
├── PROGRESS.md · TEST_CHECKLIST.html · CHANGELOG.md · README.md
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
pip install -r requirements-dev.txt
cp sentinel_agent/config.example.yaml config.yaml   # manager_url و api_key را پر کنید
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
# E2E (Agent → Manager → alert تلگرام در حالت dry-run)
python scripts/e2e_mvp.py
```

## قوانین کاری پروژه

1. **قبل از هر تغییر** بکاپ: `scripts/backup.sh` (یا `powershell -File scripts/backup.ps1`) → `backups/sentinel_backup_<timestamp>.zip`
2. **هرگز secret در کد ننویس** — فقط `.env` (در `.gitignore`).
3. هر تغییر: CHANGELOG + PROGRESS + TEST_CHECKLIST + تست + commit استاندارد (`feat(module): ...`).
4. هر فاز یک tag: `v0.1.0-mvp`، `v0.2.0-detection`، ...

## اعلان‌های تلگرام

Alert Engine هشدارها را در جدول `alerts` ذخیره می‌کند و در صورت تنظیم `SENTINEL_TELEGRAM_BOT_TOKEN` و `SENTINEL_TELEGRAM_CHAT_ID` (و `SENTINEL_TELEGRAM_DRY_RUN=false`) به تلگرام می‌فرستد. در حالت پیش‌فرض dry-run، متن پیام لاگ می‌شود و هیچ درخواست خارجی ارسال نمی‌شود — مناسب تست و محیط‌های بسته.

## ملاحظات حقوقی

Agent به‌صورت سرویس پس‌زمینه و شفاف اجرا می‌شود (بدون مخفی‌کاری). ماژول‌های مشاهده صفحه/کنترل از راه دور (فاز ۴) فقط در پاسخ به رخداد، با ثبت در audit log و واترمارک فعال می‌شوند و باید در سیاست امنیتی و NDA کارکنان شفاف‌سازی شوند. جزئیات: [`docs/SECURITY.md`](docs/SECURITY.md).
