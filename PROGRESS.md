# Sentinel Progress

> پلتفرم امنیت سازمانی یکپارچه (EDR + SIEM + Honeypot) — توسعه‌یافته روی مخزن `itsentry`
> تاریخ شروع: 2026-12-16 · وضعیت هر آیتم پس از تست واقعی به‌روزرسانی می‌شود.

## Overall: 47% ⏳ (27 / 58 آیتم)

| فاز | عنوان | وضعیت | آیتم‌های تکمیل‌شده | تاریخ تکمیل |
|---|---|---|---|---|
| Phase 0 | Bootstrap | ✅ کامل | 7 / 7 | 2026-12-16 |
| Phase 1 | MVP (Agent + API + Dashboard + Telegram) | ✅ کامل | 10 / 10 | 2026-12-16 |
| Phase 2 | Detection (Rules + Honeypot + FIM) | ✅ کامل | 10 / 10 | 2026-12-17 |
| Phase 3 | AI (Assistant + Anomaly) | ⬜ شروع‌نشده | 0 / 8 | — |
| Phase 4 | Response (Remote Control + Playbook) | ⬜ شروع‌نشده | 0 / 11 | — |
| Phase 5 | Advanced (Threat Intel + YARA + SOAR + Compliance) | ⬜ شروع‌نشده | 0 / 12 | — |
| **جمع** | | | **27 / 58** | |

---

### Phase 0 — Bootstrap ✅

- [x] ساختار پوشه‌ها (`docs/`, `manager/backend`, `manager/frontend`, `agent/`, `scripts/`, `.github/workflows`) — 2026-12-16
- [x] Git repo + GitHub push (`origin` = `https://github.com/A-z-exe/itsentry`, شاخه `main`) — 2026-12-16
- [x] `PROGRESS.md` با تمام آیتم‌های فازها — 2026-12-16
- [x] `TEST_CHECKLIST.html` کامل و تعاملی (۵۸ آیتم، localStorage، خروجی JSON/HTML) — 2026-12-16
- [x] `scripts/backup.sh` (+ `backup.ps1`) ساخته و تست شد — 2026-12-16
- [x] `.gitignore` کامل (Python، Node، .NET، secrets، backups) — 2026-12-16
- [x] `README.md` اولیه + `CHANGELOG.md` + `docs/` — 2026-12-16

**فایل‌های مرتبط:** `scripts/backup.sh`, `scripts/backup.ps1`, `scripts/deploy.sh`, `.gitignore`, `.env.example`, `README.md`, `CHANGELOG.md`, `TEST_CHECKLIST.html`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/SECURITY.md`, `.github/workflows/ci.yml`

---

### Phase 1 — MVP ✅

- [x] Agent heartbeat به Manager (`POST /api/v1/agents/heartbeat`) — 2026-12-16
- [x] ارسال event از Agent (`POST /api/v1/agents/events`) — 2026-12-16
- [x] ذخیره در PostgreSQL (SQLAlchemy + Alembic، مهاجرت `0001_initial`؛ تست‌ها روی SQLite و E2E روی SQLite موقت) — 2026-12-16
- [x] ارسال هشدار تلگرام (Alert Engine + TelegramNotifier با حالت‌های `disabled` / `dry_run` / `configured`) — 2026-12-16
- [x] Dashboard لیست Agentها + وضعیت آنلاین/آفلاین (فیلتر وضعیت، جستجو، صفحه جزئیات) — 2026-12-16
- [x] Dashboard نمایش Events با فیلتر (host_id، type، since/until، صفحه‌بندی) — 2026-12-16
- [x] Login با JWT (bcrypt، `POST /api/v1/auth/login`، ذخیره امن توکن، خروج خودکار روی 401) — 2026-12-16
- [x] `docker-compose up` (postgres، redis، backend، frontend؛ به‌همراه پروفایل‌های `ai` و `legacy`؛ فایل‌های Compose با YAML parser اعتبارسنجی شدند — Docker در این محیط نصب نبود و اجرای واقعی compose انجام نشد) — 2026-12-16
- [x] تست end-to-end: Agent → Manager → Telegram (اسکریپت `scripts/e2e_mvp.py` با سرور uvicorn واقعی، پردازه واقعی Agent، Telegram dry-run و بررسی APIهای داشبورد — موفق) — 2026-12-16
- [x] تست‌های pytest برای API (۶۶ تست، پوشش ۹۹٪ backend؛ ۱۰۳ تست، پوشش ۹۹٪ agent؛ ۵۱ تست فرانت در ۹ فایل) — 2026-12-16

**فایل‌های مرتبط:** `agent/sentinel_agent/{main.py,config.py,modules/network_monitor.py,modules/process_monitor.py,utils/{api_client.py,logging.py}}`, `agent/{config.example.yaml,Dockerfile,requirements*.txt,pyproject.toml,tests/*}`, `manager/backend/app/{main.py,schemas.py,api/*,core/*,db/*,engines/alert_engine.py,models/*,services/*}`, `manager/backend/{alembic/*,tests/*,Dockerfile,docker-entrypoint.sh,requirements*.txt,pyproject.toml}`, `manager/frontend/src/*`, `manager/frontend/{Dockerfile,nginx.conf,src/**/*.test.tsx}`, `docker-compose.yml`, `manager/docker-compose.yml`, `scripts/e2e_mvp.py`, `.env.example`, `.github/workflows/ci.yml`, `docs/*.md`, `README.md`

> ⚠️ محدودیت محیط: Docker CLI روی این ماشین نصب نبود؛ صحت `docker-compose.yml` و `manager/docker-compose.yml` با پارسر YAML تأیید شد و مسیر کامل Agent → Manager → Alert Engine → Telegram (dry-run) → APIهای داشبورد با `scripts/e2e_mvp.py` روی پردازه‌های واقعی تست شد. اجرای `docker compose up` روی میزبان دارای Docker باقی مانده است.

---

### Phase 2 — Detection ✅

- [x] File Integrity Monitor کار کند (`watchdog` + sha256) — `modules/file_integrity.py`: baseline SHA-256، `watchdog` با fallback خودکار به polling، debounce، رویدادهای `fim.event` با `created/modified/deleted` و هش قبلی/جدید — 2026-12-17
- [x] Honeypot لاگ ثبت کند (پورت‌های جعلی 22, 23, 445, 3389) — `modules/honeypot.py`: listenerهای خام TCP با banner، ضبط حداکثر ۵۱۲ بایت، استخراج username و رویداد `honeypot.touch` (پیش‌فرض `[22, 23, 445, 3389]`، قابل تغییر با `honeypot_ports` / `SENTINEL_HONEYPOT_PORTS`) — 2026-12-17
- [x] Rule Engine قابل تنظیم (YAML/JSON + CRUD API) — `engines/rule_models.py`، `engines/rule_engine.py`، `engines/default_rules.yaml` (۷ قانون built-in)، جدول `rules` + مهاجرت `0002_rules`، مسیرهای `/api/v1/rules` (list/create/get/put/patch/delete/export/import/reset) با hot reload و اعتبارسنجی Pydantic — 2026-12-17
- [x] تشخیص port scan (> 10 پورت در 5 ثانیه) — جمع‌آوری اتصال‌ها در `modules/port_scan.py` و ارسال `network.connection`؛ قانون آستانه‌ای `port-scan` (`distinct port` گروه‌بندی `source_ip`، `gt 10`، پنجره ۵ ثانیه) → `PORT_SCAN` (high) — 2026-12-17
- [x] تشخیص process مشکوک — قانون `suspicious-process` روی `process.suspicious` → `SUSPICIOUS_PROC` (medium) + اسکنر امتیاز ریسک Agent (فاز ۱) — 2026-12-17
- [x] تشخیص تغییر فایل حساس (`/etc` و معادل‌ها) — `fim_sensitive_patterns` پیش‌فرض `/etc`، `/usr/bin`، `/usr/sbin`، `/bin`، `/sbin`، `c:/windows/system32/config`، `c:/windows/system32/drivers/etc`؛ قانون `sensitive-file-change` → `SENSITIVE_FILE_CHANGE` (critical) در برابر `FIM_VIOLATION` (high) برای تغییرات عادی — 2026-12-17
- [x] صفحه Rules در Dashboard (CRUD) — `RulesPage.tsx` + `RuleForm.tsx` + `RuleTransferPanel.tsx` + `lib/rules.ts` + `lib/ruleForm.ts`: لیست/فیلتر/جستجو، ایجاد و ویرایش قوانین match و threshold، فعال/غیرفعال‌سازی با PATCH، حذف با تأیید، reset و export/import YAML/JSON — 2026-12-17
- [x] صفحه Alerts با سطح‌بندی (زرد/نارنجی/قرمز) — سطح `medium` به زرد، `high` نارنجی و `critical` قرمز نگاشت شد (`lib/format.ts` + `SeverityBadge`) و در لیست/جزئیات هشدارها و داشبورد نمایش داده می‌شود — 2026-12-17
- [x] تست‌های واحد Rule Engine — `tests/test_rule_engine.py` (عملگرها، شرط‌ها، پنجره‌های threshold برای distinct/count/sum، ترتیب اولویت، cooldown، hot reload، parse/dump سند) + `tests/test_rules_api.py` (CRUD، ۴۰۹/۴۲۲/۴۰۴، import/export، reset، sync موتور) — 2026-12-17
- [x] تست end-to-end سناریوی کاتالوگ (فایل مشکوک → port scan → هشدار) — `scripts/e2e_detection.py` با سرور uvicorn واقعی، پردازه واقعی Agent (FIM + honeypot) و Telegram dry-run: فایل حساس → `SENSITIVE_FILE_CHANGE`، فایل عادی → `FIM_VIOLATION`، تماس honeypot → `HONEYPOT_TOUCHED`، ۱۲ پورت متمایز → `PORT_SCAN`، CRUD قوانین و hot reload، بررسی هشدارهای داشبورد — موفق — 2026-12-17

**فایل‌های مرتبط:** `agent/sentinel_agent/{config.py,main.py,modules/{file_integrity,honeypot,port_scan}.py}`, `agent/{config.example.yaml,requirements.txt,tests/{test_file_integrity,test_honeypot,test_port_scan,test_config,test_main}.py}`, `manager/backend/app/{engines/{rule_models,rule_engine,alert_engine}.py,engines/default_rules.yaml,models/rule.py,services/rule_service.py,api/rules.py,schemas.py,main.py}`, `manager/backend/{alembic/versions/0002_rules.py,tests/{test_rule_engine,test_rules_api,test_alert_engine}.py}`, `manager/frontend/src/{types.ts,App.tsx,components/{Layout,RuleForm,RuleTransferPanel}.tsx,pages/{RulesPage,RulesPage.test}.tsx,lib/{rules,ruleForm,ruleForm.test,format,api}.ts,test/helpers.tsx}`, `scripts/e2e_detection.py`, `.env.example`, `.gitignore`, `docs/*.md`, `README.md`

> ⚠️ محدودیت محیط: Docker CLI روی این ماشین نصب نبود؛ اجرای `docker compose up` انجام نشد. مسیر کامل تشخیص با `scripts/e2e_detection.py` و `scripts/e2e_mvp.py` روی پردازه‌های واقعی و SQLite موقت تست شد. در تست E2E پورت‌های honeypot روی پورت‌های آزاد موقت و مسیرهای FIM روی پوشه‌های موقت تنظیم شدند تا تست روی میزبان بدون دسترسی Administrator هم تکرارپذیر باشد؛ پورت‌های پیش‌فرض 22/23/445/3389 در تست‌های واحد Honeypot پوشش داده شده‌اند.

---

### Phase 3 — AI ⏳

- [ ] اتصال به LLM (OpenAI یا Ollama)
- [ ] خلاصه خودکار حادثه `summarize_incident(events)`
- [ ] گزارش روزانه خودکار `daily_report()`
- [ ] Anomaly Detection روی ترافیک (Isolation Forest / Z-score)
- [ ] صفحه Chat دستیار در Dashboard
- [ ] تست AI با mock
- [ ] تست Anomaly با داده مصنوعی
- [ ] مستندسازی API هوش مصنوعی

---

### Phase 4 — Response ⏳

- [ ] Remote Kill Process
- [ ] Network Isolation
- [ ] Screen Capture از راه دور
- [ ] Quarantine خودکار
- [ ] Playbook Engine (SOAR سبک)
- [ ] WebSocket real-time دستورات
- [ ] Audit Log مدیران
- [ ] تأیید دو مرحله‌ای برای اقدامات حساس
- [ ] تست Remote Actions
- [ ] تست Playbook
- [ ] مستندات امنیتی و ملاحظات حقوقی

---

### Phase 5 — Advanced ⏳

- [ ] Threat Intel Feed (AbuseIPDB / VirusTotal)
- [ ] YARA Scanner
- [ ] MITRE ATT&CK Mapping
- [ ] Compliance Reports (ISO 27001 / GDPR) → PDF
- [ ] RBAC کامل
- [ ] Multi-Tenant
- [ ] USB / Device Control
- [ ] DLP (تشخیص خروج داده حساس)
- [ ] DNS Monitoring
- [ ] تست همه قابلیت‌ها
- [ ] مستندات نهایی
- [ ] Release v1.0.0

---

## تاریخچه بکاپ‌ها (خلاصه)

| تاریخ | فایل | یادداشت |
|---|---|---|
| 2026-12-16 | `backups/sentinel_backup_20261216_221410.zip` | بکاپ اولیه قبل از فاز ۰ (۳۴ فایل) |
| 2026-12-16 | `backups/sentinel_backup_20261216_221505.zip` | تست اسکریپت بکاپ |
| 2026-12-16 | `backups/sentinel_backup_20261216_225127.zip` | بکاپ پیش از نهایی‌سازی مستندات فاز ۱ MVP |
| 2026-12-16 | `backups/sentinel_backup_20261216_225356.zip` | بکاپ بلافاصله قبل از commit و tag فاز ۱ MVP (`v0.1.0-mvp`) |
| 2026-12-17 | `backups/sentinel_backup_20261217_004528.zip` | بکاپ شروع فاز ۲ Detection (قبل از تغییرات Rule Engine / FIM / Honeypot) |
| 2026-12-17 | `backups/sentinel_backup_20261217_013710.zip` | بکاپ بلافاصله قبل از commit و tag فاز ۲ Detection (`v0.2.0-detection`) |

> فهرست کامل در `backups/backup_log.txt` (خارج از گیت).
