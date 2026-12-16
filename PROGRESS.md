# Sentinel Progress

> پلتفرم امنیت سازمانی یکپارچه (EDR + SIEM + Honeypot) — توسعه‌یافته روی مخزن `itsentry`
> تاریخ شروع: 2026-12-16 · وضعیت هر آیتم پس از تست واقعی به‌روزرسانی می‌شود.

## Overall: 12% ⏳ (7 / 58 آیتم)

| فاز | عنوان | وضعیت | آیتم‌های تکمیل‌شده | تاریخ تکمیل |
|---|---|---|---|---|
| Phase 0 | Bootstrap | ✅ کامل | 7 / 7 | 2026-12-16 |
| Phase 1 | MVP (Agent + API + Dashboard + Telegram) | ⏳ در انتظار شروع | 0 / 10 | — |
| Phase 2 | Detection (Rules + Honeypot + FIM) | ⬜ شروع‌نشده | 0 / 10 | — |
| Phase 3 | AI (Assistant + Anomaly) | ⬜ شروع‌نشده | 0 / 8 | — |
| Phase 4 | Response (Remote Control + Playbook) | ⬜ شروع‌نشده | 0 / 11 | — |
| Phase 5 | Advanced (Threat Intel + YARA + SOAR + Compliance) | ⬜ شروع‌نشده | 0 / 12 | — |
| **جمع** | | | **7 / 58** | |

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

### Phase 1 — MVP ⏳

- [ ] Agent heartbeat به Manager (`POST /api/v1/agents/heartbeat`)
- [ ] ارسال event از Agent (`POST /api/v1/agents/events`)
- [ ] ذخیره در PostgreSQL (SQLAlchemy + Alembic)
- [ ] ارسال هشدار تلگرام (Alert Engine)
- [ ] Dashboard لیست Agentها + وضعیت آنلاین/آفلاین
- [ ] Dashboard نمایش Events با فیلتر
- [ ] Login با JWT
- [ ] `docker-compose up` (postgres، redis، backend، frontend)
- [ ] تست end-to-end: Agent → Manager → Telegram
- [ ] تست‌های pytest برای API

**فایل‌های مرتبط (برنامه):** `agent/sentinel_agent/*`, `manager/backend/app/*`, `manager/backend/tests/*`, `manager/frontend/src/*`, `docker-compose.yml`

---

### Phase 2 — Detection ⏳

- [ ] File Integrity Monitor کار کند (`watchdog` + sha256)
- [ ] Honeypot لاگ ثبت کند (پورت‌های جعلی 22, 23, 445, 3389)
- [ ] Rule Engine قابل تنظیم (YAML/JSON + CRUD API)
- [ ] تشخیص port scan (> 10 پورت در 5 ثانیه)
- [ ] تشخیص process مشکوک
- [ ] تشخیص تغییر فایل حساس (`/etc` و معادل‌ها)
- [ ] صفحه Rules در Dashboard (CRUD)
- [ ] صفحه Alerts با سطح‌بندی (زرد/نارنجی/قرمز)
- [ ] تست‌های واحد Rule Engine
- [ ] تست end-to-end سناریوی کاتالوگ (فایل مشکوک → port scan → هشدار)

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

> فهرست کامل در `backups/backup_log.txt` (خارج از گیت).
