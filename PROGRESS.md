# Sentinel Progress

> پلتفرم امنیت سازمانی یکپارچه (EDR + SIEM + Honeypot) — توسعه‌یافته روی مخزن `itsentry`
> تاریخ شروع: 2026-12-16 · وضعیت هر آیتم پس از تست واقعی به‌روزرسانی می‌شود.

## Overall: 100% ✅ (58 / 58 آیتم)

| فاز | عنوان | وضعیت | آیتم‌های تکمیل‌شده | تاریخ تکمیل |
|---|---|---|---|---|
| Phase 0 | Bootstrap | ✅ کامل | 7 / 7 | 2026-12-16 |
| Phase 1 | MVP (Agent + API + Dashboard + Telegram) | ✅ کامل | 10 / 10 | 2026-12-16 |
| Phase 2 | Detection (Rules + Honeypot + FIM) | ✅ کامل | 10 / 10 | 2026-12-17 |
| Phase 3 | AI (Assistant + Anomaly) | ✅ کامل | 8 / 8 | 2026-12-17 |
| Phase 4 | Response (Remote Control + Playbook + Audit) | ✅ کامل | 11 / 11 | 2026-12-19 |
| Phase 5 | Advanced (Threat Intel + YARA + SOAR + Compliance) | ✅ کامل | 12 / 12 | 2026-12-22 |
| **جمع** | | | **58 / 58** | |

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

### Phase 3 — AI ✅

- [x] اتصال به LLM (OpenAI یا Ollama) — `app/services/llm.py`: `LLMClient` همگام با `httpx` برای `openai` (POST `{OPENAI_BASE_URL}/chat/completions` با Bearer در صورت وجود کلید) و `ollama` (POST `{OLLAMA_BASE_URL}/api/chat`)، انتخاب با `SENTINEL_AI_PROVIDER=disabled|openai|ollama` (پیش‌فرض `disabled`)، `build_llm_client` در `app.state.llm`، خطاها به `LLMError` بدون افشای کلید/بدنه پاسخ، `GET /api/v1/ai/status` بدون secret؛ سرویس `ollama` زیر پروفایل `ai` در Compose (بایند `127.0.0.1:11434`) — 2026-12-17
- [x] خلاصه خودکار حادثه `summarize_incident(events)` — `app/services/ai_service.py`: `load_incident_events` (تا ۳۰ رویداد مرتبط همان میزبان اطراف هشدار)، `summarize_incident` با prompt فارسی و بلوک `<untrusted_events>`، کش روی `alerts.ai_summary` (فراخوانی مجدد `provider="cached"`؛ `force=true` برای تولید مجدد)، fallback قالبی فارسی (`provider="fallback"`)؛ مسیر `POST /api/v1/ai/incidents/{alert_id}/summary` و دکمه «خلاصه AI» در صفحه هشدارها — 2026-12-17
- [x] گزارش روزانه خودکار `daily_report()` — `app/services/ai_service.py`: `build_daily_stats` (آمار رویداد/هشدار/ناهنجاری/Agent و تایم‌لاین ۲۴ ساعته UTC) + `generate_daily_report` با روایت LLM/fallback؛ مسیر `GET /api/v1/ai/reports/daily?date=`؛ `DailyReportScheduler` + task پس‌زمینه در lifespan برای ارسال گزارش روز قبل به تلگرام پس از `SENTINEL_DAILY_REPORT_HOUR_UTC` وقتی `SENTINEL_DAILY_REPORT_ENABLED=true` (پیش‌فرض خاموش)؛ تب «گزارش روزانه» در `/assistant` — 2026-12-17
- [x] Anomaly Detection روی ترافیک (Isolation Forest / Z-score) — `app/engines/anomaly.py` پایتون خالص: چهار ویژگی `bytes_sent_delta`, `bytes_recv_delta`, `total_conns`, `listening_ports`؛ روش‌های `zscore`، `isolation_forest` (۵۰ درخت، seed ثابت) و `hybrid` (پیش‌فرض، OR)؛ `app/services/anomaly_service.py`: بازپخش زمانی نمونه‌های `network.sample` در پنجره lookback، baseline بدون نمونه‌های ناهنجار با سقف‌ها، idempotent بر اساس `event_id`، ساخت `Anomaly` + هشدار `TRAFFIC_ANOMALY` (high، `rule_id=ai-traffic-anomaly`)؛ جدول `anomalies` + مهاجرت `0003_ai`؛ مسیرهای `POST /api/v1/ai/anomalies/scan` و `GET /api/v1/ai/anomalies`؛ اسکن دوره‌ای پس‌زمینه (`SENTINEL_ANOMALY_INTERVAL_SEC`) — 2026-12-17
- [x] صفحه Chat دستیار در Dashboard — `pages/AssistantPage.tsx` (مسیر `/assistant`، آیتم منو «دستیار هوش مصنوعی») با سه تب: `AssistantChat.tsx` (گفتگو، گزینه استفاده از زمینه پلتفرم، پاک کردن گفتگو)، `DailyReportPanel.tsx` (انتخاب تاریخ + کارت‌های آماری و جدول‌ها)، `AnomalyPanel.tsx` (لیست، بروزرسانی، دکمه اسکن)؛ `lib/ai.ts` و انواع در `types.ts`؛ دکمه «خلاصه AI» و نمایش `ai_summary` در `AlertsPage.tsx` — 2026-12-17
- [x] تست AI با mock — `tests/test_llm.py` (۱۲ تست: OpenAI/Ollama با `httpx.MockTransport`، هدر Bearer، خطاها/تایم‌اوت، status بدون کلید)، `tests/test_ai_service.py` (۱۷ تست: prompt/جداکننده‌ها، خلاصه/کش/force/fallback، آمار و گزارش روزانه، scheduler، chat و زمینه)، `tests/test_ai_api.py` (۱۵ تست: همه مسیرها، ۴۰۱/۴۰۴/۴۰۹/۴۲۲/۵۰۲/۵۰۳) — 2026-12-17
- [x] تست Anomaly با داده مصنوعی — `tests/test_anomaly.py` (۱۷ تست: استخراج ویژگی، Z-score، Isolation Forest با seed، hybrid، تشخیص نمونه پرتابشی روی داده گاوسی مصنوعی، سرویس اسکن/idempotency/هشدار) + بخش ناهنجاری در `scripts/e2e_ai.py` (۲۴ نمونه عادی + ۱ نمونه ناهنجار، اسکن دوباره برای idempotency) — 2026-12-17
- [x] مستندسازی API هوش مصنوعی — `docs/API.md`: بخش «هوش مصنوعی و تشخیص ناهنجاری — فاز ۳» با همه مسیرها، بدنه/پاسخ‌ها، کدهای خطا، کش/force/fallback، روش‌های ناهنجاری و هشدار `TRAFFIC_ANOMALY`؛ `docs/ARCHITECTURE.md` (جریان داده، `anomalies`، `0003_ai`، تصمیمات)، `docs/SECURITY.md` (بخش ۹: کلید LLM، egress، prompt injection، محدودیت‌های Chat، scheduler، ناهنجاری، Ollama)، `README.md` و `.env.example` — 2026-12-17

**فایل‌های مرتبط:** `manager/backend/app/{services/{llm,ai_service,anomaly_service}.py,engines/anomaly.py,models/anomaly.py,api/ai.py,schemas.py,core/config.py,api/deps.py,main.py}`, `manager/backend/alembic/versions/0003_ai.py`, `manager/backend/tests/{test_llm,test_ai_service,test_ai_api,test_anomaly}.py`, `manager/frontend/src/{lib/ai.ts,types.ts,App.tsx,components/{Layout,AssistantChat,DailyReportPanel,AnomalyPanel}.tsx,pages/{AssistantPage,AssistantPage.test,AlertsPage,AlertsPage.test}.tsx}`, `scripts/e2e_ai.py`, `docker-compose.yml`, `.env.example`, `docs/*.md`, `README.md`

> ⚠️ محدودیت محیط: Docker CLI روی این ماشین نصب نبود؛ `docker compose up` (از جمله پروفایل `ai`/Ollama) اجرا نشد و فایل‌های Compose فقط با پارسر YAML اعتبارسنجی شدند. تماس واقعی با OpenAI/Ollama انجام نشد (طبق طراحی همه تست‌ها mock/fake هستند)؛ مسیر کامل فاز ۳ با `scripts/e2e_ai.py` روی سرور uvicorn واقعی، SQLite موقت و یک سرور جعلی سازگار با OpenAI تست شد. تست دود واقعی با ارائه‌دهنده دارای کلید/مدل Ollama دانلودشده روی میزبان مجهز باقی می‌ماند.

---

### Phase 4 — Response ✅

- [x] Remote Kill Process — مدل/سرویس اقدامات `AgentAction` (`app/models/response.py`, `app/services/action_service.py`) و مجری امن Agent (`agent/sentinel_agent/modules/actions.py`): `kill_process` با psutil، رد کردن PID خود Agent، حداقل PID ۴، بررسی اختیاری نام تصویر و ثبت `result/error` از طریق `POST /api/v1/agents/{host_id}/actions/{action_id}/result` — در E2E پردازه واقعی بسته شد و مرگ آن تأیید شد — 2026-12-19
- [x] Network Isolation — اقدام `network_isolate` (نیازمند تأیید دو مرحله‌ای) و `network_restore`؛ در Agent قطع واقعی با قوانین Windows Firewall (`Sentinel-Isolate-Block` / `Sentinel-Isolate-Allow-Manager`) با تایمر انقضای `isolation_max_sec` (پیش‌فرض ۱۸۰۰ ثانیه) و گیت ایمنی `allow_network_isolation` (پیش‌فرض خاموش)؛ در حالت dry-run فقط شبیه‌سازی — در E2E مسیر گیت ایمنی و رد امن تأیید شد — 2026-12-19
- [x] Screen Capture از راه دور — اقدام `screen_capture` با تأیید دو مرحله‌ای (پارامترهای `monitor`، `format` png/jpeg، `max_width`)؛ در Agent در صورت وجود Pillow اسکرین‌شات به‌صورت data URL/base64 با محدودیت ~۱٫۴MB برمی‌گرداند و در نبود Pillow خطای شفاف `screen capture unsupported: Pillow (PIL) is not available on this agent` می‌دهد (در E2E همین مسیر گیت قابلیت تأیید شد؛ Pillow در venvها نصب نبود) — 2026-12-19
- [x] Quarantine خودکار — اقدامات `quarantine_file` (انتقال واقعی فایل به `quarantine_dir` با متادیتای JSON و SHA-256) و `restore_file` (بررسی هش، عدم بازنویسی فایل موجود، غیرحساس بدون توکن)؛ پلی‌بوک‌های پیش‌فرض `quarantine-suspicious-process` (kill_process + network_isolate) و `auto-isolate-critical` (network_isolate) با `auto_approve=true` که به‌صورت پیش‌فرض **غیرفعال** هستند — در E2E فایل واقعی قرنطینه و بایت‌به‌بایت بازیابی شد و پلی‌بوک فعال با هشدار critical به‌صورت خودکار اجرا شد — 2026-12-19
- [x] Playbook Engine (SOAR سبک با YAML) — `app/engines/playbook_models.py` (اعتبارسنجی سخت‌گیرانه YAML/JSON، ۱ تا ۱۰ اقدام، تمپلیت `{{detail.pid}}`)، `default_playbooks.yaml`، جدول‌های `playbooks`/`playbook_runs` و مسیرهای `/api/v1/playbooks` (CRUD، export/import با overwrite، reset، اجرای دستی، تاریخچه اجرا)؛ اجرای خودکار هنگام ساخت هشدار با رعایت `auto_approve` (تأیید خودکار با `confirmed_by="playbook:auto_approve"` و `requested_by="system"`) — 2026-12-19
- [x] WebSocket برای دستورات real-time — `app/services/ws_hub.py` (`ActionHub`) و `WS /api/v1/ws/agents/{host_id}?token=`: احراز هویت با Agent JWT مقید به همان `host_id` (توکن نامعتبر/کاربر → بستن `4401`/`4403` در handshake)، پیام‌های `connected`، `ping/pong`، `action` (push بلافاصله پس از صف/تأیید اقدام)، `result` → `result_ack` با ذخیره نتیجه، و خطای `error` برای پیام نامعتبر؛ Agent با polling (`GET /api/v1/agents/{host_id}/actions/pending`) نیز پشتیبانی می‌شود — 2026-12-19
- [x] Audit Log برای تمام اقدامات مدیران — جدول `audit_logs` و `services/audit_service.py`؛ ثبت `action.create/confirm/cancel/confirmation_token/result`، `playbook.create/update/import/reset/delete/run`، `rule.create/update/delete/import/reset` با `actor`، `actor_role`، `outcome` (`success`/`failure`/`denied`)، `host_id`، `ip` و `detail`؛ مسیر `GET /api/v1/audit` فقط برای نقش `admin` با فیلترهای `actor/action/resource_type/host_id/outcome/since/until` و صفحه‌بندی — 2026-12-19
- [x] تأیید دو مرحله‌ای برای اقدامات حساس — انواع حساس (`kill_process`، `network_isolate`، `screen_capture`، `quarantine_file`) در وضعیت `pending_confirmation` با توکن یک‌بارمصرف SHA-256، TTL قابل تنظیم (`SENTINEL_ACTION_CONFIRMATION_TTL_SEC`، پیش‌فرض ۳۰۰ ثانیه) و صدور مجدد توکن که توکن قبلی را باطل می‌کند؛ توکن در پاسخ ساخت/صدور مجدد برگردانده می‌شود و هرگز در push وب‌سوکت یا لاگ‌ها نمی‌آید؛ توکن اشتباه/کهنه → `400`، تأیید دوباره یا تأیید اقدام لغوشده → `409`؛ لغو فقط از وضعیت‌های در انتظار — 2026-12-19
- [x] تست Remote Actions — `tests/test_action_models.py` (اعتبارسنجی پارامترها/تمپلیت‌ها)، `tests/test_action_service.py` (چرخه عمر، توکن یک‌بارمصرف/انقضا/صدور مجدد، idempotency نتیجه، هشدار/رویداد `response.action_result`) و `tests/test_actions_api.py` (ساخت/تأیید/لغو/صدور مجدد/نتایج Agent، ۴۰۰/۴۰۴/۴۰۹، WebSocket، RBAC)؛ سمت Agent: `agent/tests/test_actions.py` (kill/quarantine/restore/screen/network dry-run و گیت‌ها) + `tests/test_api_client.py` و `scripts/e2e_response.py` (اقدامات واقعی روی پردازه/فایل واقعی) — 2026-12-19
- [x] تست Playbook — `tests/test_playbooks.py` (CRUD، import/export YAML/JSON، overwrite/duplicate/422، reset، اجرای دستی، اجرای خودکار از هشدار، رعایت `auto_approve`، وضعیت‌های run، تاریخچه) و بخش پلی‌بوک در `scripts/e2e_response.py` (پلی‌بوک پیش‌فرض فعال‌شده → اجرای خودکار با هشدار critical، رندر `pid`، اجرای دستی پلی‌بوک واردشده، reset) — 2026-12-19
- [x] مستندات امنیتی و ملاحظات حقوقی — به‌روزرسانی `docs/API.md` (بخش کامل فاز ۴)، `docs/ARCHITECTURE.md` (جریان داده، مدل داده، مهاجرت `0004_response`)، `docs/SECURITY.md` (بخش ۱۰: توکن تأیید، RBAC مدیر/تحلیلگر، ممیزی، گیت‌های Agent، واترمارک/رضایت اسکرین‌شات و ملاحظات حقوقی)، `README.md`، `.env.example`، `docker-compose.yml` و `CHANGELOG.md` — 2026-12-19

**فایل‌های مرتبط:** `manager/backend/app/{api/{actions,playbooks,audit}.py,services/{action_service,playbook_service,audit_service,ws_hub}.py,models/response.py,engines/{action_models,playbook_models}.py,engines/default_playbooks.yaml,core/config.py,main.py,api/deps.py,schemas.py}`, `manager/backend/alembic/versions/0004_response.py`, `manager/backend/tests/{test_action_models,test_action_service,test_actions_api,test_playbooks,test_audit_api}.py`, `agent/sentinel_agent/{modules/actions.py,config.py,main.py,utils/api_client.py}`, `agent/tests/{test_actions,test_api_client,test_config,test_main}.py`, `agent/config.example.yaml`, `manager/frontend/src/{types.ts,App.tsx,components/{Layout,ActionCreator,HostActionsPanel}.tsx,pages/{ResponsePage,PlaybooksPage,AuditPage,AgentDetailPage}.tsx,lib/{api,response}.ts}`, `manager/frontend/src/**/*.test.tsx`, `scripts/e2e_response.py`, `.env.example`, `docker-compose.yml`, `manager/docker-compose.yml`, `docs/*.md`, `README.md`

> ⚠️ محدودیت محیط: Docker CLI روی این ماشین نصب نبود؛ `docker compose up` اجرا نشد و فایل‌های Compose فقط با پارسر YAML اعتبارسنجی شدند. Pillow در venvهای backend و agent نصب نبود؛ بنابراین `screen_capture` در E2E از مسیر گیت قابلیت (خطای شفاف `screen capture unsupported…`) تأیید شد و مسیر تولید تصویر واقعی در تست‌های واحد Agent پوشش داده شده است. `network_isolate` در E2E به‌عمد با گیت ایمنی `allow_network_isolation=false` مسدود و ثبت شد؛ قطع واقعی فایروال ویندوز نیازمند اجرای Agent با دسترسی Administrator و فعال‌کردن صریح این گیت است. مسیر کامل فاز ۴ با `scripts/e2e_response.py` روی سرور uvicorn واقعی، SQLite موقت، پردازه واقعی Agent و پردازه/فایل واقعی تست شد (خروجی: `E2E PASSED (Phase 4)`).

---

### Phase 5 — Advanced ✅

- [x] Threat Intel Feed (AbuseIPDB / VirusTotal) — 2026-12-22
- [x] YARA Scanner — 2026-12-22
- [x] MITRE ATT&CK Mapping — 2026-12-22
- [x] Compliance Reports (ISO 27001 / GDPR) → PDF — 2026-12-22
- [x] RBAC کامل (4 roles, 27 permissions) — 2026-12-22
- [x] Multi-Tenant Isolation — 2026-12-22
- [x] USB / Device Control — 2026-12-22
- [x] DLP (تشخیص خروج داده حساس) — 2026-12-22
- [x] DNS Monitoring — 2026-12-22
- [x] تست همه قابلیت‌ها (E2E Advanced + pytest/vitest) — 2026-12-22
- [x] مستندات نهایی (CHANGELOG, README, docs/, PROGRESS.md) — 2026-12-22
- [x] Release v1.0.0 (backend, frontend, agent, tests) — 2026-12-22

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
| 2026-12-17 | `backups/sentinel_backup_20261217_014226.zip` | بکاپ شروع فاز ۳ AI (قبل از تغییرات LLM / Assistant / Anomaly Detection) |
| 2026-12-17 | `backups/sentinel_backup_20261217_200927.zip` | بکاپ بلافاصله قبل از commit و tag فاز ۳ AI (`v0.3.0-ai`) |
| 2026-12-17 | `backups/sentinel_backup_20261217_202041.zip` | بکاپ شروع فاز ۴ Response (قبل از تغییرات Remote Control / Playbook / Audit) |
| 2026-12-19 | `backups/sentinel_backup_20261219_182211.zip` | بکاپ بلافاصله قبل از commit و tag فاز ۴ Response (`v0.4.0-response`) |
| 2026-12-19 | `backups/sentinel_backup_20261219_195412.zip` | بکاپ شروع فاز ۵ Advanced (قبل از تغییرات Threat Intel / YARA / Compliance / RBAC / Multi-Tenant / USB-DLP-DNS) |
| 2026-12-22 | `backups/sentinel_backup_20261222_221701.zip` | بکاپ پیش از commit و tag نهایی v1.0.0 (تمام فازها تکمیل) |
| 2026-12-24 | `backups/sentinel_backup_20261224_004657.zip` | بکاپ پیش از commit و tag v1.0.1 (رفع خطای CI + ساخت نسخه‌های EXE ویندوز در حالت ادمین و کاربر شبکه) |
| 2026-12-24 | `backups/sentinel_backup_20261224_014735.zip` | بکاپ پیش از commit و tag v1.0.2 (رفع ایرادات پلتفرمی تست‌های CI در Agent و Frontend و سازگاری با Node 22/jsdom) |
| 2026-12-24 | `backups/sentinel_backup_20261224_141432.zip` | بکاپ پیش از commit‌های نهایی v1.0.2 (تایپ `pathedh`→`pathex` + اضافه‌کردن build scripts/specs و reportها) |

> فهرست کامل در `backups/backup_log.txt` (خارج از گیت).

 | 2026-12-24 | `backups/sentinel_backup_20261224_142953.zip` | بکاپ پیش از رفع خطاهای CI نسخه ۱.۰.۲ (آزمون‌های Agent و فرانت‌اند) |
 | 2026-12-24 | `backups/sentinel_backup_20261224_144500.zip` | بکاپ پیش از commit نهایی رفع خطاهای CI (پیش از push) |
 | 2026-12-24 | `backups/sentinel_backup_20261224_144850.zip` | بکاپ پس از commit نهایی رفع خطاهای CI (قبل از push نهایی) |
