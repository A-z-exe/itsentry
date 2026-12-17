# Changelog

All notable changes to Sentinel are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/) and [SemVer](https://semver.org/).

## [Unreleased]

---

## [0.3.0-ai] — 2026-12-17

### Added
- **LLM integration (`app/services/llm.py`)**
  - `LLMClient(settings, transport=None, client=None)` with two providers selected by `SENTINEL_AI_PROVIDER=disabled|openai|ollama` (default `disabled`, no outbound calls): OpenAI-compatible `POST {base}/chat/completions` (Bearer header only when a key is configured, optional `OPENAI_BASE_URL` for compatible gateways) and Ollama `POST {base}/api/chat` (`stream: false`).
  - `build_llm_client(settings)` wired into `app.state.llm`; errors are normalised to `LLMError` with short provider/HTTP messages that never echo the body or API key; `status()` exposes `provider, enabled, model, base_url, api_key_configured` only.
  - Settings: `ai_provider`, `openai_api_key`, `openai_base_url`, `openai_model`, `ollama_base_url`, `ollama_model`, `ai_timeout_sec`, `ai_max_tokens`, `ai_temperature`.
- **AI service (`app/services/ai_service.py`)**
  - `summarize_incident` + `load_incident_events`: Persian incident summary from the alert and up to 30 related events of the same host around the alert time; cached on `alerts.ai_summary` (regenerate with `force`); deterministic Persian fallback (`provider="fallback"`) when the LLM is disabled or fails.
  - `build_daily_stats` / `generate_daily_report` (`daily_report()` endpoint): UTC-day statistics (events by type/host, 24-hour timeline, alerts by severity/category, anomalies, agents) plus an LLM or fallback narrative.
  - `DailyReportScheduler`: optional background loop sending yesterday's report to Telegram once per UTC day after `SENTINEL_DAILY_REPORT_HOUR_UTC` when `SENTINEL_DAILY_REPORT_ENABLED=true` (default off).
  - `build_chat_context` / `chat_with_assistant`: grounding snapshot (agents, open alerts, anomalies, 24h stats) and chat with up to 10 history messages.
  - All prompts are Persian and wrap untrusted data in `<untrusted_events>…</untrusted_events>` with delimiter stripping from input.
- **Anomaly detection (`app/engines/anomaly.py`, `app/services/anomaly_service.py`)**
  - Pure-Python feature extraction (`bytes_sent_delta`, `bytes_recv_delta`, `total_conns`, `listening_ports`) and detectors: `zscore`, seeded `isolation_forest` (50 trees) and `hybrid` (logical OR, default).
  - `scan_anomalies`: replays each host's `network.sample` events in the lookback window chronologically, builds baseline from non-anomalous samples (`min_samples`, `baseline_max`, `max_samples` caps), persists `Anomaly` rows and creates `TRAFFIC_ANOMALY` alerts (`severity=high`, `detail.rule_id="ai-traffic-anomaly"`) via the notifier; idempotent per `event_id`.
  - Settings: `anomaly_enabled`, `anomaly_method`, `anomaly_interval_sec`, `anomaly_min_samples`, `anomaly_zscore_threshold`, `anomaly_lookback_hours`, `anomaly_max_samples`, `anomaly_baseline_max`; periodic background scan task in `lifespan`.
  - Table `anomalies` (`app/models/anomaly.py`) + Alembic migration `0003_ai` (`down_revision="0002_rules"`).
- **AI API (`app/api/ai.py`, prefix `/api/v1/ai`, JWT user)**
  - `GET /status`; `POST /incidents/{alert_id}/summary` (`{force}`; cached → `provider="cached"`); `GET /reports/daily?date=YYYY-MM-DD`; `POST /chat`; `POST /anomalies/scan` (409 when disabled); `GET /anomalies` (`host_id`, `alert_id`, `limit`, `offset`).
  - Pydantic schemas `IncidentSummaryRequest/Response`, `DailyReportOut`, `ChatMessage/Request/Response`, `AnomalyOut/ListResponse/ScanResponse`, `AIStatusResponse` (`app/schemas.py`).
- **Dashboard (Assistant page)**
  - Route `/assistant` with nav item «دستیار هوش مصنوعی» and three tabs: chat with the assistant (`AssistantChat`, optional platform context, clear conversation), daily report picker with stat cards and breakdown tables (`DailyReportPanel`), traffic anomalies list with scan/refresh (`AnomalyPanel`).
  - `src/lib/ai.ts` API client + types; Alerts page «خلاصه AI» button and `ai_summary` rendering on alert cards/details.
- **Tooling & docs**
  - `scripts/e2e_ai.py`: real uvicorn backend + fake OpenAI-compatible HTTP server (no internet/real key) covering status → ingest normal + anomalous traffic → anomaly scan + idempotency → `TRAFFIC_ANOMALY` alert → cached/forced incident summary → daily report → grounded chat with history.
  - `agent` dependencies unchanged; backend `requirements.txt` adds `PyYAML>=6.0` (explicit for rule YAML); `docker-compose.yml` wires Phase 3 env vars and Ollama default `http://ollama:11434`; `.env.example` documents AI, anomaly and daily-report settings; `docs/API.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `README.md` updated (AI API, data flow, LLM egress/prompt-injection/threat notes).
  - Version bumped to `0.3.0` (backend, frontend; agent remains `0.2.0`).

### Changed
- `app/main.py` lifespan starts the anomaly scan task and daily-report scheduler alongside the offline sweeper and cancels them on shutdown.
- `app/api/deps.py` adds `get_llm`; `app/services/telegram.py` adds a helper used by the daily report delivery; `app/models/__init__.py` registers `Anomaly`.
- `AlertOut`/alert details now surface `ai_summary` (generated on demand, never automatically to avoid surprise LLM spend).

### Security
- Provider is `disabled` by default; outbound LLM egress only goes to the admin-configured base URL (`OPENAI_BASE_URL` / `OLLAMA_BASE_URL`), never to user-supplied URLs. No API key is logged, returned by `/status`, or included in error messages.
- Untrusted event/alert/context data is delimited with `<untrusted_events>` (delimiters stripped from inputs) and system prompts instruct the model to treat it as data only; model output is rendered as escaped plain text, never executed.
- Chat requires a user JWT, forbids extra fields, bounds message (4000 chars) and history (20 messages, last 10 sent), and builds platform context server-side only.
- Incident summaries are cached on the alert (`force=true` required to regenerate), and `POST /anomalies/scan` requires JWT; anomaly scanning is offline and bounded by lookback/sample caps with idempotent `event_id` uniqueness.
- `docs/SECURITY.md` adds a Phase 3 section covering LLM key handling, egress allowlisting, prompt injection, chat limits, scheduler dry-run, anomaly scan safety and Ollama exposure (bound to `127.0.0.1`).

### Tests
- Backend: 187 tests passed (61 new in `test_llm.py`, `test_ai_service.py`, `test_ai_api.py`, `test_anomaly.py`), 98% coverage; `ruff check` and `black --check` clean; Alembic `upgrade head` verified on SQLite (`0003_ai`, `anomalies` table present).
- Agent: 137 tests passed (unchanged); frontend: 72 tests passed in 12 files (incl. `AssistantPage.test.tsx`), ESLint, Prettier and `tsc && vite build` clean.
- E2E: `scripts/e2e_ai.py` passed; `scripts/e2e_mvp.py` and `scripts/e2e_detection.py` re-run passed.

### Known limitations
- Docker CLI is still unavailable in the build environment, so `docker compose up` (including the `ai` Ollama profile) was not executed; compose files were validated with a YAML parser and the full Phase 3 flow was exercised with real local processes and a fake OpenAI server.
- No real OpenAI/Ollama call was made in tests (by design, mocked/fake transports only); a live provider smoke test remains for an environment with network/credentials and a pulled Ollama model.
- `DailyReportScheduler.last_sent_date` is in-memory: a backend restart after the configured hour may resend the same day's report once.
- Chat replies are not persisted server-side; conversation history lives only in the browser tab for the current session.

---

## [0.2.0-detection] — 2026-12-17

### Added
- **Rule Engine (Backend)**
  - `app/engines/rule_models.py`: Pydantic rule document (`RuleDefinition`, `RuleCondition`) with 16 match operators (`equals`, `not_equals`, `contains`, `not_contains`, `startswith`, `endswith`, `regex`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte`, `exists`, `not_exists`), `match` and `threshold` (`distinct`/`count`/`sum`) rule kinds, YAML/JSON document parser/dumper (`parse_rules_document` / `dump_rules_document`, safe_load, duplicate-id rejection, Persian error wrapping).
  - `app/engines/rule_engine.py`: priority-ordered evaluation (`(-priority, id)`), nested field resolution, per-`(rule, host, group)` sliding-window threshold evaluation with out-of-order handling, negative sum clamping, bounded detail values; `RuleEngine.replace_rules/reset` for hot reload.
  - `app/engines/default_rules.yaml`: 7 built-in rules — `sensitive-file-change` (`SENSITIVE_FILE_CHANGE`, critical), `file-integrity-change` (`FIM_VIOLATION`, high), `suspicious-process` (`SUSPICIOUS_PROC`, medium), `honeypot-touch` (`HONEYPOT_TOUCHED`, critical), `panel-access-attempt` (`PANEL_ACCESS_ATTEMPT`, critical), `port-scan` (`PORT_SCAN`, high; distinct `port` per `source_ip`, > 10 in 5 s), `traffic-spike` (`TRAFFIC_SPIKE`, warning; sum `bytes_sent_delta` ≥ `SENTINEL_TRAFFIC_SPIKE_MB_MIN` MB in `SENTINEL_TRAFFIC_WINDOW_SEC`).
  - `app/engines/alert_engine.py`: now delegates to `RuleEngine`; per-(host, category) cooldown with per-rule `cooldown_sec` override; alert `detail` includes `rule_id`/`rule_name`.
  - Table `rules` (`app/models/rule.py`) + Alembic migration `0002_rules` (indexes on `enabled`, `event_type`, `category`, `severity`).
  - `app/services/rule_service.py`: default-rule seeding (adapting `traffic-spike` to env settings), list/effective/upsert/replace/reset helpers, engine sync; seeding + sync wired into app lifespan.
  - Rules API (`app/api/rules.py`, JWT): `GET /api/v1/rules` (filters `enabled`, `event_type`, `severity`; ordered `{items, total}`), `POST` (201, 409 duplicate id), `GET /export?format=yaml|json`, `POST /import` (`{content, format: auto|yaml|json, replace}`; 422 invalid), `POST /reset`, `GET/PUT/PATCH/DELETE /{rule_id}` (PATCH partial; PUT id mismatch → 422; delete → 204); every mutation hot-reloads the engine.
- **Agent collectors (Phase 2)**
  - `modules/file_integrity.py`: SHA-256 baseline (in-memory + optional JSON file), `FileIntegrityMonitor` with debounce, `watchdog` observer with automatic polling fallback, `FimCollector`, emits `fim.event` (`path, action, hash, previous_hash, size, sensitive`); sensitive path patterns (`/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, Windows `System32\config` and `drivers\etc`).
  - `modules/honeypot.py`: raw TCP fake listeners (default 22/23/445/3389) with service banners, captures up to 512 bytes, extracts username, emits `honeypot.touch` (`port, service, source_ip, source_port, banner, bytes, username`); bind failures are logged and skipped.
  - `modules/port_scan.py`: `collect_connections`, `PortScanDetector` (distinct ports per source within window), emits `network.connection` for each new `(source_ip, port)` with `scan_detected` hint.
  - Config: `fim_*`, `honeypot_*`, `port_scan_*` settings with validation, env overrides (`SENTINEL_FIM_ENABLED`, `SENTINEL_HONEYPOT_ENABLED`, `SENTINEL_HONEYPOT_PORTS`, `SENTINEL_PORT_SCAN_ENABLED`), updated `agent/config.example.yaml`; `AgentApp` runs 7 threads (heartbeat, sender, network, process, fim, honeypot, port-scan); `watchdog>=4.0` dependency.
- **Dashboard (Frontend)**
  - Rules page (`/rules`, nav «قوانین»): list with enabled/severity filters and local search, create/edit form (`RuleForm`) supporting `match` and `threshold` rules, quick enable/disable via PATCH, delete with confirmation, reset to defaults, export/import YAML/JSON panel (`RuleTransferPanel`) with copy-to-clipboard and validation messages.
  - Rule helpers/types/API client (`lib/rules.ts`, `lib/ruleForm.ts`, `api.ts` rules methods, `types.ts` rule types) and unit tests (`lib/ruleForm.test.ts`).
  - Alerts severity colours aligned to yellow/orange/red (`medium` yellow, `high` orange, `critical` red).
- **E2E & tooling**
  - `scripts/e2e_detection.py`: real uvicorn backend + real agent process E2E — sensitive FIM → `SENSITIVE_FILE_CHANGE`, regular FIM → `FIM_VIOLATION`, honeypot touch → `HONEYPOT_TOUCHED`, 12 distinct ports → `PORT_SCAN`, rule CRUD/duplicate/import/export/reset with hot reload, dashboard alerts/stats checks.
  - `.env.example`: Phase 2 rules section and agent-side flags; `.gitignore`: root-anchored Python `/lib/` so `manager/frontend/src/lib/` is tracked (previously ignored, which had hidden the frontend API/format helpers and their tests from git).
  - Version bumped to `0.2.0` (backend, agent, frontend).

### Changed
- `AlertEngine` rules are data-driven from the `rules` table / rule engine instead of hard-coded conditions; `TRAFFIC_SPIKE` is now a threshold rule whose default threshold follows `SENTINEL_TRAFFIC_SPIKE_MB_MIN` / `SENTINEL_TRAFFIC_WINDOW_SEC`.
- `fim.event` payload enriched with `hash`, `previous_hash`, `sensitive`; `honeypot.touch` payload enriched with `port, service, source_ip, source_port, banner, bytes, username`.
- `SEVERITY_ORDER` in alert engine: `critical, high, medium, warning, low`; alert medium badge colour changed from amber to yellow.

### Security
- Rule documents are parsed with `yaml.safe_load`, bounded in size (500k chars), validated with Pydantic and regex-compiled at rule creation; rules API is JWT-protected and hot-reloads atomically.
- FIM sends only metadata and SHA-256 hashes (never file contents); honeypot captures at most 512 bytes and must only be exposed on internal networks; honeypot port conflicts are logged and skipped.
- `docs/SECURITY.md` extended with Phase 2 operational and legal notes (FIM permissions, baseline file protection, honeypot exposure, untrusted captured input escaping).

### Tests
- Backend: 126 tests passed, 98% coverage (ruff + black clean).
- Agent: 137 tests passed, 98% coverage (ruff + black clean).
- Frontend: 65 tests passed in 11 files (incl. new `RulesPage` and rule-form tests); `tsc && vite build`, ESLint and Prettier checks clean.
- E2E: `scripts/e2e_detection.py` passed; `scripts/e2e_mvp.py` re-run passed.

### Known limitations
- Docker CLI was still unavailable in the build environment, so `docker compose up` was not executed; compose files remain YAML-validated from Phase 1 and the stack was exercised via real local processes in the E2E scripts.
- Sliding-window threshold state is in-memory and resets on backend restart (documented in `docs/ARCHITECTURE.md`).
- E2E uses free high honeypot ports and temporary FIM directories so it runs without Administrator privileges; default ports 22/23/445/3389 are covered by unit tests.

## [0.1.0-mvp] — 2026-12-16

### Added
- **Backend (FastAPI + SQLAlchemy 2 + Alembic)**
  - App factory with lifespan (admin seeding, background offline sweeper), centralized JSON logging (stdlib), CORS, `/health` (`disabled` / `dry_run` / `configured` Telegram modes).
  - Models and Alembic migration `0001_initial`: `users`, `agents`, `events`, `alerts`.
  - User auth: `POST /api/v1/auth/login` (bcrypt + HS256 JWT), `GET /api/v1/auth/me`.
  - Agent auth: shared `X-Agent-Key` or short-lived host-bound agent JWT from `POST /api/v1/agents/token`; host mismatch → `403`; unknown agent on ingest → `404`.
  - Agent ingest: `POST /api/v1/agents/heartbeat` (upsert, `next_heartbeat_sec`), `POST /api/v1/agents/events` (batch ingest + alert evaluation, returns `alerts_created`).
  - Agent queries: `GET /api/v1/agents` (status/search/pagination), `GET /api/v1/agents/{host_id}` (detail + `recent_events` + `active_alerts`).
  - Events & alerts queries: `GET /api/v1/events` (host, type, time range, order, pagination), `GET /api/v1/alerts` (severity, category, host, acknowledged, pagination), `POST /api/v1/alerts/{id}/ack`.
  - Stats: `GET /api/v1/stats/overview` (agents, events 24h, open alerts by severity, 24h timeline).
  - Alert Engine: rules `process.suspicious` → `SUSPICIOUS_PROC` (medium), `fim.event` → `FIM_VIOLATION` (high), `honeypot.touch` → `HONEYPOT_TOUCHED` (critical), `policy.violation` → `PANEL_ACCESS_ATTEMPT` (critical), `network.sample` sliding window → `TRAFFIC_SPIKE` (warning); per-(host, category) cooldown (`SENTINEL_ALERT_COOLDOWN_SEC`).
  - Telegram notifier with real send, `dry_run` (default) and `disabled` modes.
  - Background sweeper marking silent agents offline after `SENTINEL_HEARTBEAT_TIMEOUT_SEC`.
- **Agent (`sentinel_agent`)**
  - Pydantic-settings config from YAML/JSON plus `SENTINEL_*` env overrides; example `agent/config.example.yaml`.
  - `ApiClient` with cached host-bound agent JWT, automatic refresh on expiry/`401`, optional mTLS, structured errors (`ApiError(status_code)`).
  - `AgentApp` with threads for heartbeat, batched event sender (retry/backoff; re-register and requeue on `404`; drop non-retryable `400/403/405/409/413/422`), network sampling (`network.sample`), suspicious process scan (`process.snapshot` / `process.suspicious`, risk-score heuristic), graceful `SIGINT`/`SIGTERM` flush.
  - JSON logging and CLI entry point (`python -m sentinel_agent.main -c config.yaml`).
- **Dashboard (React 18 + Vite 5 + TypeScript strict + TailwindCSS 3, RTL Persian dark UI)**
  - Login page, stats overview with 24h timeline, agents page (status filter, search, pagination), agent detail page, events page (filters + pagination), alerts page (severity/category/ack filters + acknowledge).
  - Token handling (`sentinel_token` / `sentinel_user`), global unauthorized handling, typed API client (`/api/v1` relative, proxied by nginx).
- **Deployment & tooling**
  - Root `docker-compose.yml` (Sentinel services: postgres 16, redis 7, backend, frontend, plus `ollama` under profile `ai`; legacy MQTT stack under profile `legacy`) and standalone `manager/docker-compose.yml`.
  - Backend/frontend/agent Dockerfiles, nginx config with security headers and `/api/` proxy, backend entrypoint running Alembic migrations.
  - `scripts/e2e_mvp.py`: real uvicorn + real agent process end-to-end test (Agent → Manager → Alert Engine → Telegram dry-run → Dashboard APIs).
  - CI workflow extended (ESLint, Prettier check, tests and builds for backend/agent/frontend).
- **Docs**: `docs/API.md` (full Phase 1 contract incl. agent auth modes), `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, updated `README.md`, `.env.example` (sweeper interval, traffic window, alert cooldown, legacy vars).

### Changed
- `docker-compose.yml` rewritten for Sentinel while preserving the legacy itsentry services under the `legacy` profile.
- `README.md` structure, setup and testing sections updated.

### Security
- No secrets committed; all keys/passwords come from environment variables (`.env.example` only placeholders).
- Passwords hashed with bcrypt; user and agent tokens separated by `scope` claim and validated on distinct routes.
- nginx sends CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

### Tests
- Backend: 66 tests passed, 99% coverage (`pytest --cov=app`); ruff + black clean.
- Agent: 103 tests passed, 99% coverage (`pytest --cov=sentinel_agent`); ruff + black clean.
- Frontend: 51 tests passed in 9 files; `tsc && vite build`, ESLint and Prettier checks clean.
- E2E: `scripts/e2e_mvp.py` passed.

### Known limitations
- Docker CLI was not available in the build environment, so `docker compose up` itself was not executed there; both compose files were validated with a YAML parser and the full flow was covered by the real-process E2E script on SQLite.

## [0.0.1-bootstrap] — 2026-12-16

### Added
- Phase 0 bootstrap on top of the existing `itsentry` repository (existing MQTT server, Windows/POSIX agents and honeypot preserved under `server/`, `agent-win/`, `agent-posix/`, `honeypot/`).
- Mandatory backup tooling: `scripts/backup.ps1` (native PowerShell, ZIP without external `zip`) and `scripts/backup.sh` (`zip` with PowerShell fallback for Git Bash/Windows). Each run writes `backups/sentinel_backup_<timestamp>.zip` and appends to `backups/backup_log.txt`.
- `scripts/deploy.sh` for Docker Compose deployments (`--with-ai`, `--legacy` profiles).
- `PROGRESS.md` with every phase 0–5 checklist item.
- `TEST_CHECKLIST.html`: RTL dark-theme interactive test checklist (58 items across 6 phases, Pass/Fail/Partial, notes, date, auto-save in `localStorage` key `sentinel_test_checklist_v1`, JSON/HTML export, JSON import, automatic progress bars).
- `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/SECURITY.md`.
- `.env.example` with all environment variables (no real secrets), `.gitattributes`.
- Comprehensive `.gitignore` covering Python, Node, .NET, secrets and backups.
- CI workflow `.github/workflows/ci.yml` (backend pytest, agent pytest, frontend lint/test/build).
- Initial `README.md` and this `CHANGELOG.md`.

### Changed
- `.gitignore` replaced with a full-featured version.
- `README.md` rewritten to describe the Sentinel platform and the roadmap.

### Security
- No secrets committed; configuration is environment-driven (`.env`, gitignored).

[Unreleased]: https://github.com/A-z-exe/itsentry/compare/v0.3.0-ai...HEAD
[0.3.0-ai]: https://github.com/A-z-exe/itsentry/compare/v0.2.0-detection...v0.3.0-ai
[0.2.0-detection]: https://github.com/A-z-exe/itsentry/compare/v0.1.0-mvp...v0.2.0-detection
[0.1.0-mvp]: https://github.com/A-z-exe/itsentry/compare/v0.0.1-bootstrap...v0.1.0-mvp
[0.0.1-bootstrap]: https://github.com/A-z-exe/itsentry/releases/tag/v0.0.1-bootstrap
