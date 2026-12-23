# Changelog

All notable changes to Sentinel are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/) and [SemVer](https://semver.org/).

## [1.0.2]

### Fixed
- **CI (GitHub Actions) — test platform compatibility**
  - `test_process_monitor.py`: replaced hardcoded `C:\Windows\...` paths with `os.path.join` for cross-OS compatibility; tests now pass on both Windows CI and Linux ubuntu-latest
  - `test_actions.py`: monkeypatch `sys.platform` to `win32` in `test_executor_unexpected_exception_is_contained` so `network_restore` proceeds to the broken runner instead of hitting the Windows-gate `ActionError` first
  - `api.test.ts` + `CompliancePage.test.tsx`: replaced `toBeInstanceOf(Blob)` with structural `toEqual(expect.objectContaining({size: expect.any(Number), type: expect.any(String)}))` because jsdom on Node returns `{size, type}` plain objects rather than a real `Blob` instance
- **Backup**: `scripts/backup.ps1` runs before every commit (per policy); archive excludes `backups/`, `dist/`, `node_modules`, `__pycache__`, `.git`

### Added
- **v1.0.2 release** — CI test fixes + structural Blob matching for jsdom/Node compatibility

---

## [1.0.0] — 2026-12-22

### Added
- **Threat Intelligence (`app/services/threat_intel_service.py`, `app/api/threat_intel.py`)**
  - Indicator lookup with AbuseIPDB and VirusTotal sources, in-memory + DB caching (`threat_intel_cache` table), configurable TTL, `/api/v1/threat-intel/lookup` endpoint.
  - Pydantic models for request/response, source-agnostic score aggregation.
- **YARA Engine & Scanning (`app/engines/yara_engine.py`, `app/services/yara_service.py`, `app/api/yara.py`)**
  - Pure-Python YARA rule parser and matcher (no `yara-python` dependency); rule CRUD via `yara_rules` table, 3 built-in rules (EICAR, suspicious PowerShell, generic malware).
  - Scan endpoint `/api/v1/yara/scan` accepts raw content, returns matches with metadata; rules list endpoint with pagination.
- **Compliance Reports (`app/services/compliance_service.py`, `app/api/compliance.py`)**
  - ISO 27001 Annex A and GDPR Article 32 control catalogs with scoring algorithm.
  - Pure-Python PDF report generation (no `reportlab` dependency) via `/api/v1/compliance/report`; summary endpoint with live metrics.
- **MITRE ATT&CK Mapping (`app/services/mitre_service.py`, `app/api/mitre.py`)**
  - Technique catalog (22 techniques) with tactic mapping, summary statistics, `/api/v1/mitre/catalog` and `/api/v1/mitre/summary` endpoints.
- **RBAC & Multi-Tenancy (`app/models/rbac.py`, `app/services/rbac_service.py`, `app/services/tenant_service.py`, `app/api/rbac.py`, `app/api/tenants.py`)**
  - 4 roles (Admin, Analyst, Auditor, Viewer) with 27 granular permissions; admin gets all, analyst read-only + AI/YARA, auditor read + audit/compliance, viewer subset.
  - `Tenant` model with `tenant_id` FK on `User` and `Agent`; default tenant `"default"`; admin can scope via `X-Tenant-ID` header; tenant-scoped queries on agents, events, alerts, stats.
  - API: `GET /api/v1/rbac/roles`, `GET /api/v1/rbac/permissions`, `POST/GET /api/v1/tenants`.
- **Agent Advanced Collectors (`agent/sentinel_agent/modules/{usb_control,dlp,dns_monitor}.py`)**
  - USB control: device enumeration, allow/block rules, event emission on insert/remove.
  - DLP: regex/entropy-based sensitive data detection in file writes, clipboard, network; configurable patterns.
  - DNS monitor: passive DNS query capture, suspicious domain detection (DGA, tunneling, known bad).
  - 3 new daemon threads (11 total), all disabled by default in tests, configurable via `agent/config.example.yaml` and 15 new ENV overrides.
- **Frontend Phase 5 Pages**
  - 5 new standalone pages: `ThreatIntelPage`, `YaraPage`, `CompliancePage`, `MitrePage`, `AccessControlPage` (14 nav items total).
  - `requestBlob` helper in `lib/api.ts` for PDF downloads (compliance reports).
  - All new pages have component tests (130 vitest tests passing).

### Changed
- Backend, frontend, agent, and test versions bumped to `1.0.0`.
- Alembic migration `0005_advanced.py` adds `tenants`, `yara_rules`, `threat_intel_cache` tables and `tenant_id` FKs.
- `default_rules.yaml` extended with 3 new rules (USB, DLP, DNS) → 10 total rules.
- Phase 5 routers registered in `app/main.py`; tenant scoping middleware applied to agents/events/alerts/stats endpoints.
- Docs updated: `docs/API.md` (Phase 5 endpoints), `docs/ARCHITECTURE.md` (data model, threat-intel/yara/compliance/mitre flow), `docs/SECURITY.md` (Phase 5 considerations), `README.md`, `.env.example`, `PROGRESS.md`, `TEST_CHECKLIST.html`.

### Security
- **Multi-tenant isolation**: queries automatically scoped to requestor's tenant; admin cross-tenant access requires explicit `X-Tenant-ID` header.
- **RBAC principle of least privilege**: 27 permissions, no implicit inheritance except admin; analyst cannot create actions/playbooks/rules.
- **Pure-Python implementations**: YARA engine, PDF generation avoid native dependencies and supply-chain risks.
- **Agent collectors opt-in**: USB/DLP/DNS collectors disabled by default; require explicit config and admin enablement.

### Tests
- Backend: ~372 tests, **5185 statements, 89 missed, 98% coverage**; Phase 5 modules 97–100%.
- Agent: ~229 tests, **2047 statements, 53 missed, 97% coverage**.
- Frontend: **20 test files, 130 tests passing** (incl. 5 new page test files); ESLint, Prettier, production build clean.
- E2E: `scripts/e2e_advanced.py` passes (threat-intel, yara, compliance PDF, mitre, rbac, tenants, multi-tenant scoping).
- Alembic: `upgrade head` / `downgrade base` verified on fresh SQLite; tables include `tenants`, `yara_rules`, `threat_intel_cache`.

### Known limitations
- Docker CLI unavailable; Compose files validated via PyYAML only.
- Real USB/DNS live sources and Windows Firewall `network_isolate` untestable in E2E (covered via injected providers in tests).
- PowerShell console garbles Persian output — use file tools for Persian content.
- No retention/cleanup policy for playbook runs, threat-intel cache, or audit logs yet.

---

## [0.4.0-response] — 2026-12-19

### Added
- **Response actions backend (`app/models/response.py`, `app/services/action_service.py`, `app/api/actions.py`)**
  - New tables via Alembic migration `0004_response` (`down_revision="0003_ai"`): `agent_actions`, `playbooks`, `playbook_runs`, `audit_logs`.
  - Action kinds: `kill_process`, `network_isolate`, `network_restore`, `screen_capture`, `quarantine_file`, `restore_file` with strict Pydantic/engine parameter validation (`app/engines/action_models.py`): `pid` integer ≥ 4, bounded strings, `monitor 0–16`, `format png|jpeg`, `max_width 64–16384`; template rendering for `{{detail.pid}}` style placeholders.
  - Action lifecycle statuses `pending_confirmation`, `pending`, `delivered`, `completed`, `failed`, `expired`, `cancelled`; TTL expiry via `SENTINEL_ACTION_DELIVERY_TTL_SEC` and confirmation TTL via `SENTINEL_ACTION_CONFIRMATION_TTL_SEC`.
  - Two-step confirmation for sensitive kinds (`kill_process`, `network_isolate`, `quarantine_file`, `screen_capture` by default, configurable via `SENTINEL_ACTION_CONFIRM_REQUIRED_KINDS`): single-use token stored only as SHA-256 hash, returned once at creation or reissue (`POST /{id}/confirmation-token` invalidates the previous token), never included in WebSocket pushes or logs. Wrong/stale token → `400`, confirming/cancelling in invalid state → `409`, missing resources → `404`.
  - User API: `GET/POST /api/v1/actions`, `GET /api/v1/actions/{id}`, `POST /{id}/confirmation-token`, `POST /{id}/confirm`, `POST /{id}/cancel` (admin-only mutations, any authenticated user can read). Action creation accepts an optional `alert_id` that must belong to the same host.
  - Agent delivery API: `GET /api/v1/agents/{host_id}/actions/pending` (marks actions `delivered`) and `POST /api/v1/agents/{host_id}/actions/{action_id}/result`. Recording a result is idempotent for terminal actions, creates a `response.action_result` event and an `action.result` audit entry.
  - `record_action_result` stores bounded `result` payloads (`SENTINEL_MAX_ACTION_RESULT_BYTES`) and truncated result event snapshots (`SENTINEL_ACTION_RESULT_EVENT_MAX_CHARS`).
- **Playbook engine (`app/engines/playbook_models.py`, `app/services/playbook_service.py`, `app/api/playbooks.py`, `default_playbooks.yaml`)**
  - YAML/JSON playbook documents with 1–10 actions, trigger filters (categories, severities, optional `host_ids`), priority, `enabled` and `auto_approve` flags; Pydantic `extra="forbid"` and id pattern validation.
  - Two built-in playbooks seeded **disabled** by default and restored on reset: `auto-isolate-critical` (priority 100; isolates a host on critical `SUSPICIOUS_PROC` / `SENSITIVE_FILE_CHANGE` / `HONEYPOT_TOUCHED` / `PANEL_ACCESS_ATTEMPT`) and `quarantine-suspicious-process` (priority 90; kills the offending PID and isolates the host on high/critical `SUSPICIOUS_PROC`).
  - Alert-driven auto-run wired into ingest: matching enabled playbooks (priority order) create `playbook_runs` and actions; `auto_approve=true` queues actions immediately with `confirmed_by="playbook:auto_approve"`, otherwise sensitive actions wait for manual confirmation. Playbook actions carry `source="playbook"`, `requested_by="system"`, `requested_role="playbook"`.
  - Playbook API: `GET/POST /api/v1/playbooks`, `GET/PUT/PATCH/DELETE /api/v1/playbooks/{id}`, `GET /api/v1/playbooks/export?format=yaml|json`, `POST /api/v1/playbooks/import` (`format auto|yaml|json`, `overwrite`), `POST /api/v1/playbooks/reset`, `POST /api/v1/playbooks/{id}/run` (manual run allowed even for disabled playbooks), `GET /api/v1/playbooks/runs` and `GET /api/v1/playbooks/runs/{run_id}`.
  - Run statuses: `completed` when every action was created, `partial` when some failed creation, `failed` when none were created; steps record per-action outcomes. Deleting a playbook keeps run history with `playbook_id` set to null.
- **Real-time agent WebSocket (`app/services/ws_hub.py`, `app/api/actions.py`)**
  - `WS /api/v1/ws/agents/{host_id}?token=<agent JWT>` (or `Authorization: Bearer`): requires `scope="agent"` and matching `host_id`; invalid/absent token or user token is rejected before accepting (`4401`/`4403`, HTTP `403` at handshake). Sends `{"type":"connected","host_id",...,"pending_actions":N}`, answers `ping` with `pong`, accepts `result` messages persisted via `result_ack` (`ok`, `action_id`, `status` or `detail`), and returns `error` for invalid JSON/unknown message types.
  - `ActionHub` pushes `{"type":"action","action":<snapshot>}` immediately when a sensitive action is confirmed, a pending action is created, or a playbook creates a queued action. Snapshots never include confirmation tokens.
- **Audit log (`app/models/response.py`, `app/services/audit_service.py`, `app/api/audit.py`)**
  - Every admin mutation that reaches the service handler records actor, role, action name, resource, host, outcome (`success`/`failure`/`denied`), detail and client IP: `action.create`, `action.confirm`, `action.cancel`, `action.confirmation_token`, `action.result`, `playbook.create/update/delete/import/reset/run`, `rule.create/update/delete/import/reset`, `alert.ack`. Failed confirmations/cancellations and service-level denied requests (e.g. alert/host mismatch, disabled response) are audited too; requests rejected earlier by authentication/RBAC (`401`/`403`) never reach the handler and are not written to `audit_logs`.
  - `GET /api/v1/audit` (admin-only) with filters `actor`, `action`, `resource_type`, `host_id`, `outcome`, `since`, `until` and `limit` (1–500) / `offset`, newest first.
- **RBAC enforcement (`app/api/deps.py`)**
  - `require_admin` dependency returns `403` for non-admin users on all Phase 4 mutations (actions create/confirm/cancel/reissue-token, playbook create/update/delete/import/reset/run) and on the audit log; the same dependency now also guards rule mutations and `POST /api/v1/alerts/{id}/ack`. `analyst` users retain read access to actions, playbooks, rules and alerts.
- **Agent response executor (`agent/sentinel_agent/modules/actions.py`, `config.py`, `main.py`, `utils/api_client.py`)**
  - `ActionExecutor.execute` with safety gates: `remote_actions_enabled` (default `false`), `dry_run_actions` (simulation without side effects), `allow_network_isolation` (separate opt-in for real firewall isolation), own-PID refusal and minimum PID 4 for `kill_process`.
  - Real `kill_process` via `psutil` (optional image-name check, reports `{pid, name, terminated, dry_run}`), real `quarantine_file` move into `quarantine_dir` (`<id>.bin` + `<id>.json` metadata with SHA-256 and original path, size cap `MAX_QUARANTINE_FILE_BYTES` 512 MB), `restore_file` verifying SHA-256 and refusing to overwrite existing files, `screen_capture` via Pillow when available (bounded PNG/JPEG, max width, data URL result) or explicit unsupported error, `network_isolate`/`network_restore` using Windows Firewall rules (`Sentinel-Isolate-Block`, `Sentinel-Isolate-Allow-Manager`) with automatic expiry timer (`isolation_max_sec`, default 1800 s; `close()` cancels it).
  - Agent configuration fields (env overridable): `remote_actions_enabled` (`SENTINEL_REMOTE_ACTIONS_ENABLED`), `command_poll_interval_sec` (`SENTINEL_COMMAND_POLL_INTERVAL_SEC`), `quarantine_dir` (`SENTINEL_QUARANTINE_DIR`), `allow_network_isolation` (`SENTINEL_ALLOW_NETWORK_ISOLATION`), `dry_run_actions` (`SENTINEL_DRY_RUN_ACTIONS`), `isolation_max_sec` (`SENTINEL_ISOLATION_MAX_SEC`).
  - `AgentApp` adds an eighth daemon thread (`actions`) that polls pending actions every `command_poll_interval_sec` and wakes early when the WebSocket reports pending work; agent JWT remains host-bound.
- **Dashboard (React)**
  - New routes and navigation items: `/response` «پاسخ», `/playbooks` «پلی‌بوک‌ها», `/audit` «ممیزی».
  - `ResponsePage` + `ActionCreator` (create action dialog with kind-specific parameter fields, confirmation token step for sensitive kinds, confirm/cancel actions list and detail view), `HostActionsPanel` embedded in `AgentDetailPage` for host-scoped actions.
  - `PlaybooksPage`: list/priority/enabled/auto-approve display, enable/disable and auto-approve toggles via PATCH, YAML/JSON export, import with overwrite, reset, manual run dialog, run history view.
  - `AuditPage`: filterable audit log table (actor, action, resource type, host, outcome, date range, pagination) with expandable detail.
  - Client helpers/types in `src/lib/response.ts`, `src/lib/api.ts`, `src/types.ts`; Phase 4 env flags in `.env.example` and Compose files.
- **E2E & docs**
  - `scripts/e2e_response.py`: real uvicorn backend + temporary SQLite + real `sentinel_agent` subprocess covering health/version 0.4.0, two-step confirmation (wrong/stale token rejected, reissue invalidates, cancel → late confirm 409), real kill of a spawned dummy process, real quarantine + byte-identical restore, screen capture capability gate, network isolation safety gate, playbook auto-run from a critical alert with rendered PID and real kill, YAML/JSON export, import/conflict/overwrite/422, manual run, reset to disabled defaults, WebSocket auth/rejection/ping/error/push/result persistence, analyst RBAC 403s, audit log contents and `response.action_result` events.
  - Docs updated: `docs/API.md` Phase 4 endpoints/protocol, `docs/ARCHITECTURE.md` response data flow/WS/data model, `docs/SECURITY.md` section 10, `README.md`, `PROGRESS.md`, `TEST_CHECKLIST.html` (unchanged items p4-1..p4-11, statuses remain browser-local only).
  - Version bumped to `0.4.0` (backend, agent, frontend).

### Changed
- `app/main.py` registers the action hub, Phase 4 routers and audit/playbook wiring; `app/api/agents.py` and alert creation paths trigger matching playbooks after a new alert is stored.
- `app/api/rules.py` now audits rule mutations and restricts mutations to administrators (read paths remain available to all authenticated users).
- `AlertOut`/alert listing unchanged in shape; new event type `response.action_result` is emitted when an agent reports an action result.
- `ActionOut` never exposes confirmation token hashes; the token is only present in create/reissue responses.

### Security
- **Two-step confirmation**: sensitive remote actions cannot leave `pending_confirmation` without the correct single-use token; only the SHA-256 hash is stored; tokens expire after `SENTINEL_ACTION_CONFIRMATION_TTL_SEC` and reissuing invalidates prior tokens. Tokens are excluded from WebSocket snapshots and audit details.
- **RBAC**: admin-only action mutations, playbook mutations/import/reset/run, rule mutations and audit log access; analyst role is read-only for response resources (`403` with Persian message).
- **Audit trail**: administrative and security-sensitive operations are recorded with outcome and source IP, including failed confirmations/cancellations and service-level denied requests (`401`/`403` rejections from auth/RBAC happen before handlers and are not stored in `audit_logs`).
- **Agent safety gates**: remote action execution is off by default; dry-run mode exists; network isolation and Windows firewall changes require a separate explicit flag and auto-expire; agents refuse to kill their own process or PIDs below 4; quarantine/restore verifies SHA-256 and never overwrites existing files on restore.
- **WebSocket auth**: agent-scoped JWT bound to `host_id`; user tokens and mismatched hosts are rejected before the connection is accepted; results are written with the same validation and idempotency as the REST result endpoint.
- **Playbooks**: built-in auto-approved playbooks ship disabled; `auto_approve` is an explicit per-playbook setting; YAML is parsed with `yaml.safe_load` only, documents are size-capped and validated with `extra="forbid"`; import/overwrite is admin-only.
- **Screen capture & legal**: capture is only available through the explicit sensitive action flow (two-step confirmation and audit record) and is intended for incident response on organization-managed devices with employee notice/consent and applicable privacy law (e.g. GDPR/local data-protection rules); images may contain personal data and should be handled accordingly. Detailed guidance in `docs/SECURITY.md` §10.

### Tests
- Backend: full pytest suite passed with `--cov=app` (98% coverage); new tests in `test_action_models.py`, `test_action_service.py`, `test_actions_api.py`, `test_playbooks.py`, `test_audit_api.py`; `ruff check` and `black --check` clean.
- Agent: full pytest suite passed (including new `tests/test_actions.py`); `ruff`/`black` clean.
- Frontend: 89 tests passed in 15 test files (incl. `ResponsePage`, `PlaybooksPage`, `AuditPage`); ESLint, Prettier check and production build clean.
- E2E: `scripts/e2e_response.py` passed (`E2E PASSED (Phase 4)`); Alembic `upgrade head` on a fresh SQLite database verified `0004_response`.

### Known limitations
- Docker CLI remains unavailable in the build environment, so `docker compose up` was not executed; root and `manager/` Compose files were validated with a YAML parser. The full Phase 4 flow was exercised with real local processes, a temporary SQLite database and a real agent subprocess via `scripts/e2e_response.py`.
- Pillow is not installed in the backend or agent virtualenv in this environment, so E2E verifies the graceful `screen_capture` capability-gate failure; real screenshot capture is covered by unit tests with a fake Pillow and requires `Pillow` installed on the agent host.
- Real `network_isolate` firewall changes require running the agent with elevated privileges and explicitly setting `allow_network_isolation`; E2E verifies the default safety gate blocks it. Windows Firewall rule execution itself is not exercised in this test environment.
- Playbook run history and actions have no automatic retention/cleanup policy yet; for very long-lived deployments consider periodic pruning.
- Alert acknowledgement and rule mutations by analysts now return `403` (admin-only) as part of Phase 4 RBAC; the full RBAC feature is still listed under Phase 5.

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
