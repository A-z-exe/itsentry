# Changelog

All notable changes to Sentinel are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/) and [SemVer](https://semver.org/).

## [Unreleased]

---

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

[Unreleased]: https://github.com/A-z-exe/itsentry/compare/v0.1.0-mvp...HEAD
[0.1.0-mvp]: https://github.com/A-z-exe/itsentry/compare/v0.0.1-bootstrap...v0.1.0-mvp
[0.0.1-bootstrap]: https://github.com/A-z-exe/itsentry/releases/tag/v0.0.1-bootstrap
