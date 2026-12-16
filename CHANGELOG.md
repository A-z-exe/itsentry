# Changelog

All notable changes to Sentinel are documented in this file.
Format based on [Keep a Changelog](https://keepachangelog.com/) and [SemVer](https://semver.org/).

## [Unreleased]

### Added (Phase 1 — MVP)
- _(in progress — see below after completion)_

---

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

[Unreleased]: https://github.com/A-z-exe/itsentry/compare/v0.0.1-bootstrap...HEAD
[0.0.1-bootstrap]: https://github.com/A-z-exe/itsentry/releases/tag/v0.0.1-bootstrap
