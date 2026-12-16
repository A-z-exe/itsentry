#!/usr/bin/env bash
# Creates a timestamped zip backup of the Sentinel project.
# Usage: scripts/backup.sh
# Output: backups/sentinel_backup_YYYYMMDD_HHMMSS.zip (+ backup_log.txt)
#
# Uses `zip` when available; otherwise falls back to scripts/backup.ps1 on
# Windows (Git Bash / WSL) so the mandatory pre-change backup always works.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

BACKUP_DIR="backups"
mkdir -p "$BACKUP_DIR"

if command -v zip >/dev/null 2>&1; then
  TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
  BACKUP_FILE="$BACKUP_DIR/sentinel_backup_${TIMESTAMP}.zip"

  zip -qr "$BACKUP_FILE" . \
    -x "backups/*" \
       ".git/*" \
       "node_modules/*" \
       "*/node_modules/*" \
       "*/__pycache__/*" \
       "__pycache__/*" \
       "*.pyc" \
       "*.pyo" \
       "*.log" \
       ".venv/*" \
       "*/venv/*" \
       "dist/*" \
       "*/dist/*" \
       "build/*" \
       "*/build/*" \
       "*/bin/*" \
       "*/obj/*" \
       ".pytest_cache/*" \
       "*/.pytest_cache/*" \
       ".mypy_cache/*" \
       "*/.mypy_cache/*" \
       ".ruff_cache/*" \
       "*/.ruff_cache/*" \
       ".idea/*" \
       ".vscode/*" \
       "*.tmp" \
       ".DS_Store"

  SIZE="$(du -h "$BACKUP_FILE" | cut -f1)"
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] Backup created: $BACKUP_FILE ($SIZE)" >> "$BACKUP_DIR/backup_log.txt"
  echo "✅ Backup: $BACKUP_FILE ($SIZE)"
  exit 0
fi

# Fallback: Windows PowerShell (Git Bash does not ship with zip by default).
for PS in powershell.exe pwsh powershell; do
  if command -v "$PS" >/dev/null 2>&1; then
    echo "ℹ️  zip not found — using $PS backup backend"
    "$PS" -NoProfile -ExecutionPolicy Bypass -File "$SCRIPT_DIR/backup.ps1" -ProjectRoot "$(cygpath -w "$PROJECT_ROOT" 2>/dev/null || echo "$PROJECT_ROOT")"
    exit $?
  fi
done

echo "❌ Neither zip nor PowerShell is available — cannot create backup." >&2
exit 1
