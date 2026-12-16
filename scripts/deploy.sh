#!/usr/bin/env bash
# Deploys the Sentinel stack with Docker Compose.
# Usage:
#   scripts/deploy.sh            # build + start core stack (postgres, redis, backend, frontend)
#   scripts/deploy.sh --with-ai  # also start Ollama
#   scripts/deploy.sh --legacy   # also start the legacy itsentry MQTT pipeline
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "❌ Docker is not installed or not on PATH. Install Docker Desktop / Docker Engine first." >&2
  exit 1
fi

if [ ! -f .env ] && [ -f .env.example ]; then
  cp .env.example .env
  echo "⚠️  .env was missing — copied from .env.example. Fill in real secrets (telegram, JWT, DB) before production."
  echo "    A random JWT secret will be used until you set SENTINEL_JWT_SECRET."
fi

COMPOSE_ARGS=("up" "-d" "--build")

PROFILE_AI=0
PROFILE_LEGACY=0
for arg in "$@"; do
  case "$arg" in
    --with-ai) PROFILE_AI=1 ;;
    --legacy)  PROFILE_LEGACY=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if [ "$PROFILE_AI" -eq 1 ]; then COMPOSE_ARGS+=(--profile ai); fi
if [ "$PROFILE_LEGACY" -eq 1 ]; then COMPOSE_ARGS+=(--profile legacy); fi

echo "🚀 docker compose ${COMPOSE_ARGS[*]}"
docker compose "${COMPOSE_ARGS[@]}"

echo "✅ Stack is starting."
echo "   Dashboard : http://localhost:3000"
echo "   API docs  : http://localhost:8000/docs"
echo "   Health    : http://localhost:8000/health"
