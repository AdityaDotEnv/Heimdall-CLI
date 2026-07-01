#!/usr/bin/env bash
#
# start_services.sh
#
# Starts Ollama, the inference server, and the agent locally without Docker.
# This is the primary, required dev-environment path for this project —
# Docker Compose (docker-compose.yml) is an optional convenience only.
#
# Usage:
#   ./scripts/start_services.sh            # start everything
#   ./scripts/start_services.sh --no-ollama  # assume Ollama is already running
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="${ENV_FILE:-.env}"
PID_DIR="$ROOT_DIR/.run"
mkdir -p "$PID_DIR"

SKIP_OLLAMA=false
for arg in "$@"; do
  case "$arg" in
    --no-ollama) SKIP_OLLAMA=true ;;
    *) echo "Unknown argument: $arg" >&2; exit 1 ;;
  esac
done

# ------------------------------------------------------------------------------
# 0. Sanity checks
# ------------------------------------------------------------------------------
if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: $ENV_FILE not found. Copy .env.example to $ENV_FILE and fill it in first." >&2
  exit 1
fi

# Export everything in .env into this shell (ignoring comments/blank lines).
set -a
# shellcheck disable=SC1090
source <(grep -v '^\s*#' "$ENV_FILE" | grep -v '^\s*$')
set +a

export AGENT_ENV="native"

if [[ -z "${VIRTUAL_ENV:-}" ]]; then
  if [[ -f "$ROOT_DIR/venv/bin/activate" ]]; then
    echo "Activating venv..."
    # shellcheck disable=SC1091
    source "$ROOT_DIR/venv/bin/activate"
  else
    echo "WARNING: no virtualenv active and no ./venv found. Continuing with system Python." >&2
  fi
fi

# ------------------------------------------------------------------------------
# 1. Ollama
# ------------------------------------------------------------------------------
if [[ "$SKIP_OLLAMA" == "false" ]]; then
  if command -v ollama >/dev/null 2>&1; then
    if curl -sf "${OLLAMA_HOST:-http://localhost:11434}/api/tags" >/dev/null 2>&1; then
      echo "Ollama already running at ${OLLAMA_HOST:-http://localhost:11434}"
    else
      echo "Starting Ollama..."
      nohup ollama serve > "$PID_DIR/ollama.log" 2>&1 &
      echo $! > "$PID_DIR/ollama.pid"
      sleep 2
    fi
  else
    echo "ERROR: 'ollama' binary not found on PATH. Install it or pass --no-ollama" \
         "if it's running on another machine (e.g. the teammate's RTX 4050 box)." >&2
    exit 1
  fi
else
  echo "Skipping local Ollama startup (--no-ollama). Using OLLAMA_HOST=${OLLAMA_HOST:-<unset>}"
fi

# ------------------------------------------------------------------------------
# 2. Inference / agent internal server
# ------------------------------------------------------------------------------
echo "Starting agent inference server on ${AGENT_HOST:-127.0.0.1}:${AGENT_PORT:-8765}..."
nohup python -m agent.server \
  --host "${AGENT_HOST:-127.0.0.1}" \
  --port "${AGENT_PORT:-8765}" \
  > "$PID_DIR/agent_server.log" 2>&1 &
echo $! > "$PID_DIR/agent_server.pid"
sleep 1

# ------------------------------------------------------------------------------
# 3. Terminal agent (foreground — this is the interactive NLI)
# ------------------------------------------------------------------------------
echo "All background services started. PIDs recorded in $PID_DIR"
echo "Launching terminal agent (Ctrl+C to exit; background services keep running)..."
echo
exec python -m agent
