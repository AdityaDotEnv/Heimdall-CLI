#!/usr/bin/env bash
#
# start_services.sh
#
# One-shot bootstrap script for native Linux/macOS: starts Wazuh manager,
# PostgreSQL, Ollama, validates the environment, ingests any pending
# alerts, then launches the agent. Mirrors scripts/start_services.ps1
# (the Windows/WSL2 equivalent) so both platforms share the same
# behavior and flags.
#
# This script is NOT a supervisor/daemon. It brings services up once, in
# order, then either launches the agent in the foreground or exits.
#
# Usage:
#   ./scripts/start_services.sh                # start everything
#   ./scripts/start_services.sh --skip-wazuh    # Wazuh already running / managed separately
#   ./scripts/start_services.sh --skip-ollama   # OLLAMA_HOST points at another machine
#   ./scripts/start_services.sh --skip-agent    # bring up services + validate only
#   ./scripts/start_services.sh --no-ollama     # deprecated alias for --skip-ollama
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="${ENV_FILE:-.env}"
PID_DIR="$ROOT_DIR/.run"
mkdir -p "$PID_DIR"

SKIP_WAZUH=false
SKIP_OLLAMA=false
SKIP_AGENT=false

for arg in "$@"; do
  case "$arg" in
    --skip-wazuh) SKIP_WAZUH=true ;;
    --skip-ollama|--no-ollama) SKIP_OLLAMA=true ;;
    --skip-agent) SKIP_AGENT=true ;;
    *) echo "Unknown argument: $arg" >&2; exit 1 ;;
  esac
done

# ------------------------------------------------------------------------------
# Logging helpers (mirrors Write-Step / Write-Ok / Write-Warn / Write-Fail in
# start_services.ps1)
# ------------------------------------------------------------------------------
step() { printf '\n\033[36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32m[OK]   %s\033[0m\n' "$1"; }
warn() { printf '    \033[33m[WARN] %s\033[0m\n' "$1"; }
fail() { printf '    \033[31m[FAIL] %s\033[0m\n' "$1"; }

# ------------------------------------------------------------------------------
# 0. Sanity checks + load .env
# ------------------------------------------------------------------------------
step "Loading $ENV_FILE"
set -a
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ "$line" =~ ^[[:space:]]*# ]] && continue
  [[ -z "${line//[[:space:]]/}" ]] && continue
  key="${line%%=*}"
  value="${line#*=}"
  key="$(echo -n "$key" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  value="${value%\"}"; value="${value#\"}"
  value="${value%\'}"; value="${value#\'}"
  export "$key=$value"
done < "$ENV_FILE"
set +a
ok "$ENV_FILE loaded"

export AGENT_ENV="native"

if [[ -z "${VIRTUAL_ENV:-}" ]]; then
  if [[ -f "$ROOT_DIR/.venv/bin/activate" ]]; then
    echo "Activating .venv..."
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.venv/bin/activate"
  elif [[ -f "$ROOT_DIR/venv/bin/activate" ]]; then
    echo "Activating venv..."
    # shellcheck disable=SC1091
    source "$ROOT_DIR/venv/bin/activate"
  else
    warn "No virtualenv active and neither ./.venv nor ./venv found. Continuing with system Python."
  fi
fi

OLLAMA_HOST="${OLLAMA_HOST:-http://localhost:11434}"
WAZUH_API_URL="${WAZUH_API_URL:-https://localhost:55000}"

# ------------------------------------------------------------------------------
# 1. Wazuh manager
# ------------------------------------------------------------------------------
if [[ "$SKIP_WAZUH" == "false" ]]; then
  step "Starting Wazuh manager"

  wazuh_active_state() {
    systemctl show wazuh-manager --property=ActiveState --value 2>/dev/null || echo "unknown"
  }

  status="$(wazuh_active_state)"

  if [[ "$status" == "active" ]]; then
    ok "wazuh-manager already running"
  else
    echo "    starting wazuh-manager (you may be prompted for your sudo password)..."
    sudo systemctl start wazuh-manager

    max_wait=120
    poll_interval=5
    waited=0
    started=false

    while (( waited < max_wait )); do
      sleep "$poll_interval"
      waited=$(( waited + poll_interval ))
      status="$(wazuh_active_state)"

      case "$status" in
        active)
          started=true
          break
          ;;
        activating)
          echo "    still starting... (${waited}s / ${max_wait}s)"
          ;;
        failed)
          fail "wazuh-manager failed to start."
          fail "Check: sudo journalctl -xeu wazuh-manager.service --no-pager"
          exit 1
          ;;
        *)
          echo "    current state: ${status} (${waited}s / ${max_wait}s)"
          ;;
      esac
    done

    if [[ "$started" == "false" ]]; then
      fail "Timed out waiting for wazuh-manager."
      fail "If this is consistently slow, consider: sudo systemctl edit wazuh-manager"
      fail "  and add [Service] / TimeoutSec=300 (Wazuh's unit sets TimeoutSec=45 by default,"
      fail "  which overrides TimeoutStartSec if you only set that one)."
      exit 1
    fi

    ok "wazuh-manager reached ActiveState=active after ${waited}s"
  fi

  # Type=forking means ActiveState=active can be reported before wazuh-apid
  # has actually bound port 55000. Poll the real port before moving on.
  echo "    waiting for the Wazuh API to actually accept connections..."
  api_ready=false
  api_waited=0
  while (( api_waited < 60 )); do
    sleep 3
    api_waited=$(( api_waited + 3 ))
    if curl -sk -o /dev/null -w '%{http_code}' "$WAZUH_API_URL" 2>/dev/null | grep -qE '^[0-9]{3}$'; then
      api_ready=true
      break
    fi
  done

  if [[ "$api_ready" == "true" ]]; then
    ok "Wazuh API responding after +${api_waited}s"
  else
    warn "Wazuh API is still not responding."
    warn "check_env.py may report Wazuh as unreachable below."
  fi

  step "Refreshing alert file read permissions (does not survive log rotation)"
  # On native Linux this is only needed if the account running the agent
  # differs from the wazuh:wazuh user/group that owns these paths.
  sudo chmod o+rx /var/ossec 2>/dev/null || true
  sudo chmod o+rx /var/ossec/logs 2>/dev/null || true
  sudo chmod o+rx /var/ossec/logs/alerts 2>/dev/null || true
  sudo chmod o+r /var/ossec/logs/alerts/alerts.json 2>/dev/null || true
  ok "permissions refreshed"
else
  warn "Skipping Wazuh startup (--skip-wazuh)"
fi

# ------------------------------------------------------------------------------
# 2. PostgreSQL
# ------------------------------------------------------------------------------
step "Checking PostgreSQL"

pg_unit="$(systemctl list-units --type=service --all --no-legend 2>/dev/null \
  | awk '{print $1}' | grep -m1 '^postgresql' || true)"

if [[ -n "$pg_unit" ]]; then
  pg_status="$(systemctl show "$pg_unit" --property=ActiveState --value 2>/dev/null || echo "unknown")"
  if [[ "$pg_status" != "active" ]]; then
    echo "    starting $pg_unit..."
    sudo systemctl start "$pg_unit"
    timeout=30
    while (( timeout > 0 )); do
      pg_status="$(systemctl show "$pg_unit" --property=ActiveState --value 2>/dev/null || echo "unknown")"
      [[ "$pg_status" == "active" ]] && break
      sleep 1
      timeout=$(( timeout - 1 ))
    done
  fi
  if [[ "$pg_status" == "active" ]]; then
    ok "$pg_unit is running"
  else
    fail "$pg_unit did not start. Check: systemctl status $pg_unit"
  fi
else
  warn "No PostgreSQL systemd service found (unit starting 'postgresql'). Confirm it's installed and managed some other way (e.g. Homebrew on macOS)."
fi

# ------------------------------------------------------------------------------
# 3. Ollama
# ------------------------------------------------------------------------------
if [[ "$SKIP_OLLAMA" == "false" ]]; then
  step "Checking Ollama at $OLLAMA_HOST"
  if curl -sf "${OLLAMA_HOST}/api/tags" >/dev/null 2>&1; then
    ok "Ollama already responding at $OLLAMA_HOST"
  elif command -v ollama >/dev/null 2>&1; then
    if [[ "$OLLAMA_HOST" == *"localhost"* || "$OLLAMA_HOST" == *"127.0.0.1"* ]]; then
      echo "    starting local Ollama..."
      nohup ollama serve > "$PID_DIR/ollama.log" 2>&1 &
      echo $! > "$PID_DIR/ollama.pid"

      timeout=30
      started=false
      while (( timeout > 0 )); do
        if curl -sf "${OLLAMA_HOST}/api/tags" >/dev/null 2>&1; then
          started=true
          break
        fi
        sleep 1
        timeout=$(( timeout - 1 ))
      done

      if [[ "$started" == "true" ]]; then
        ok "Ollama started"
      else
        fail "Could not reach Ollama after starting. Check $PID_DIR/ollama.log"
      fi
    else
      fail "Ollama not reachable at $OLLAMA_HOST (remote host). Confirm it's running there."
    fi
  else
    fail "'ollama' binary not found on PATH, and $OLLAMA_HOST isn't responding."
    fail "Install it (https://ollama.com/download) or pass --skip-ollama if it runs on another machine."
    exit 1
  fi
else
  warn "Skipping Ollama startup (--skip-ollama / --no-ollama). Using OLLAMA_HOST=${OLLAMA_HOST}"
fi

# ------------------------------------------------------------------------------
# 4. Validate environment
# ------------------------------------------------------------------------------
step "Validating environment"
if ! python scripts/check_env.py; then
  warn "check_env.py reported failures. Review the output above before continuing."
fi

# ------------------------------------------------------------------------------
# 5. Ingest any pending Wazuh alerts
# ------------------------------------------------------------------------------
if [[ -f "ingest_alerts.py" ]]; then
  step "Ingesting pending Wazuh alerts"
  python ingest_alerts.py
fi

# ------------------------------------------------------------------------------
# 6. Model-serving inference API (src/api/inference_service.py — CNN/LSTM,
#    the actual service issue #10/#11 built). This is what agent/__main__.py
#    means by INFERENCE_SERVER_URL; docker-compose.yml already runs it as its
#    own "inference" container — this is the native-path equivalent, which
#    was previously missing entirely from this script.
# ------------------------------------------------------------------------------
INFERENCE_HOST="${INFERENCE_HOST:-127.0.0.1}"
INFERENCE_PORT="${INFERENCE_PORT:-8000}"
export INFERENCE_SERVER_URL="http://${INFERENCE_HOST}:${INFERENCE_PORT}"

step "Starting model-serving inference API on ${INFERENCE_HOST}:${INFERENCE_PORT}"
if curl -sf "${INFERENCE_SERVER_URL}/healthz" >/dev/null 2>&1; then
  ok "inference API already responding at ${INFERENCE_SERVER_URL}"
else
  nohup python scripts/run_inference_service.py \
    --host "$INFERENCE_HOST" \
    --port "$INFERENCE_PORT" \
    > "$PID_DIR/inference_service.log" 2>&1 &
  echo $! > "$PID_DIR/inference_service.pid"

  timeout=60
  waited=0
  started=false
  while (( waited < timeout )); do
    sleep 2
    waited=$(( waited + 2 ))
    if curl -sf "${INFERENCE_SERVER_URL}/healthz" >/dev/null 2>&1; then
      started=true
      break
    fi
  done

  if [[ "$started" == "true" ]]; then
    ok "inference API started (PID $(cat "$PID_DIR/inference_service.pid")) after ${waited}s"
  else
    fail "inference API did not respond at ${INFERENCE_SERVER_URL}/healthz within ${timeout}s."
    fail "Check $PID_DIR/inference_service.log — a missing models/lstm or models/cnn checkpoint is the usual cause."
  fi
fi

# ------------------------------------------------------------------------------
# 7. Agent-internal control server (agent/server.py) — Milestone 5
#    (LangGraph/CrewAI orchestration) hasn't landed yet, so this module
#    doesn't exist in the repo. Guard on it explicitly rather than
#    backgrounding a command that fails instantly and unconditionally
#    printing [OK] regardless — that false positive is what made this look
#    like a working "inference server" that agent/__main__.py then couldn't
#    find an endpoint for.
# ------------------------------------------------------------------------------
if python -c "import agent.server" >/dev/null 2>&1; then
  step "Starting agent control server on ${AGENT_HOST:-127.0.0.1}:${AGENT_PORT:-8765}"
  nohup python -m agent.server \
    --host "${AGENT_HOST:-127.0.0.1}" \
    --port "${AGENT_PORT:-8765}" \
    > "$PID_DIR/agent_server.log" 2>&1 &
  echo $! > "$PID_DIR/agent_server.pid"
  sleep 1
  if kill -0 "$(cat "$PID_DIR/agent_server.pid")" 2>/dev/null; then
    ok "agent control server started (PID $(cat "$PID_DIR/agent_server.pid"))"
  else
    fail "agent control server exited immediately. Check $PID_DIR/agent_server.log"
  fi
else
  warn "agent/server.py not implemented yet (Milestone 5 orchestration layer) — skipping."
fi

# ------------------------------------------------------------------------------
# 8. Terminal agent (foreground)
# ------------------------------------------------------------------------------
if [[ "$SKIP_AGENT" == "false" ]]; then
  step "Launching Heimdall-CLI agent"
  echo "All background services started. PIDs recorded in $PID_DIR"
  echo "Press Ctrl+C to exit; background services keep running."
  echo
  exec python -m agent
else
  ok "All supporting services are up (--skip-agent set, not launching the agent)"
fi