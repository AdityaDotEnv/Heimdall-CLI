#!/usr/bin/env bash
#
# Heimdall-GUI.sh — standalone launcher for the SIEM dashboard (issue #159).
#
#   ./Heimdall-GUI.sh              bring up the backend and serve the GUI
#   ./Heimdall-GUI.sh --check      validate what the GUI needs and exit
#   ./Heimdall-GUI.sh --api-only   start only the FastAPI backend
#   ./Heimdall-GUI.sh --offline    never reach the network; fail if something is missing
#
# Resolves its own repository path, activates the same Python environment the
# CLI uses, loads the same configuration, verifies the database, starts the
# FastAPI backend and serves the frontend. It reuses scripts/bootstrap.sh for
# all of that, so it cannot drift from the CLI launcher's environment setup.
#
# Every process it starts is tracked and torn down on exit. It never signals a
# process it did not start, and it refuses to start a second backend on a port
# that already answers.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

API_HOST="${HEIMDALL_API_HOST:-127.0.0.1}"
API_PORT="${HEIMDALL_API_PORT:-8000}"
GUI_PORT="${HEIMDALL_GUI_PORT:-5173}"
FRONTEND_DIR="$ROOT_DIR/frontend"

CHECK_ONLY=false
API_ONLY=false
export OFFLINE=false

# shellcheck source=scripts/bootstrap.sh
source "$ROOT_DIR/scripts/bootstrap.sh"

OWNED_PIDS=()
track() { OWNED_PIDS+=("$1"); }

shutdown() {
  local pid
  for pid in "${OWNED_PIDS[@]:-}"; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap shutdown EXIT INT TERM

usage() {
  cat <<EOF
Heimdall-GUI — the SIEM dashboard

  ./Heimdall-GUI.sh              start the backend and serve the GUI
  ./Heimdall-GUI.sh --check      validate what the GUI needs and exit
  ./Heimdall-GUI.sh --api-only   start only the FastAPI backend (no frontend)
  ./Heimdall-GUI.sh --offline    never reach the network

The dashboard is then at http://${API_HOST}:${GUI_PORT} (or the backend's own
http://${API_HOST}:${API_PORT} when the built frontend is served by the API).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=true ;;
    --api-only) API_ONLY=true ;;
    --offline) export OFFLINE=true ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$1"; usage; exit 2 ;;
  esac
  shift
done

printf '%s Heimdall SIEM dashboard%s\n\n' "$C_CYAN" "$C_RESET"

# --- shared environment, identical to the CLI launcher --------------------
# The GUI needs fastapi and uvicorn on top of the base set.
if ! heimdall_bootstrap "fastapi uvicorn"; then
  printf '\n%sThe GUI could not start.%s See %s for details.\n' "$C_RED" "$C_RESET" "$LOG_DIR"
  exit 1
fi

# --- database reachability ------------------------------------------------
check_database() {
  "$PY" - <<'EOF'
import sys
try:
    from src.config.settings import get_settings
    from src.wazuh.storage import AlertStore
    dsn = getattr(get_settings(), "postgres_dsn", "") or "sqlite:///alerts.db"
    info = AlertStore(dsn=dsn).describe_backend()
    if "error" in info:
        print(f"  database error: {info['error']}")
        sys.exit(1)
    print(f"  database: {info['dialect']} ({info.get('database') or info['dsn']}), "
          f"{info['alert_count']} alerts")
except Exception as exc:  # noqa: BLE001
    print(f"  could not reach the database: {type(exc).__name__}: {exc}")
    sys.exit(1)
EOF
}

if check_database; then hb_ok "Database"; else
  hb_bad "the dashboard needs a reachable alert database"; exit 1
fi

# --- frontend readiness ---------------------------------------------------
# Three states: a built bundle the backend can serve, a dev setup needing
# `npm install`, or no Node at all. Reported rather than guessed, because the
# right message is different in each.
frontend_state() {
  if [[ -d "$FRONTEND_DIR/dist" ]]; then echo "built"; return; fi
  if ! command -v node >/dev/null 2>&1; then echo "no-node"; return; fi
  if [[ ! -d "$FRONTEND_DIR/node_modules" ]]; then echo "needs-install"; return; fi
  echo "dev"
}

FE_STATE="$(frontend_state)"
case "$FE_STATE" in
  built)        hb_ok "Frontend (built bundle)" ;;
  dev)          hb_ok "Frontend (dev server available)" ;;
  needs-install) hb_warn "Frontend needs 'npm install' in frontend/ before it can be served" ;;
  no-node)      hb_warn "Node.js is not installed; the API will run but the GUI cannot be served" ;;
esac

if $CHECK_ONLY; then
  printf '\n%sThe GUI prerequisites look good.%s\n' "$C_GREEN" "$C_RESET"
  exit 0
fi

# --- refuse to double-start the backend -----------------------------------
if curl -fsS --max-time 2 "http://${API_HOST}:${API_PORT}/healthz" >/dev/null 2>&1; then
  hb_warn "a backend is already answering on ${API_HOST}:${API_PORT}; reusing it"
  BACKEND_RUNNING=external
else
  hb_info "starting the FastAPI backend on ${API_HOST}:${API_PORT}…"
  "$PY" -m uvicorn src.api.inference_service:app \
    --host "$API_HOST" --port "$API_PORT" >>"$LOG_DIR/gui-backend.log" 2>&1 &
  BACKEND_PID=$!
  track "$BACKEND_PID"
  BACKEND_RUNNING=owned
  # Wait for it to answer, so a frontend that comes up first does not race it.
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://${API_HOST}:${API_PORT}/healthz" >/dev/null 2>&1; then break; fi
    if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
      hb_bad "the backend exited during startup — see $LOG_DIR/gui-backend.log"; exit 1
    fi
    sleep 1
  done
  hb_ok "Backend ready"
fi

if $API_ONLY; then
  printf '\n%sAPI ready at http://%s:%s%s  (docs at /docs)\n' \
    "$C_GREEN" "$API_HOST" "$API_PORT" "$C_RESET"
  [[ "${BACKEND_RUNNING:-}" == "owned" ]] && wait "$BACKEND_PID"
  exit 0
fi

# --- serve the frontend ----------------------------------------------------
case "$FE_STATE" in
  built)
    printf '\n%sDashboard ready%s — the built bundle is served by the API at http://%s:%s\n' \
      "$C_GREEN" "$C_RESET" "$API_HOST" "$API_PORT"
    [[ "${BACKEND_RUNNING:-}" == "owned" ]] && wait "$BACKEND_PID"
    ;;
  dev)
    export HEIMDALL_API_BASE="http://${API_HOST}:${API_PORT}"
    hb_info "starting the frontend dev server on ${API_HOST}:${GUI_PORT}…"
    ( cd "$FRONTEND_DIR" && npm run dev -- --host "$API_HOST" --port "$GUI_PORT" ) &
    track "$!"
    printf '\n%sDashboard ready%s at http://%s:%s\n' \
      "$C_GREEN" "$C_RESET" "$API_HOST" "$GUI_PORT"
    wait
    ;;
  needs-install)
    printf '\n%sThe backend is running at http://%s:%s%s\n' \
      "$C_GREEN" "$API_HOST" "$API_PORT" "$C_RESET"
    printf 'To serve the GUI: %scd frontend && npm install && npm run dev%s\n' "$C_CYAN" "$C_RESET"
    [[ "${BACKEND_RUNNING:-}" == "owned" ]] && wait "$BACKEND_PID"
    ;;
  no-node)
    printf '\n%sThe backend is running at http://%s:%s%s (the API serves JSON).\n' \
      "$C_GREEN" "$API_HOST" "$API_PORT" "$C_RESET"
    printf 'Install Node.js to serve the dashboard UI.\n'
    [[ "${BACKEND_RUNNING:-}" == "owned" ]] && wait "$BACKEND_PID"
    ;;
esac
