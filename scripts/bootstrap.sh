#!/usr/bin/env bash
#
# scripts/bootstrap.sh — shared startup logic for every Heimdall launcher
# (issue #159, QoL#8).
#
# The CLI launcher and the standalone GUI launcher must bring the application
# up the same way: the same virtual environment, the same dependency check, the
# same configuration and the same environment variables. Duplicating that
# between two shell scripts is how they drift until one works and the other
# does not, so it lives here once and both source it.
#
# This file is sourced, never executed. It defines functions and sets
# variables in the caller's shell; it starts nothing on its own, so a launcher
# stays in control of what it brings up and in what order.
#
# Expects ROOT_DIR to be set by the caller (the repository root). Everything
# else it derives.

# --- paths and shared state ------------------------------------------------
: "${ROOT_DIR:?bootstrap.sh requires ROOT_DIR to be set by the caller}"

VENV_DIR="${HEIMDALL_VENV:-$ROOT_DIR/.venv}"
RUN_DIR="${HEIMDALL_RUN_DIR:-$ROOT_DIR/.run}"
LOG_DIR="$RUN_DIR/logs"
OLLAMA_HOST="${OLLAMA_HOST:-http://localhost:11434}"
PRIMARY_MODEL="${LLM_PRIMARY_MODEL:-phi4-mini}"
OFFLINE="${OFFLINE:-false}"
PY=""

mkdir -p "$RUN_DIR" "$LOG_DIR"

# --- output helpers (shared, so both launchers look identical) -------------
C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_RED=$'\033[31m'
C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
if [[ ! -t 1 ]]; then C_RESET=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; fi

hb_ok()   { printf '  %s[✓]%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
hb_warn() { printf '  %s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$1"; }
hb_bad()  { printf '  %s[✗]%s %s\n' "$C_RED" "$C_RESET" "$1"; }
hb_info() { printf '  %s%s%s\n' "$C_DIM" "$1" "$C_RESET"; }

# --- 1. Python virtual environment -----------------------------------------
heimdall_setup_python() {
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    if [[ "$OFFLINE" == "true" ]]; then
      hb_bad "no Python environment at $VENV_DIR and --offline was given"; return 1
    fi
    local base_python
    base_python="$(command -v python3.11 || command -v python3 || true)"
    [[ -n "$base_python" ]] || { hb_bad "python3 not found; install Python 3.11+"; return 1; }
    hb_info "creating Python environment (first run only)…"
    "$base_python" -m venv "$VENV_DIR" >>"$LOG_DIR/bootstrap.log" 2>&1 || {
      hb_bad "could not create a virtual environment — see $LOG_DIR/bootstrap.log"; return 1; }
  fi
  PY="$VENV_DIR/bin/python"
  hb_ok "Python environment ($("$PY" -c 'import sys;print(".".join(map(str,sys.version_info[:3])))'))"
}

# --- 2. Python dependencies ------------------------------------------------
# `extra` is a space-separated list of importable module names a particular
# launcher additionally needs (the GUI needs fastapi and uvicorn; the CLI does
# not), so one dependency check serves both without the CLI paying for the
# GUI's requirements.
heimdall_setup_dependencies() {
  local extra="${1:-}"
  local stamp="$RUN_DIR/deps.ok"
  local base_mods="pydantic sqlalchemy requests rich yaml"
  local want="$base_mods $extra"

  if [[ -f "$stamp" && requirements.txt -ot "$stamp" ]]; then
    if _heimdall_mods_present "$want"; then hb_ok "Python dependencies"; return 0; fi
  fi
  if _heimdall_mods_present "$want"; then
    touch "$stamp"; hb_ok "Python dependencies"; return 0
  fi
  if [[ "$OFFLINE" == "true" ]]; then hb_bad "dependencies missing and --offline was given"; return 1; fi
  hb_info "installing Python dependencies (first run only, this takes a few minutes)…"
  "$PY" -m pip install --upgrade pip >>"$LOG_DIR/bootstrap.log" 2>&1
  if "$PY" -m pip install -r requirements.txt >>"$LOG_DIR/bootstrap.log" 2>&1; then
    _heimdall_mods_present "$want" && touch "$stamp"
    hb_ok "Python dependencies"
  else
    hb_bad "dependency installation failed — see $LOG_DIR/bootstrap.log"; return 1
  fi
}

_heimdall_mods_present() {
  local mods="$1"
  "$PY" - "$mods" <<'EOF' >/dev/null 2>&1
import importlib.util as u, sys
mods = sys.argv[1].split()
sys.exit(0 if all(u.find_spec(m) for m in mods) else 1)
EOF
}

# --- 3. Configuration ------------------------------------------------------
heimdall_setup_config() {
  if [[ ! -f .env ]]; then
    if [[ -f .env.example ]]; then cp .env.example .env; hb_info "created .env from .env.example"
    else hb_warn "no .env or .env.example; using built-in defaults"; fi
  fi
  hb_ok "Configuration"
}

# --- 4. Environment exported into the process we hand off to ---------------
heimdall_export_env() {
  export PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}"
  export OLLAMA_HOST
  export LLM_PRIMARY_MODEL="$PRIMARY_MODEL"
}

# --- run the common bring-up and leave PY set for the caller ---------------
# A launcher calls this to get the shared environment ready, then starts
# whatever it starts (the REPL, or the backend and frontend).
heimdall_bootstrap() {
  local extra_mods="${1:-}"
  heimdall_setup_python || return 1
  heimdall_setup_dependencies "$extra_mods" || return 1
  heimdall_setup_config || return 1
  heimdall_export_env
}
