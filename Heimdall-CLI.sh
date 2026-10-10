#!/usr/bin/env bash
#
# Heimdall-CLI — single Linux entry point (issue #104).
#
# Brings the whole application up from a clean checkout and hands the user a
# SOC analyst prompt. The user is not expected to know Python, venvs, Ollama,
# Wazuh or the module layout.
#
#   ./Heimdall-CLI.sh              # bootstrap everything, then open the REPL
#   ./Heimdall-CLI.sh --check      # validate the installation and exit
#   ./Heimdall-CLI.sh --no-wazuh   # skip Wazuh (synthetic/offline use)
#   ./Heimdall-CLI.sh --offline    # never reach the network; fail if something is missing
#
# Every child process it starts is tracked and torn down on exit. It never
# kills a process it did not start.

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="${HEIMDALL_VENV:-$ROOT_DIR/.venv}"
RUN_DIR="$ROOT_DIR/.run"
LOG_DIR="$RUN_DIR/logs"
PRIMARY_MODEL="${LLM_PRIMARY_MODEL:-phi4-mini}"
VALIDATOR_MODEL="${LLM_SECONDARY_VALIDATOR_MODEL:-}"
OLLAMA_HOST="${OLLAMA_HOST:-http://localhost:11434}"

CHECK_ONLY=false
SKIP_WAZUH=false
OFFLINE=false

mkdir -p "$RUN_DIR" "$LOG_DIR"

# Processes this launcher owns. Nothing else is ever signalled.
OWNED_PIDS=()

C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_RED=$'\033[31m'
C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
if [[ ! -t 1 ]]; then C_RESET=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; fi

ok()   { printf '  %s[✓]%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
warn() { printf '  %s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$1"; }
bad()  { printf '  %s[✗]%s %s\n' "$C_RED" "$C_RESET" "$1"; }
info() { printf '  %s%s%s\n' "$C_DIM" "$1" "$C_RESET"; }

banner() {
cat <<'ART'
 ██╗  ██╗███████╗██╗███╗   ███╗██████╗  █████╗ ██╗     ██╗
 ██║  ██║██╔════╝██║████╗ ████║██╔══██╗██╔══██╗██║     ██║
 ███████║█████╗  ██║██╔████╔██║██║  ██║███████║██║     ██║
 ██╔══██║██╔══╝  ██║██║╚██╔╝██║██║  ██║██╔══██║██║     ██║
 ██║  ██║███████╗██║██║ ╚═╝ ██║██████╔╝██║  ██║███████╗███████╗
 ╚═╝  ╚═╝╚══════╝╚═╝╚═╝     ╚═╝╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝
ART
printf '%s Cybersecurity SOC Analyst%s\n\n' "$C_CYAN" "$C_RESET"
}

usage() {
  cat <<EOF
Heimdall-CLI — local SOC analyst

  ./Heimdall-CLI.sh              bootstrap and open the analyst prompt
  ./Heimdall-CLI.sh --check      validate the installation and exit
  ./Heimdall-CLI.sh --no-wazuh   skip Wazuh ingestion
  ./Heimdall-CLI.sh --offline    do not use the network
  ./Heimdall-CLI.sh --help       this message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=true ;;
    --no-wazuh|--skip-wazuh) SKIP_WAZUH=true ;;
    --offline) OFFLINE=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

# --------------------------------------------------------------------------
# Shutdown. Only processes started here are signalled, and each is given a
# chance to exit cleanly before being killed.
# --------------------------------------------------------------------------
shutdown() {
  local status=$?
  trap - EXIT INT TERM
  if ((${#OWNED_PIDS[@]})); then
    printf '\n%sShutting down Heimdall services…%s\n' "$C_DIM" "$C_RESET"
    for pid in "${OWNED_PIDS[@]}"; do
      kill -0 "$pid" 2>/dev/null || continue
      kill -TERM "$pid" 2>/dev/null || true
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      local alive=0
      for pid in "${OWNED_PIDS[@]}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
      ((alive)) || break
      sleep 0.3
    done
    for pid in "${OWNED_PIDS[@]}"; do
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    done
  fi
  exit "$status"
}
trap shutdown EXIT INT TERM

track() { OWNED_PIDS+=("$1"); echo "$1" >> "$RUN_DIR/owned.pids"; }

# --------------------------------------------------------------------------
# 1. Python runtime
# --------------------------------------------------------------------------
setup_python() {
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    if $OFFLINE; then bad "no Python environment at $VENV_DIR and --offline was given"; return 1; fi
    local base_python
    base_python="$(command -v python3.11 || command -v python3 || true)"
    [[ -n "$base_python" ]] || { bad "python3 not found; install Python 3.11+"; return 1; }
    info "creating Python environment (first run only)…"
    "$base_python" -m venv "$VENV_DIR" >>"$LOG_DIR/bootstrap.log" 2>&1 || {
      bad "could not create a virtual environment — see $LOG_DIR/bootstrap.log"; return 1; }
  fi
  PY="$VENV_DIR/bin/python"
  ok "Python environment ($("$PY" -c 'import sys;print(".".join(map(str,sys.version_info[:3])))'))"
}

setup_dependencies() {
  # importlib check is much faster than pip on every launch; the stamp means
  # a normal start costs nothing once dependencies are satisfied.
  local stamp="$RUN_DIR/deps.ok"
  if [[ -f "$stamp" && requirements.txt -ot "$stamp" ]]; then
    ok "Python dependencies"
    return 0
  fi
  if "$PY" - <<'EOF' >/dev/null 2>&1
import importlib.util as u, sys
sys.exit(0 if all(u.find_spec(m) for m in ("pydantic", "sqlalchemy", "requests", "rich", "yaml")) else 1)
EOF
  then
    touch "$stamp"; ok "Python dependencies"; return 0
  fi
  if $OFFLINE; then bad "dependencies missing and --offline was given"; return 1; fi
  info "installing Python dependencies (first run only, this takes a few minutes)…"
  "$PY" -m pip install --upgrade pip >>"$LOG_DIR/bootstrap.log" 2>&1
  if "$PY" -m pip install -r requirements.txt >>"$LOG_DIR/bootstrap.log" 2>&1; then
    touch "$stamp"; ok "Python dependencies"
  else
    bad "dependency installation failed — see $LOG_DIR/bootstrap.log"; return 1
  fi
}

# --------------------------------------------------------------------------
# 2. Configuration
# --------------------------------------------------------------------------
setup_config() {
  if [[ ! -f .env ]]; then
    if [[ -f .env.example ]]; then cp .env.example .env; info "created .env from .env.example"
    else warn "no .env or .env.example; using built-in defaults"; fi
  fi
  ok "Configuration"
}

# --------------------------------------------------------------------------
# 3. ML model weights
# --------------------------------------------------------------------------
check_ml_models() {
  local lstm="models/lstm/lstm_threat_model.keras" cnn="models/cnn/cnn_cicids.pt" missing=0
  if [[ -f "$lstm" ]] && ! head -c 40 "$lstm" | grep -q 'git-lfs'; then ok "LSTM model weights"
  else
    missing=1
    if [[ -f "$lstm" ]]; then bad "LSTM weights are an unfetched Git LFS pointer — run: git lfs pull"
    else bad "LSTM weights missing ($lstm)"; fi
  fi
  if [[ -f "$cnn" ]]; then ok "CNN model weights"; else missing=1; bad "CNN weights missing ($cnn)"; fi
  return $missing
}

# --------------------------------------------------------------------------
# 4. LLM runtime and models
# --------------------------------------------------------------------------
ollama_up() { curl -fsS --max-time 3 "$OLLAMA_HOST/api/tags" >/dev/null 2>&1; }

start_ollama() {
  if ollama_up; then ok "LLM runtime (already running)"; return 0; fi
  if ! command -v ollama >/dev/null 2>&1; then
    bad "LLM runtime not installed — https://ollama.com/download"
    return 1
  fi
  info "starting LLM runtime…"
  nohup ollama serve >>"$LOG_DIR/ollama.log" 2>&1 &
  track $!
  for _ in $(seq 1 30); do ollama_up && { ok "LLM runtime"; return 0; }; sleep 0.5; done
  bad "LLM runtime did not become ready — see $LOG_DIR/ollama.log"
  return 1
}

ensure_model() {
  local model="$1" label="$2"
  [[ -n "$model" ]] || return 0
  if curl -fsS --max-time 5 "$OLLAMA_HOST/api/tags" 2>/dev/null | grep -q "\"${model%%:*}"; then
    ok "$label ($model)"; return 0
  fi
  if $OFFLINE; then bad "$label ($model) not present and --offline was given"; return 1; fi
  info "downloading $label ($model) — first run only…"
  if ollama pull "$model" >>"$LOG_DIR/ollama.log" 2>&1; then ok "$label ($model)"
  else bad "could not download $label ($model) — see $LOG_DIR/ollama.log"; return 1; fi
}

# --------------------------------------------------------------------------
# 5. Wazuh
# --------------------------------------------------------------------------
check_wazuh() {
  if $SKIP_WAZUH; then info "Wazuh skipped (--no-wazuh)"; return 0; fi
  local alerts="${WAZUH_ALERTS_JSON_PATH:-/var/ossec/logs/alerts/alerts.json}"
  if [[ -f "$alerts" ]]; then
    ok "Wazuh alert ingestion ($alerts)"
    return 0
  fi
  if [[ -x /var/ossec/bin/wazuh-control ]]; then
    warn "Wazuh is installed but $alerts does not exist yet"
  else
    warn "Wazuh not detected — see docs/install.md to install it"
  fi
  info "Heimdall will run without live Wazuh ingestion; 'ingest <file>' still works"
  return 0
}

# --------------------------------------------------------------------------
# Startup
# --------------------------------------------------------------------------
banner
printf '%sStarting Heimdall…%s\n\n' "$C_DIM" "$C_RESET"

FATAL=0
setup_python        || FATAL=1
if ((FATAL == 0)); then
  setup_dependencies || FATAL=1
fi
if ((FATAL == 0)); then
  setup_config
  check_ml_models || warn "detection will be degraded without model weights"
  if start_ollama; then
    if ensure_model "$PRIMARY_MODEL" "SOC analyst model"; then
      ok "Natural-language SOC analyst"
    else
      warn "SOC analyst model unavailable; natural language will be disabled"
    fi
    if [[ -n "$VALIDATOR_MODEL" ]]; then
      ensure_model "$VALIDATOR_MODEL" "Validator model (HallucinationGuard)" \
        || warn "secondary validation will be disabled"
    else
      info "No secondary validator configured (set LLM_SECONDARY_VALIDATOR_MODEL to enable)"
    fi
  else
    warn "natural-language SOC analyst will be unavailable"
  fi
  check_wazuh
fi

if ((FATAL)); then
  printf '\n%sHeimdall could not start.%s See %s for details.\n' "$C_RED" "$C_RESET" "$LOG_DIR"
  exit 1
fi

if $CHECK_ONLY; then
  printf '\n%sInstallation looks good.%s\n' "$C_GREEN" "$C_RESET"
  exit 0
fi

printf '\n%sHEIMDALL-CLI READY%s\n\n' "$C_GREEN" "$C_RESET"

export PYTHONPATH="$ROOT_DIR${PYTHONPATH:+:$PYTHONPATH}"
export OLLAMA_HOST LLM_PRIMARY_MODEL="$PRIMARY_MODEL"
"$PY" -m agent
