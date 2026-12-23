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

# These may be flipped by the flags parsed below, before bootstrap uses them.
OFFLINE=false
CHECK_ONLY=false
SKIP_WAZUH=false
GUI=false
VALIDATOR_MODEL="${LLM_SECONDARY_VALIDATOR_MODEL:-}"

# The environment bring-up -- virtual environment, dependencies, configuration
# and the exported environment -- lives in scripts/bootstrap.sh, so the CLI and
# the GUI launcher cannot drift apart (issue #159). Sourcing it also sets
# VENV_DIR, RUN_DIR, LOG_DIR, OLLAMA_HOST, PRIMARY_MODEL and the hb_* output
# helpers, and creates the run directories.
# shellcheck source=scripts/bootstrap.sh
source "$ROOT_DIR/scripts/bootstrap.sh"

# Processes this launcher owns. Nothing else is ever signalled.
OWNED_PIDS=()

# The CLI's own output helpers delegate to the shared ones, so every call site
# below is unchanged.
ok()   { hb_ok "$1"; }
warn() { hb_warn "$1"; }
bad()  { hb_bad "$1"; }
info() { hb_info "$1"; }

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
  ./Heimdall-CLI.sh --gui        launch the web dashboard instead of the REPL
  ./Heimdall-CLI.sh --help       this message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=true ;;
    --no-wazuh|--skip-wazuh) SKIP_WAZUH=true ;;
    --offline) OFFLINE=true ;;
    --gui) GUI=true ;;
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
# --------------------------------------------------------------------------
# ML model weights (CLI-specific; the shared bring-up is in bootstrap.sh)
# --------------------------------------------------------------------------
check_ml_models() {
  local lstm="models/lstm/lstm_threat_model_retrained.keras" cnn="models/cnn/cnn_cicids.pt" missing=0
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
heimdall_setup_python        || FATAL=1
if ((FATAL == 0)); then
  heimdall_setup_dependencies || FATAL=1
fi
if ((FATAL == 0)); then
  heimdall_setup_config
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

heimdall_export_env

# The GUI shares this launcher's already-prepared environment: hand off to the
# dashboard launcher rather than setting a second one up (issue #159). The
# handoff carries --offline through; the GUI reuses the same bootstrap.
if $GUI; then
  printf '\n%sLaunching the Heimdall dashboard…%s\n\n' "$C_GREEN" "$C_RESET"
  gui_args=()
  $OFFLINE && gui_args+=(--offline)
  exec "$ROOT_DIR/Heimdall-GUI.sh" "${gui_args[@]}"
fi

printf '\n%sHEIMDALL-CLI READY%s\n\n' "$C_GREEN" "$C_RESET"
"$PY" -m agent
