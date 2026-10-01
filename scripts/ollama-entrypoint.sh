#!/bin/sh
# ==============================================================================
# scripts/ollama-entrypoint.sh
#
# Entrypoint for the `ollama` service in docker-compose.yml. Starts the
# Ollama daemon, then pulls the two models the LLM reasoning layer needs:
#
#   - LLM_PRIMARY_MODEL   (default: phi4-mini)          — general reasoning
#   - LLM_VALIDATOR_MODEL (default: cisco-antares-350m)  — vulnerability
#     localization (Antares-350M)
#
# Retry policy
# ------------
# Each model pull is retried up to PULL_RETRIES times (default 5) with an
# exponential-ish back-off (PULL_RETRY_DELAY seconds between attempts,
# doubling each retry). This makes the container robust against transient
# network drops, IPv6 CDN resets, and Docker Hub rate limits — the most
# common causes of pull failures on first install.
#
# If the primary model still fails after all retries, we exit 1 (the
# container restarts, which triggers another round of retries via Docker's
# `restart: unless-stopped` policy). If the validator model fails, we log a
# warning and continue — primary triage still works.
#
# Pre-pulled weights
# ------------------
# If a model is already present in the bind-mounted MODELS_DIR (i.e. the
# host already has the weights from a previous run), `ollama pull` is a
# no-op because Ollama checks the local manifest first. Users on slow or
# metered connections should pre-pull once and reuse the volume.
# ==============================================================================
set -eu

LLM_PRIMARY_MODEL="${LLM_PRIMARY_MODEL:-phi4-mini}"
LLM_VALIDATOR_MODEL="${LLM_VALIDATOR_MODEL:-cisco-antares-350m}"
ANTARES_HF_REPO="${ANTARES_HF_REPO:-fdtn-ai/antares-350m}"
ANTARES_HF_QUANT="${ANTARES_HF_QUANT:-Q4_K_M}"

# Retry configuration — override via environment if needed.
PULL_RETRIES="${PULL_RETRIES:-5}"
PULL_RETRY_DELAY="${PULL_RETRY_DELAY:-10}"

# ---------------------------------------------------------------------------
# pull_with_retry <model-ref> <fatal:true|false>
#   Attempts to pull <model-ref> up to PULL_RETRIES times.
#   If fatal=true and all retries fail, exits 1.
#   If fatal=false and all retries fail, logs a warning and returns 1.
# ---------------------------------------------------------------------------
pull_with_retry() {
    model="$1"
    fatal="${2:-true}"
    attempt=0
    delay="${PULL_RETRY_DELAY}"

    while [ "${attempt}" -lt "${PULL_RETRIES}" ]; do
        attempt=$((attempt + 1))
        echo "[ollama-entrypoint] pulling '${model}' (attempt ${attempt}/${PULL_RETRIES})..."
        if ollama pull "${model}"; then
            echo "[ollama-entrypoint] '${model}' ready."
            return 0
        fi
        if [ "${attempt}" -lt "${PULL_RETRIES}" ]; then
            echo "[ollama-entrypoint] pull failed — retrying in ${delay}s..." >&2
            sleep "${delay}"
            delay=$((delay * 2))   # exponential back-off
        fi
    done

    if [ "${fatal}" = "true" ]; then
        echo "[ollama-entrypoint] ERROR: could not pull '${model}' after ${PULL_RETRIES} attempts." >&2
        echo "[ollama-entrypoint] The container will exit and Docker will restart it automatically." >&2
        exit 1
    else
        echo "[ollama-entrypoint] WARNING: could not pull '${model}' after ${PULL_RETRIES} attempts." >&2
        echo "[ollama-entrypoint] Continuing without this model — see docs/install.md §1b." >&2
        return 1
    fi
}

# ---------------------------------------------------------------------------
# 1. Start the Ollama daemon in the background.
# ---------------------------------------------------------------------------
echo "[ollama-entrypoint] starting ollama serve..."
ollama serve &
SERVE_PID=$!

# ---------------------------------------------------------------------------
# 2. Wait for the daemon to be ready (up to 60s).
# ---------------------------------------------------------------------------
echo "[ollama-entrypoint] waiting for ollama daemon..."
i=0
until ollama list >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
        echo "[ollama-entrypoint] ERROR: ollama serve did not become ready within 60s" >&2
        exit 1
    fi
    sleep 1
done
echo "[ollama-entrypoint] ollama daemon is ready."

# ---------------------------------------------------------------------------
# 3. Pull primary model — required, retry with back-off, fatal on failure.
# ---------------------------------------------------------------------------
if ollama list 2>/dev/null | grep -q "^${LLM_PRIMARY_MODEL}"; then
    echo "[ollama-entrypoint] primary model '${LLM_PRIMARY_MODEL}' already present — skipping pull."
else
    pull_with_retry "${LLM_PRIMARY_MODEL}" "true"
fi

# ---------------------------------------------------------------------------
# 4. Pull validator model — optional, non-fatal on permanent failure.
# ---------------------------------------------------------------------------
VALIDATOR_HF_REF="hf.co/${ANTARES_HF_REPO}:${ANTARES_HF_QUANT}"

if ollama list 2>/dev/null | grep -q "^${LLM_VALIDATOR_MODEL}"; then
    echo "[ollama-entrypoint] validator model '${LLM_VALIDATOR_MODEL}' already present — skipping pull."
elif pull_with_retry "${VALIDATOR_HF_REF}" "false"; then
    echo "[ollama-entrypoint] tagging as '${LLM_VALIDATOR_MODEL}'"
    ollama cp "${VALIDATOR_HF_REF}" "${LLM_VALIDATOR_MODEL}"
else
    echo "[ollama-entrypoint] WARNING: validator model unavailable; triage (primary model) still works." >&2
fi

# ---------------------------------------------------------------------------
# 5. Report what is available, then hand off to the daemon process.
# ---------------------------------------------------------------------------
echo "[ollama-entrypoint] model setup complete. Models available:"
ollama list || true

wait "${SERVE_PID}"
