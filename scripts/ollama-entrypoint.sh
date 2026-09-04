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
# `phi4-mini` is in Ollama's official library, so it's a plain `ollama pull`.
# Antares-350M is NOT published to Ollama's library under any name as of
# this writing — it's gated on Hugging Face at fdtn-ai/antares-350m. This
# script pulls it via Ollama's Hugging Face passthrough
# (`ollama pull hf.co/<repo>:<quant>`, requires Ollama >= 0.5 and, for a
# gated repo, an HF_TOKEN with access granted on the model page), then
# re-tags it to the friendly local name in LLM_VALIDATOR_MODEL so the rest
# of the stack can refer to it by one name regardless of where it came
# from. If that pull fails (no HF_TOKEN, access not yet granted, model
# moved), this logs a clear warning and continues — the primary model
# alone is still enough for triage; only Antares-specific validation is
# degraded until it's resolved.
# ==============================================================================
set -eu

LLM_PRIMARY_MODEL="${LLM_PRIMARY_MODEL:-phi4-mini}"
LLM_VALIDATOR_MODEL="${LLM_VALIDATOR_MODEL:-cisco-antares-350m}"
ANTARES_HF_REPO="${ANTARES_HF_REPO:-fdtn-ai/antares-350m}"
ANTARES_HF_QUANT="${ANTARES_HF_QUANT:-Q4_K_M}"

echo "[ollama-entrypoint] starting ollama serve..."
ollama serve &
SERVE_PID=$!

echo "[ollama-entrypoint] waiting for the Ollama daemon to be ready..."
i=0
until curl -sf http://localhost:11434/api/tags >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
        echo "[ollama-entrypoint] ERROR: ollama serve did not become ready within 60s" >&2
        exit 1
    fi
    sleep 1
done
echo "[ollama-entrypoint] ollama daemon is ready."

echo "[ollama-entrypoint] pulling primary model: ${LLM_PRIMARY_MODEL}"
if ! ollama pull "${LLM_PRIMARY_MODEL}"; then
    echo "[ollama-entrypoint] ERROR: failed to pull primary model '${LLM_PRIMARY_MODEL}'." >&2
    echo "[ollama-entrypoint] The LLM reasoning layer cannot run without a primary model — exiting." >&2
    exit 1
fi

echo "[ollama-entrypoint] pulling validator model source: hf.co/${ANTARES_HF_REPO}:${ANTARES_HF_QUANT}"
if ollama pull "hf.co/${ANTARES_HF_REPO}:${ANTARES_HF_QUANT}"; then
    echo "[ollama-entrypoint] tagging as '${LLM_VALIDATOR_MODEL}'"
    ollama cp "hf.co/${ANTARES_HF_REPO}:${ANTARES_HF_QUANT}" "${LLM_VALIDATOR_MODEL}"
else
    echo "[ollama-entrypoint] WARNING: failed to pull validator model from hf.co/${ANTARES_HF_REPO}:${ANTARES_HF_QUANT}." >&2
    echo "[ollama-entrypoint] This is expected if Antares-350M access hasn't been granted yet on Hugging Face," >&2
    echo "[ollama-entrypoint] or if HF_TOKEN isn't set for a gated repo — see docs/install.md." >&2
    echo "[ollama-entrypoint] Continuing without the validator model; triage (primary model) still works." >&2
fi

echo "[ollama-entrypoint] model setup complete. Models available:"
ollama list || true

# Hand off to the daemon we started earlier so container logs/lifecycle
# follow `ollama serve`, not this script.
wait "${SERVE_PID}"
