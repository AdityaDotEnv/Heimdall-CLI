#!/usr/bin/env bash

# Exit immediately if a command exits with a non-zero status
set -e

echo "============================================================"
echo "Starting Heimdall-CLI Services Locally (Native Setup)"
echo "============================================================"

# Ensure .env file exists
if [ ! -f .env ]; then
    echo "[*] .env file not found. Copying from .env.example..."
    cp .env.example .env
fi

# Load environment variables
export $(grep -v '^#' .env | xargs)

# 1. Start Ollama if it is not already running
if pgrep -x "ollama" >/dev/null; then
    echo "[*] Ollama is already running."
else
    echo "[*] Starting Ollama in background..."
    ollama serve > /tmp/ollama.log 2>&1 &
    # Wait for Ollama to spin up
    sleep 3
fi

# 2. Start forensic inference server (placeholder command/service launch)
echo "[*] Starting forensic inference server on ${INFERENCE_SERVER_URL}..."
# In a real environment, this might be a command like: python -m inference_server
# For now, we print info and spawn a mock or background placeholder if configured, or just proceed.
echo "  (Inference server is assumed to be started or running in development mode)"

# 3. Start Heimdall-CLI agent
echo "[*] Starting Heimdall-CLI Agent..."
python -m agent

echo "============================================================"
echo "All services initiated."
echo "============================================================"
