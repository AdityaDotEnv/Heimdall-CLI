# ==============================================================================
# Dockerfile  —  Heimdall-CLI terminal agent
#
# Multi-stage build:
#   builder  — installs only the lightweight agent deps (no ML stack)
#   runtime  — slim final image; copies venv from builder
#
# The ML/inference stack lives in Dockerfile.inference, not here.
# Model weights (Ollama) never enter this image; they are bind-mounted
# at runtime via docker-compose.yml.
#
# Usage:
#   docker build -t ghcr.io/adityadotenv/heimdall-cli/agent:latest .
#   docker compose up -d agent
# ==============================================================================

# ── Stage 1: builder ──────────────────────────────────────────────────────────
FROM python:3.11.9-slim AS builder

WORKDIR /build

# System deps needed only at install time (gcc for some C-ext wheels).
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
        make \
        autoconf \
        automake \
        libtool \
        pkg-config \
        gettext \
        zlib1g-dev \
        python3-dev \
        libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Agent-only requirements: everything except the heavy ML stack.
# We copy only the requirements file first so this layer is cached
# independently of source-code changes.
COPY requirements-agent.txt /build/requirements-agent.txt
RUN pip install --no-cache-dir --prefix=/install -r /build/requirements-agent.txt

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM python:3.11.9-slim AS runtime

LABEL org.opencontainers.image.title="Heimdall-CLI Agent"
LABEL org.opencontainers.image.description="Autonomous terminal-based AI SOC triage agent"
LABEL org.opencontainers.image.url="https://github.com/AdityaDotEnv/Heimdall-CLI"
LABEL org.opencontainers.image.source="https://github.com/AdityaDotEnv/Heimdall-CLI"
LABEL org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Runtime-only system packages (curl for health-check scripts).
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Copy installed packages from builder stage.
COPY --from=builder /install /usr/local

# Copy application source.
COPY agent/  /app/agent/
COPY src/    /app/src/
COPY prompts/ /app/prompts/

# Non-root user for security.
RUN useradd --no-create-home --no-log-init --system agentuser
USER agentuser

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
# AGENT_ENV is overridden by docker-compose.yml to "docker".
ENV AGENT_ENV=native

# Health endpoint exposed by the agent's internal HTTP server.
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --retries=5 \
    CMD curl -sf http://localhost:${AGENT_PORT:-8765}/health || exit 1

CMD ["python", "-m", "agent"]
