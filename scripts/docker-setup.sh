#!/usr/bin/env bash
# ==============================================================================
# scripts/docker-setup.sh
#
# First-time Docker setup for Heimdall-CLI.
# Run this ONCE before `docker compose up -d` on a new machine.
#
# What it does
# ------------
# 1. Checks that Docker and Docker Compose are installed.
# 2. Copies .env.example -> .env if .env doesn't exist yet.
# 3. Validates required .env values are set.
# 4. Pre-pulls large images one at a time with retry logic, so a transient
#    network drop doesn't abort the whole setup.
# 5. Runs `docker compose build` to build the inference and agent images.
# 6. Starts the full stack with `docker compose up -d`.
#
# Usage
#   bash scripts/docker-setup.sh
#   bash scripts/docker-setup.sh --skip-pull   # skip image pulls (already cached)
#   bash scripts/docker-setup.sh --skip-build  # skip image builds (already built)
#
# After this runs successfully, subsequent starts only need:
#   docker compose up -d
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[setup]${NC} $*"; }
warn()    { echo -e "${YELLOW}[setup] WARNING:${NC} $*" >&2; }
error()   { echo -e "${RED}[setup] ERROR:${NC} $*" >&2; exit 1; }

# ── CLI flags ─────────────────────────────────────────────────────────────────
SKIP_PULL=false
SKIP_BUILD=false
for arg in "$@"; do
    case "$arg" in
        --skip-pull)  SKIP_PULL=true ;;
        --skip-build) SKIP_BUILD=true ;;
        *) warn "unknown argument: $arg" ;;
    esac
done

# ── 1. Check prerequisites ────────────────────────────────────────────────────
info "Checking prerequisites..."
command -v docker >/dev/null 2>&1  || error "Docker not found. Install from https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || error "Docker Compose plugin not found. Install Docker Desktop or the compose plugin."

DOCKER_OK=$(docker info >/dev/null 2>&1 && echo yes || echo no)
[ "$DOCKER_OK" = "yes" ] || error "Docker daemon is not running. Start it first (e.g. 'sudo systemctl start docker')."
info "Docker $(docker --version | awk '{print $3}' | tr -d ',') — OK"

# ── 2. .env setup ─────────────────────────────────────────────────────────────
if [ ! -f .env ]; then
    info "Creating .env from .env.example..."
    cp .env.example .env
    warn ".env created from .env.example. Edit it now and fill in real credentials before continuing."
    warn "Required: WAZUH_API_PASSWORD, POSTGRES_PASSWORD, and at minimum OLLAMA_HOST."
    echo ""
    read -rp "Press ENTER once .env is filled in, or Ctrl-C to abort: "
fi

# Check required fields
for var in WAZUH_API_USER WAZUH_API_PASSWORD POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD; do
    val=$(grep -E "^${var}=" .env 2>/dev/null | cut -d= -f2- | tr -d '"' || true)
    if [ -z "$val" ] || [ "$val" = "changeme" ]; then
        error "${var} is not set or still set to 'changeme' in .env. Fill it in and retry."
    fi
done
info ".env validated."

# ── 3. Pre-pull base images with retry ───────────────────────────────────────
pull_image_with_retry() {
    local image="$1"
    local max_retries="${2:-5}"
    local delay=10
    local attempt=0

    # Skip if already cached (docker image inspect exits 0 if present).
    if docker image inspect "${image}" >/dev/null 2>&1; then
        info "Image ${image} already cached — skipping pull."
        return 0
    fi

    while [ "${attempt}" -lt "${max_retries}" ]; do
        attempt=$((attempt + 1))
        info "Pulling ${image} (attempt ${attempt}/${max_retries})..."
        if docker pull "${image}"; then
            info "Pulled ${image} successfully."
            return 0
        fi
        if [ "${attempt}" -lt "${max_retries}" ]; then
            warn "Pull failed — retrying in ${delay}s..."
            sleep "${delay}"
            delay=$((delay * 2))
        fi
    done

    error "Failed to pull ${image} after ${max_retries} attempts. Check your network and retry."
}

if [ "$SKIP_PULL" = false ]; then
    info "Pre-pulling base images (this may take several minutes on first run)..."
    # Pull in order of smallest → largest so a failure doesn't waste time.
    pull_image_with_retry "postgres:16-alpine"
    pull_image_with_retry "wazuh/wazuh-manager:4.9.0"
    pull_image_with_retry "ollama/ollama:0.6.5"
    info "Base image pulls complete."
else
    info "Skipping image pulls (--skip-pull)."
fi

# ── 4. Build inference and agent images ───────────────────────────────────────
if [ "$SKIP_BUILD" = false ]; then
    info "Building inference and agent images..."
    docker compose build --parallel inference agent
    info "Builds complete."
else
    info "Skipping builds (--skip-build)."
fi

# ── 5. Start the stack ────────────────────────────────────────────────────────
info "Starting the stack..."
docker compose up -d

echo ""
info "Stack started. Services:"
docker compose ps

echo ""
info "The Ollama container will now pull phi4-mini (~2.5 GB) in the background."
info "This is normal and can take 5-15 minutes on a typical connection."
info "Watch progress with:  docker compose logs -f ollama"
echo ""
info "Once all services show 'healthy', the agent is ready:"
info "  docker compose ps"
info "  docker compose logs -f agent"
