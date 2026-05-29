# Installation & Development Environment Setup Guide

This guide details setting up the development environment for Heimdall-CLI.

## Development Paths Overview

1. **Native Setup (Primary Path)**: Required for active developers. Compatible with environments where Docker cannot run.
2. **Docker Compose Setup (Optional)**: Provided for convenience to spin up containerized external dependencies (Wazuh, PostgreSQL, Ollama).

---

## Native Setup (Primary Path)

This process configures all dependencies directly on your local system.

### 1. Prerequisites

Ensure your system has the following binaries installed and available in the system `PATH`:
- **Python**: Version `3.11.9` is required.
- **Ollama**: Local LLM runner. [Download Ollama](https://ollama.com/)
- **Volatility 3**: Forensic memory analysis tool. Follow installation steps at [Volatility3 GitHub](https://github.com/volatilityfoundation/volatility3).

### 2. Python Virtual Environment Setup

From the project root directory, run:

```bash
# Create Python virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate  # On Linux/macOS
# OR
.venv\Scripts\activate     # On Windows (PowerShell)
```

### 3. Environment Variables Configuration

Copy the template configuration file and configure custom parameters:

```bash
cp .env.example .env
```

Edit the `.env` file with details suitable for your development workspace.

### 4. Verify Environment Setup

Use the built-in validator to confirm that all prerequisites are correctly configured:

```bash
python scripts/check_env.py
```

### 5. Running the Agent

Start all native services and run the agent:

```bash
# Automatically spins up Ollama and the main agent service:
bash scripts/start_services.sh
```

Or run the agent independently (with prerequisites already running):

```bash
python -m agent
```

---

## Docker Compose Setup (Optional Path)

If your host machine supports Docker, you can run all external services inside containers.

> [!IMPORTANT]
> Docker Compose is an optional bring-up path. The codebase detects the environment only from `.env` configurations; it does not check if services are running natively or inside containers.

### Setup Steps

1. Configure `.env` file first (as detailed in step 3 of the Native Setup).
2. Spin up containerized services:

```bash
docker compose up -d
```

Ollama models are bind-mounted to the local `./models` directory so downloaded LLM weights persist outside of the container.
