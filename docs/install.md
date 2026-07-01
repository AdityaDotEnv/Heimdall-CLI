# Installation & Dev Environment Setup

This project targets hardware that may not be able to run Docker reliably
(e.g. 8GB RAM laptops). The **native Python setup is the required, primary
path**. Docker Compose exists as an **optional convenience** for
contributors whose machines can run it — it is never a hard dependency, and
nothing elsewhere in the codebase assumes it's present.

---

## 1. Native setup (required path)

### 1.1 Prerequisites

- Ubuntu 22.04 (or similar Linux)
- [pyenv](https://github.com/pyenv/pyenv) for pinning Python 3.11.9
- `git`
- `ollama` ([install instructions](https://ollama.com/download)) — either
  locally, or reachable over the network on a teammate's machine
- `volatility3` (installed below via pip; provides the `vol` binary)

### 1.2 Install the pinned Python version

```bash
pyenv install 3.11.9
pyenv local 3.11.9
python --version   # should print Python 3.11.9
```

### 1.3 Create and activate a virtualenv

```bash
python -m venv venv
source venv/bin/activate
```

### 1.4 Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 1.5 Configure environment variables

```bash
cp .env.example .env
```

Open `.env` and fill in real values. See the comments in `.env.example` for
what each variable does — at minimum you need:

- `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`
- `OLLAMA_HOST`, `OLLAMA_MODEL`
- `POSTGRES_DSN` (or the individual `POSTGRES_*` fields)

### 1.6 Validate the environment

```bash
python scripts/check_env.py
```

This checks the Python version, required binaries (`ollama`, `vol`),
`.env` completeness, and reachability of Wazuh and Ollama. Fix anything
reported as `FAIL` before continuing — `WARN` items are optional.

### 1.7 Start services

```bash
./scripts/start_services.sh
```

This starts Ollama (if not already running), the agent's internal
inference server, and then launches the terminal agent in the foreground.
If Ollama is running on a teammate's machine instead of locally, point
`OLLAMA_HOST` at it in `.env` and run:

```bash
./scripts/start_services.sh --no-ollama
```

### 1.8 Confirm the full agent starts manually

On a clean Ubuntu 22.04 install, after steps 1.1–1.5, this single sequence
should bring up the agent:

```bash
source venv/bin/activate && python -m agent
```

---

## 2. Docker Compose (optional path)

> **Docker Compose is an optional convenience only.** It is not required
> for development. Everything you can do with it, you can also do
> natively — use whichever fits your machine.

If your machine can run Docker reliably:

```bash
cp .env.example .env   # if you haven't already
docker compose up -d
```

This brings up Wazuh, Ollama, Postgres, and the agent as containers, all
configured from the same `.env` file used by the native path — no values
are hardcoded in `docker-compose.yml`. Model weights are bind-mounted from
`MODELS_DIR` so Ollama doesn't need to re-download them inside the
container.

Check container health:

```bash
docker compose ps
```

Each service defines a health-check endpoint; `docker compose ps` reports
`healthy`/`unhealthy` per service.

To stop:

```bash
docker compose down
```

---

## 3. How the codebase picks a mode

The agent never checks "is Docker running" to decide anything. It reads
`AGENT_ENV` (`native` or `docker`), which `start_services.sh` and
`docker-compose.yml` set automatically. All other config (Wazuh URL, Ollama
host, Postgres DSN, etc.) comes from environment variables in both paths,
so the two setups never assume the other is present.
