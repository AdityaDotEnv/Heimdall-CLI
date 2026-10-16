# Heimdall-CLI — Configuration Reference

All runtime configuration is read from environment variables. Copy `.env.example` to `.env`
and fill in real values. Both the native path and Docker Compose read the same `.env` — there
is no separate Docker-only config file.

```bash
cp .env.example .env
```

Validate your `.env` before starting anything:

```bash
python scripts/check_env.py
```

---

## General

| Variable | Required | Default | Description |
|---|---|---|---|
| `AGENT_ENV` | No | `native` | Deployment mode. `native` (default) or `docker`. Set automatically by `start_services.sh` and `docker-compose.yml` — you normally don't need to change this. |
| `LOG_LEVEL` | No | `INFO` | Logging verbosity: `DEBUG` · `INFO` · `WARNING` · `ERROR`. |

---

## Wazuh SIEM

| Variable | Required | Default | Description |
|---|---|---|---|
| `WAZUH_API_URL` | Yes | — | Base URL of the Wazuh manager REST API, no trailing slash. Example: `https://localhost:55000` |
| `WAZUH_API_USER` | Yes | — | Wazuh API username. Rotate the default `wazuh-wui` credential before scripting — see [docs/install.md §1a.2](install.md#1a2-wazuh-manager-in-wsl2). |
| `WAZUH_API_PASSWORD` | Yes | — | Wazuh API password. |
| `WAZUH_VERIFY_TLS` | No | `false` | Verify the Wazuh TLS certificate. Set to `true` in production. |
| `WAZUH_ALERTS_JSON_PATH` | Yes | `/var/ossec/logs/alerts/alerts.json` | Path to the Wazuh alert file. On Windows/WSL2: `\\wsl.localhost\Ubuntu\var\ossec\logs\alerts\alerts.json` |
| `WAZUH_INITIAL_LOOKBACK_SECONDS` | No | `3600` | How far back to look on the very first poll (seconds). |

> **Note:** The Wazuh REST API (port 55000) does not expose alert data — it only covers
> agent/rule/cluster management. Alerts are read from `alerts.json` directly by
> `AlertFileReader`. `WAZUH_API_URL` / `WAZUH_API_USER` / `WAZUH_API_PASSWORD` are used
> only for manager API calls (auth, agent status, manager info).

---

## Ollama (local LLM serving)

| Variable | Required | Default | Description |
|---|---|---|---|
| `OLLAMA_HOST` | Yes | `http://localhost:11434` | Host:port where Ollama is listening. May point at a teammate's LAN IP. |
| `OLLAMA_MODEL` | Yes | `phi4-mini` | Default model tag for triage reasoning. Must already be pulled (`ollama list`). |
| `MODELS_DIR` | No | `./models` | Directory on the **host** containing model weight files. Bind-mounted into the Ollama container under Docker Compose; used directly by native Ollama. |

---

## LLM model roles

Three distinct model roles. Each can point at a different Ollama-served model.

| Variable | Required | Default | Description |
|---|---|---|---|
| `LLM_PRIMARY_MODEL` | Yes | `phi4-mini` | Primary triage reasoning model (`AlertTriager`, `CampaignCorrelator`). |
| `LLM_VALIDATOR_MODEL` | Yes | `cisco-antares-350m` | Vulnerability-localisation validator (`AntaresClient`). Narrow-purpose — not a general triage model. Requires a Hugging Face access request; see [docs/install.md §1b](install.md#1b-local-llm-setup-phi4-mini--antares-350m). |
| `LLM_SECONDARY_VALIDATOR_MODEL` | No | `llama3.2` | Hallucination guard arbitrator (`HallucinationGuard`). Called only when the primary verdict conflicts with the ML classification or a hallucinated IOC is detected. On 8 GB-RAM hardware use `llama3.2` or `llama3.2:1b`; disable with `LLM_SECONDARY_VALIDATION_ENABLED=false`. |
| `LLM_SECONDARY_VALIDATION_ENABLED` | No | `true` | Enable/disable the secondary validator call. Even when `false`, the guard still runs its verdict cross-check and IOC grounding check — you only lose the arbitration opinion. |
| `LLM_SECONDARY_VALIDATION_TIMEOUT` | No | `180` | Seconds to wait for the secondary validator before timing out. |
| `LLM_REQUEST_TIMEOUT` | No | `60` | Seconds to wait for any Ollama inference call before timing out. |
| `ANTARES_TOKENIZER_PATH` | Yes (if using Antares) | — | Local path to the Antares-350M tokenizer files (downloaded via `hf download fdtn-ai/antares-350m`). `AntaresClient` builds prompts via `tokenizer.apply_chat_template` and sends them raw to Ollama. |
| `ANTARES_MAX_TERMINAL_CALLS` | No | `15` | Maximum tool-call budget for the Antares multi-turn terminal-agent loop. |

---

## PostgreSQL

| Variable | Required | Default | Description |
|---|---|---|---|
| `POSTGRES_HOST` | No | `localhost` | Postgres server hostname. |
| `POSTGRES_PORT` | No | `5432` | Postgres server port. |
| `POSTGRES_DB` | Yes | — | Database name (create manually: `CREATE DATABASE soc_agent;`). |
| `POSTGRES_USER` | Yes | — | Postgres role name (create manually: `CREATE USER soc_agent ...`). |
| `POSTGRES_PASSWORD` | Yes | — | Postgres role password. |
| `POSTGRES_DSN` | No | built from above fields | Full SQLAlchemy DSN. Override if you prefer a single DSN string over individual fields. Example: `postgresql+psycopg://soc_agent:password@localhost:5432/soc_agent` |
| `CONFLICT_LOG_DSN` | No | same as `POSTGRES_DSN` | DSN for the hallucination guard audit log (`triage_conflicts` table). Leave blank to reuse the main database. Set explicitly only if you want the audit log in a separate database. |

> **Postgres 15+ note:** Non-owner roles need explicit grants on the `public` schema.
> See [docs/install.md §FAQ 5](install.md#faq-5--permission-denied-for-schema-public-on-first-postgres-run).

---

## Threat intelligence enrichment

| Variable | Required | Default | Description |
|---|---|---|---|
| `TI_ENABLED` | No | `true` | Enable/disable all outbound TI calls. Set `false` to run fully air-gapped. |
| `TI_CACHE_BACKEND` | No | `sqlite` | Cache backend: `sqlite` (zero-config, default) or `redis` (requires `REDIS_URL` and a running Redis instance). |
| `REDIS_URL` | No | — | Redis connection URL. Only needed when `TI_CACHE_BACKEND=redis`. Example: `redis://localhost:6379/0` |
| `ABUSEIPDB_API_KEY` | No | — | AbuseIPDB free-tier API key. TI enrichment skips this source if unset. [Get a key](https://www.abuseipdb.com/account/api). |
| `OTX_API_KEY` | No | — | AlienVault OTX API key. [Get a key](https://otx.alienvault.com/api). |
| `URLSCAN_API_KEY` | No | — | URLScan.io API key. [Get a key](https://urlscan.io/user/profile/). |

---

## Inference service

| Variable | Required | Default | Description |
|---|---|---|---|
| `INFERENCE_SERVER_URL` | No | `http://127.0.0.1:8000` | URL of the FastAPI inference service. Used by the agent to POST `/classify` requests. In Docker Compose this is set to `http://inference:8000`. |
| `INFERENCE_PORT` | No | `8000` | Port the inference service binds to. Overridden in `docker-compose.yml` via `INFERENCE_PORT`. |
| `MODELS_DIR` | No | `./models` | Path to the directory containing `models/cnn/` and `models/lstm/` checkpoint files. The inference service reads from this path. In the Docker image, model weights are bind-mounted here at runtime — they are never baked into the image. |
| `DETECTION_MIN_FEATURE_COVERAGE` | No | schema default (`0.9`) | Minimum fraction of a detector schema's features that must be validly mapped for an authoritative CNN/LSTM verdict. Required-feature failures block inference regardless. See [`input_schemas.md`](input_schemas.md). |
| `DETECTION_ALLOW_PARTIAL_INFERENCE` | No | `false` | Run models on `partial` mappings (missing non-required features imputed with the training mean). Such results are flagged non-authoritative and never drive a benign routing decision. |

---

## Network capture

| Variable | Required | Default | Description |
|---|---|---|---|
| `TSHARK_BIN` | No | `tshark` | Path to the `tshark` binary. Install with `sudo apt install tshark`. |
| `NETWORK_CAPTURE_INTERFACE` | No | — | Default network interface for live capture (`src/network`). Can be overridden per-run with `--interface`. |

Non-root live capture requires:
```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which dumpcap))
```

---

## Forensics tooling

| Variable | Required | Default | Description |
|---|---|---|---|
| `VOLATILITY3_BIN` | No | `vol` | Path to the `volatility3` CLI entry point. Installed into the venv via `pip install volatility3`. |
| `AUTOPSY_CLI_BIN` | No | `autopsy-cli` | Path to the Autopsy CLI binary, if installed. |
| `FORENSIC_EVIDENCE_DIR` | No | `./evidence` | Directory where memory images and disk images for investigation are stored. |

---

## Investigation Checkpoint Persistence

| Variable | Required | Default | Description |
|---|---|---|---|
| `CHECKPOINT_DB_PATH` | No | Platform state dir | Path to the SQLite database where LangGraph saves node execution state. Defaults to `%LOCALAPPDATA%\heimdall\investigations.db` on Windows or `$XDG_STATE_HOME/heimdall/investigations.db` (`~/.local/state/heimdall/investigations.db`) on Linux. Set explicitly to override. Volatile `/tmp` paths are avoided by default so investigations survive reboots. |

---

## Agent service

| Variable | Required | Default | Description |
|---|---|---|---|
| `AGENT_HOST` | No | `127.0.0.1` | Host the agent's internal HTTP server binds to. Set to `0.0.0.0` in Docker. |
| `AGENT_PORT` | No | `8765` | Port the agent's internal HTTP server listens on. Used for the `/health` health-check endpoint. |

---

## Hugging Face (for gated model access)

| Variable | Required | Default | Description |
|---|---|---|---|
| `HF_TOKEN` | No | — | Hugging Face token with approved access to `fdtn-ai/antares-350m`. Used by `scripts/ollama-entrypoint.sh` to pull the gated model inside the Docker container. If unset, the Antares pull is skipped (service starts in degraded mode for the validator role). |

---

## Quick reference — minimal `.env` for first run

```ini
# Wazuh
WAZUH_API_URL=https://localhost:55000
WAZUH_API_USER=wazuh-wui
WAZUH_API_PASSWORD=<your rotated password>
WAZUH_VERIFY_TLS=false
WAZUH_ALERTS_JSON_PATH=/var/ossec/logs/alerts/alerts.json

# Ollama
OLLAMA_HOST=http://localhost:11434
LLM_PRIMARY_MODEL=phi4-mini
LLM_VALIDATOR_MODEL=cisco-antares-350m

# Postgres
POSTGRES_DSN=postgresql+psycopg://soc_agent:<password>@localhost:5432/soc_agent

# Antares tokenizer (download with hf download fdtn-ai/antares-350m)
ANTARES_TOKENIZER_PATH=./antares-350m-tokenizer

# Hallucination guard
LLM_SECONDARY_VALIDATOR_MODEL=llama3.2
LLM_SECONDARY_VALIDATION_ENABLED=true
```

Set `TI_ENABLED=false` to skip all outbound threat-intel calls. Set
`LLM_SECONDARY_VALIDATION_ENABLED=false` if a third Ollama model is not feasible
on your hardware.

---

## Docker pull retry

| Variable | Required | Default | Description |
|---|---|---|---|
| `PULL_RETRIES` | No | `5` | How many times `scripts/docker-setup.sh` and `scripts/ollama-entrypoint.sh` retry a failed image or model pull before giving up. Increase on slow or flaky connections. |
| `PULL_RETRY_DELAY` | No | `10` | Seconds before the first retry. Doubles each subsequent attempt (exponential back-off). |
| `AGENT_IMAGE` | No | `ghcr.io/adityadotenv/heimdall-cli/agent:latest` | Agent image reference used by `docker-compose.yml`. Override to pin a specific version tag. |
| `INFERENCE_IMAGE` | No | `ghcr.io/adityadotenv/heimdall-cli/inference:latest` | Inference image reference. Override to pin a specific version tag. |
