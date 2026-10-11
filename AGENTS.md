# Contributor Guidance for Heimdall-CLI

This document provides technical instructions and operational guidelines for AI coding agents and human contributors working on the Heimdall-CLI codebase.

---

## 1. Repository Overview

Heimdall-CLI is an autonomous Tier-1 Security Operations Center (SOC) analyst CLI agent. It coordinates an end-to-end security investigation pipeline across seven architecture layers:
1. **Data Collection & Ingestion**: File-based Wazuh alert reading, network packet capture, system logs, and threat intelligence enrichment.
2. **Threat Detection**: Deep learning models for sequence anomaly detection (LSTM) and network flow classification (CNN).
3. **Explainable AI (XAI)**: Model explainability via LIME (tabular LSTM sequence windows) and SHAP (CNN flow features).
4. **LLM Reasoning & Triage**: Structured 4-stage triage reasoning via local Ollama models (`phi4-mini`), specialized vulnerability localization (`antares-350m`), and automated hallucination guards with dual-model arbitration.
5. **Forensic Investigation**: Memory analysis (Volatility 3) and streaming disk forensics (`pytsk3`, `pyewf`).
6. **Orchestration**: Resumable LangGraph state machine with persistent SQLite checkpointing.
7. **Natural Language Interface**: Analyst terminal REPL built on `prompt_toolkit` and `rich`.

### Directory Structure

```
Heimdall-CLI/
├── src/                        # Core application modules
│   ├── api/                    # FastAPI inference service (/classify, /healthz, /metrics)
│   ├── cli/                    # Terminal REPL, session, and intent routing
│   ├── config/                 # Pydantic settings and environment management
│   ├── detection/              # LSTM and CNN threat detectors
│   ├── forensics/              # Memory (Volatility3) and disk forensic clients
│   ├── ingestion/              # Background alert ingestion pipeline and queues
│   ├── models/                 # Pydantic data schemas (Alert, Flow, Triage, Conflict)
│   ├── network/                # tshark packet capture and flow extraction
│   ├── orchestration/          # LangGraph state machine, nodes, and agent roles
│   ├── reasoning/              # AlertTriager, LLMClient, AntaresClient, HallucinationGuard
│   ├── security/               # Network egress policies and log PII redaction
│   ├── soc_agent/              # Natural language SOC analyst agent and tools
│   ├── threat_intel/           # AbuseIPDB, URLScan, AlienVault OTX clients and cache
│   ├── wazuh/                  # File-based Wazuh alert reader and storage
│   └── xai/                    # LIME and SHAP explainers and terminal renderers
├── agent/                      # Integrated CLI application entrypoint (__main__.py)
├── collectors/                 # Standalone host log collectors (journalctl, osquery)
├── configs/                    # Sample collector and model configurations
├── docs/                       # Architecture, installation, and subsystem manuals
├── fixtures/                   # Synthetic test fixtures and sample capture files
├── models/                     # Trained ML weights (models/lstm/, models/cnn/)
├── scripts/                    # Utilities for datasets, benchmarks, demos, and services
├── tests/                      # Pytest test suite mirroring src/
├── requirements.txt            # Complete project dependencies
├── requirements-agent.txt      # Lightweight agent/REPL dependencies (excludes heavy ML/forensics)
├── requirements-ci.txt         # Linux CI test dependencies (portable testing)
└── pytest.ini                  # Pytest configuration and custom test markers
```

---

## 2. Environment Setup & Python Requirements

- **Python Version**: Python 3.11 is the authoritative target runtime used in CI and deployment. Portable modules and test suites also support Python 3.12–3.14.
- **Virtual Environment**:
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate       # Linux/macOS
  # or: .venv\Scripts\Activate.ps1  # Windows PowerShell
  ```

---

## 3. Dependency Management & Installation

Dependencies are segmented to handle heavy machine learning frameworks, native C-extensions, and runtime platforms:

- **Complete Local Installation**:
  ```bash
  pip install --upgrade pip
  pip install -r requirements.txt
  ```
- **Lightweight Terminal Agent**:
  ```bash
  pip install -r requirements-agent.txt
  ```
- **CI Dependency Set**:
  ```bash
  pip install -r requirements-ci.txt
  ```

### Optional Native Dependencies & External Services
- **Disk Forensics (`pyewf`, `pytsk3`)**: Requires native system libraries (`libewf-dev`, `libtsk-dev`). On Linux, install with `sudo apt-get install -y libewf-dev libtsk-dev` before `pip install libewf-python pytsk3`. On Windows, these native C-extensions are not supported; forensic tests are cleanly skipped.
- **Memory Forensics**: Requires Volatility 3 executable (`vol`) accessible on system `PATH`.
- **Packet Capture**: Requires Wireshark/tshark installed with appropriate packet capture capabilities (`dumpcap`).
- **Local LLM Runtime**: Requires Ollama running locally or reachable via `OLLAMA_HOST`. Required model tags: `phi4-mini` (triage reasoning) and configured validator model.
- **Database Backend**: PostgreSQL is supported via `POSTGRES_DSN`. When omitted, storage layers (`AlertStore`, `ConflictStore`) fall back to local SQLite databases.

---

## 4. Testing Conventions & CI Workflow

### Running Tests Locally

- **Test Collection Verification**:
  ```bash
  python -m pytest --collect-only -q
  ```
- **Portable Unit & Integration Suite**:
  ```bash
  pytest -q --ignore=tests/forensics/test_disk.py --ignore=tests/forensics/test_disk_integration.py --ignore=tests/forensics/test_memlabs_integration.py
  ```
- **Checkpoint Persistence Verification**:
  ```bash
  pytest tests/orchestration/test_checkpoint_path.py -v
  ```

### Test Markers and Guards
- **Platform Separation**: Linux-only tests (invoking bash, Unix paths, container sandboxes) are marked with `pytestmark = pytest.mark.skipif(platform.system() != "Linux", ...)` or the `linux_only` marker.
- **Optional Packages**: Native or optional dependencies must be guarded using `pytest.importorskip("package_name")` so that environments lacking optional libraries pass collection without errors.
- **Never mask real failures**: Do not place `importorskip` on core dependencies (such as `numpy`, `pydantic`, `langgraph`) that are expected to be installed.

### CI Workflow
The CI workflow (`.github/workflows/ci.yml`) executes two distinct jobs on Ubuntu runners:
1. **`test`**: Installs `requirements-ci.txt`, validates test collection, executes all portable unit tests, and verifies LangGraph SQLite checkpoint persistence.
2. **`forensics`**: Installs system packages `libewf-dev` and `libtsk-dev`, installs native forensic Python wheels (`libewf-python`, `pytsk3`), and runs disk forensic integration tests.

*Note*: Linux CI verification runs remotely in GitHub Actions upon push.

---

## 5. Configuration & State Management

### Configuration Management
- Configuration is centralized in `src/config/settings.py` via Pydantic `BaseSettings`.
- Keys are loaded from `.env` or system environment variables.
- Main settings include:
  - `WAZUH_ALERTS_JSON_PATH`: Path to Wazuh manager `alerts.json`.
  - `POSTGRES_DSN`: PostgreSQL connection string (falls back to SQLite).
  - `OLLAMA_HOST`: URL of local or remote Ollama server.
  - `PRIMARY_LLM_MODEL`: Primary triage model (default: `phi4-mini`).
  - `LLM_SECONDARY_VALIDATOR_MODEL`: Arbitration model for hallucination conflicts (default: `phi4-mini` or `llama3.2`).
  - `CHECKPOINT_DB_PATH`: Persistent SQLite checkpointer database location.

### Persistent Checkpoint Storage
- LangGraph investigation graphs use SQLite checkpoint persistence (`sqlite_checkpointer` in `src/orchestration/graph.py`).
- The default database path is determined by `default_checkpoint_path()`:
  - **Linux**: `$XDG_STATE_HOME/heimdall/investigations.db` (or `~/.local/state/heimdall/investigations.db`).
  - **Windows**: `%LOCALAPPDATA%\heimdall\investigations.db`.
  - **Override**: Explicitly set via `CHECKPOINT_DB_PATH`.
- Checkpoint paths must never default to volatile `/tmp` directories so investigations survive system restarts.

---

## 6. Model Artifacts, Datasets & Evidence Handling

### Machine Learning Models
- `models/lstm/lstm_threat_model.keras` is tracked via Git LFS.
- CNN model architectures and notebooks live in `src/detection/` and `docs/notebooks/`.
- Training/evaluation scripts live in `scripts/`.

### Dataset Hygiene
- Raw and processed datasets (`data/raw/`, `data/processed/`, `*.csv`, `*.pcap`, `*.parquet`) are strictly gitignored.
- Only lightweight synthetic test fixtures in `fixtures/` may be committed.

### Security, Evidence & Privacy Precautions
- **Evidence Integrity**: Forensic disk images are accessed in read-only mode via streaming iterators to prevent altering evidence or exhausting host RAM. Evidence sidecars compute SHA-256 hashes for chain-of-custody.
- **Log Privacy**: Outbound logging must pass through `src/security/log_redaction.py` to prevent leaking PII, credentials, or internal IPs.
- **Network Egress**: Outbound connections from tools and triage clients are governed by allowlists in `src/security/network_guard.py` and `src/security/network_policy.py`.
- **Hallucination Protection**: LLM outputs must be validated against `HallucinationGuard` (`src/reasoning/hallucination_guard.py`) to prevent acting on fabricated indicators of compromise (IOCs).

---

## 7. Documentation Synchronization

Documentation must reflect actual, verified implementation:
- `README.md`: High-level entrypoint, quickstart commands, and accurate project status.
- `DESIGN.md`: Foundational architecture decisions, constraints, and hardware trade-offs.
- `docs/architecture.md`: Detailed module layouts, data flow diagrams, and layer specifications.
- `docs/install.md`, `docs/configuration.md`, `docs/user_manual.md`: Operational guides.

When adding features or refactoring modules, update the corresponding documentation files immediately. Avoid claiming features are complete unless verified by executable tests.
