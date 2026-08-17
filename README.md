# Heimdall-CLI

## Autonomous Terminal-Based AI Agent for SOC Triage and Forensic Investigation

> A locally-deployed AI agent that replicates and augments the decision-making of a Tier 1 SOC analyst — from alert ingestion to root cause analysis — entirely within your terminal.

---

## What this project is

Modern Security Operations Centers are drowning. Analysts face thousands of alerts daily, over 90% of which are false positives. The few that matter get buried. Junior analysts burn out. Investigations that should take minutes stretch into hours.

This project builds an autonomous agent that sits inside a terminal and does what a Tier 1 analyst does — triages incoming alerts, explains its reasoning, and when something looks serious, kicks off a full forensic investigation automatically. Everything runs on your own hardware. No data leaves your network.

---

## What it is not

This is not a SIEM replacement. It does not collect logs itself or replace Wazuh. It is not a cloud service, and it does not rely on any third-party AI APIs. It is also not a GUI application — the terminal is the interface by design, keeping it lightweight and accessible on the hardware available to most security teams.

---

## How it thinks

The agent works in layers, each with a specific responsibility:

**Collection** — alerts and logs flow in from Wazuh, system journals, and network traffic. Indicators of compromise are enriched against public threat intelligence feeds.

**Detection** — a CNN model classifies network traffic patterns while an LSTM model watches for anomalies across sequences of events over time. Both are trained on publicly available labelled datasets.

**Explanation** — every detection decision comes with a justification. The agent uses SHAP and LIME to identify which specific features pushed a prediction toward malicious or benign, and renders these as readable explanations rather than just a score.

**Reasoning** — a locally running large language model reads the detection output, the explanation, and recent related alerts, then reasons through the Kersten four-stage triage process: relevance, history, log correlation, and IOC extraction. It produces a verdict, a confidence level, and recommended next steps.

**Forensics** — when the reasoning layer flags something serious, the agent automatically runs memory and disk forensics using Volatility3 and Autopsy, reconstructs an attack timeline, and generates a report.

**Interface** — everything is accessible through a conversational terminal interface. You can ask questions in plain English: "what triggered this alert?", "show me the last five high-severity events", "run a full investigation on this host".

---

## Why local deployment matters

Sending raw security alerts and internal log data to a third-party API is a significant privacy and compliance risk. This agent runs entirely on-premises — the LLM, the detection models, and the forensic tools all execute locally. Your incident data never touches an external server, except for optional outbound queries to public threat intelligence feeds, which can be disabled.

---

## Who this is for

The immediate user is a Tier 1 SOC analyst who spends most of their shift doing repetitive triage on alerts that turn out to be nothing. The agent is designed to handle that 70–80% so the analyst can focus on the investigations that actually matter.

It is also designed as a learning tool — the explanations and reasoning traces help junior analysts understand why something was flagged, building their intuition over time rather than replacing it.

---

## A note on the Wazuh integration

Heimdall-CLI deliberately runs Wazuh's manager without its indexer/dashboard stack, since the indexer alone typically needs more RAM than this project's target hardware has in total. Instead of querying alerts through a REST API, the agent reads Wazuh's `alerts.json` output directly — the manager writes every alert there regardless of whether an indexer is attached. This keeps the footprint small without losing any alert fidelity.

`AlertFileReader` tracks file rotation by inode **and** a hash of the file's leading bytes, not inode alone — on some filesystems (tmpfs in particular) a deleted file's inode number can be reused immediately by its replacement, which a naive inode-only check would miss. It also only advances its read offset past complete, newline-terminated lines, so a log line caught mid-write is safely re-read on the next poll instead of being silently skipped.

---

## Getting Started

Heimdall-CLI supports two setup strategies. Complete installation steps can be found in [docs/install.md](docs/install.md).

### 1. Native Setup (Primary & Required)

Wazuh's manager is Linux-only. On Linux/macOS everything below runs directly on your host. **On Windows, the Wazuh manager runs inside WSL2** while Ollama and PostgreSQL run natively on Windows — see [docs/install.md](docs/install.md) for the full per-service breakdown and why it's split this way.

**Linux / macOS:**

```bash
# Clone the repository
git clone https://github.com/AdityaDotEnv/Heimdall-CLI.git
cd Heimdall-CLI

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Setup environment configuration
cp .env.example .env

# Verify host workspace configuration
python scripts/check_env.py

# Spin up native services and start the agent
bash scripts/start_services.sh
```

**Windows 11:** after completing the one-time setup in [docs/install.md §1a](docs/install.md#1a-native-setup-windows-11) (WSL2 + Wazuh manager, PostgreSQL, Ollama, `.env`), every subsequent session is a single command:

```powershell
.\scripts\start_services.ps1
```

This starts the WSL2 Wazuh manager, refreshes the cross-boundary alert-file permissions, starts PostgreSQL and Ollama if needed, validates the environment, ingests any pending alerts, and launches the agent. Run `.\scripts\start_services.ps1 -SkipOllama` if `OLLAMA_HOST` points at a teammate's machine instead of localhost.

### 2. Docker Compose (Optional)

Alternatively, spin up optional supporting container infrastructure:

```bash
docker compose up -d
```

---

## Project status

**Milestone 1 — Data Collection Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| Wazuh alert ingestion | `src/wazuh` | ✅ |
| System log collection (journalctl, osquery) | `collectors/` | ✅ |
| Threat intelligence enrichment (AbuseIPDB, URLScan.io, OTX) | `src/threat_intel` | ✅ |
| Network traffic capture (tshark → CICIDS2017-shaped flows) | `src/network` | ✅ |

Full test suite is clean: `pytest -q` → all green, no known failures.
(`tests/test_wazuh_client.py` tested a REST-based `get_alerts()` method
from before the project switched to file-based alert ingestion — see the
note above — and was removed rather than resurrecting that approach.)

Milestone 2 (CNN/LSTM detection, XAI, LLM reasoning, orchestration, terminal
NLI) is in progress.

| Layer | Module | Status |
|---|---|---|
| LSTM sequence anomaly detection | `src/detection` | ✅ Trained on NSL-KDD; FPR 6.57% (PASS) |

### Running the collection layer manually

Each collector/enrichment module has a standalone CLI for manual testing,
independent of the full agent:

```bash
# Wazuh + system log collectors
python scripts/run_log_collectors.py

# Threat intel lookup against a single indicator (needs real API keys in .env)
python scripts/ti_lookup.py --ip 1.1.1.1

# Network capture — live or from a pcap file
python scripts/run_network_capture.py --interface lo --duration 30
python scripts/run_network_capture.py --pcap fixtures/sample.pcap
```