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

## Getting Started

Heimdall-CLI supports two setup strategies. Complete installation steps can be found in [docs/install.md](docs/install.md).

### 1. Native Setup (Primary & Required)

Run native setup on your host machine to get started:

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

### 2. Docker Compose (Optional)

Alternatively, spin up optional supporting container infrastructure:

```bash
docker compose up -d
```
