# Heimdall-CLI

### Autonomous Terminal-Based AI Agent for SOC Triage and Forensic Investigation

<p align="center">
  <img src="assets/heimdall_banner.png" alt="Heimdall-CLI Banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/AdityaDotEnv/Heimdall-CLI/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-blue.svg?style=flat-square" alt="Release v1.0.0"></a>
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB.svg?style=flat-square&logo=python&logoColor=white" alt="Python 3.11 | 3.12">
  <img src="https://img.shields.io/badge/Platform-Linux-FCC624.svg?style=flat-square&logo=linux&logoColor=black" alt="Platform Linux">
  <a href="docs/architecture.md"><img src="https://img.shields.io/badge/Architecture-Local--First%20%2F%20Ollama-black.svg?style=flat-square" alt="Local First Architecture"></a>
  <a href="scripts/hx"><img src="https://img.shields.io/badge/Validation-scripts%2Fhx%20(Local)-emerald.svg?style=flat-square" alt="Local Validation Runner"></a>
</p>

---

Heimdall-CLI is an autonomous, local-first Tier-1 Security Operations Center (SOC) analyst CLI agent. It coordinates an end-to-end security investigation pipeline across seven architecture layers: ingesting Wazuh alerts and network telemetry, classifying anomalies with deep neural networks, rendering Explainable AI (XAI) attributions, reasoning through local Ollama LLMs with dual-model hallucination arbitration, and executing automated memory and disk forensics directly from your terminal.

> **Local-First & On-Premises**: All detection models, LLM reasoning (`phi4-mini`), XAI explainers, and forensic tools execute on local hardware. Incident telemetry never leaves your environment.

[Quick Start](#quick-start) • [Architecture](#architecture) • [Key Capabilities](#key-capabilities) • [Evaluation & Evidence](#evaluation--evidence) • [Local Validation](#testing--validation) • [Limitations](#security-privacy--limitations) • [Documentation Index](#documentation-index)

---

## Architecture

The agent coordinates incoming telemetry through a resumable LangGraph state machine backed by persistent SQLite checkpoints. Every detection, triage, and forensic phase produces structured, verifiable evidence.

```mermaid
flowchart TD
    subgraph Ingestion ["1. Data Collection & Ingestion"]
        W[("Wazuh alerts.json<br/>(Continuous Reader)")]
        P[("PCAP / Network Flows<br/>(tshark Extractor)")]
        J[("System Journals<br/>(journalctl / osquery)")]
    end

    subgraph Detection ["2. Threat Detection Layer"]
        CNN["CNN Flow Classifier<br/>(CIC-IDS2017)"]
        LSTM["LSTM Anomaly Detector<br/>(NSL-KDD Sequence Windows)"]
    end

    subgraph XAI ["3. Explainable AI (XAI)"]
        SHAP["SHAP Flow Explainer<br/>(GradientExplainer)"]
        LIME["LIME Sequence Explainer<br/>(Flattened Timesteps)"]
        TERM["Terminal Bar Chart Renderer<br/>(Risk Attributions)"]
    end

    subgraph Reasoning ["4. LLM Reasoning & Arbitration"]
        LLM["Primary Analyst LLM<br/>(Ollama / phi4-mini)"]
        GUARD{"HallucinationGuard<br/>& Grounding Check"}
        ARB["Secondary Arbitrator<br/>(llama3.2 / antares-350m)"]
        STORE[("ConflictStore<br/>(SQLite Audit DB)")]
    end

    subgraph Forensics ["5. Automated Forensics"]
        VOL["Memory Forensics<br/>(Volatility 3 Engine)"]
        DISK["Streaming Disk Forensics<br/>(pytsk3 / libewf)"]
        TIME["ATT&CK Timeline<br/>& Incident Dossier"]
    end

    subgraph Interface ["6. Terminal & Service Interfaces"]
        REPL[["Analyst Interactive REPL<br/>(prompt_toolkit / rich)"]]
        API[["FastAPI Service<br/>(/classify, /healthz, /metrics)"]]
    end

    W --> LSTM
    P --> CNN
    J -.-> LLM

    CNN --> SHAP
    LSTM --> LIME
    SHAP & LIME --> TERM --> LLM

    LLM --> GUARD
    GUARD -- "Disagreement / Hallucinated IOC" --> ARB --> STORE
    GUARD -- "Grounded Malicious Verdict" --> VOL & DISK

    VOL & DISK --> TIME
    TIME --> REPL
    CNN & LSTM --> API
```

### Telemetry & Feature Mapping Scope
- **Wazuh Alerts**: Read via continuous inode and byte-hash tracking (`alerts.json`). Live Wazuh alerts do not carry raw network flow statistics; without synthetic feature mapping, alerts evaluate to `insufficient_data` at the offline ML layer and route directly to LLM contextual triage.
- **Network Captures**: Processed via `tshark` into flow vectors matching CIC-IDS2017 feature structures.
- **State Checkpointing**: Investigation states persist across reboots to `$XDG_STATE_HOME/heimdall/investigations.db` (Linux) or `%LOCALAPPDATA%\heimdall\investigations.db` (Windows).

---

## Key Capabilities

| Layer | Implemented Component | Status | Operational Scope |
|---|---|---|---|
| **Ingestion** | Continuous Wazuh `alerts.json` Reader | **Stable** | Non-blocking ring buffer, rotation tracking, partial line re-read |
| **Ingestion** | Threat Intelligence Enrichment | **Stable** | AbuseIPDB, URLScan.io, AlienVault OTX with SQLite TTL cache |
| **Ingestion** | Live & PCAP Network Capture | **Stable** | `tshark` flow extraction; outputs CIC-IDS2017 structured vectors |
| **Detection** | CNN Flow Classifier | **Benchmark Validated** | 14 attack categories, ROC-AUC 0.9999 on held-out CIC-IDS2017 |
| **Detection** | LSTM Sequence Anomaly Detector | **Benchmark Validated** | Calibrated threshold (0.018), ROC-AUC 0.9503, FPR 0.0624 on KDDTest+ |
| **Detection** | FastAPI Serving API | **Stable** | `/classify`, `/healthz`, and `/metrics` inference daemon |
| **XAI** | SHAP CNN Flow Explainer | **Stable** | GradientExplainer top-N attributions, beeswarm summary export |
| **XAI** | LIME LSTM Sequence Explainer | **Experimental** | Flattened timestep attributions; narrative unvalidated under masking |
| **XAI** | Terminal ANSI Renderer | **Stable** | Color-coded ASCII bar chart with directional risk indicators |
| **Reasoning** | 4-Stage Kersten Triage Agent | **Stable** | Relevance, history, correlation, and IOC extraction via `phi4-mini` |
| **Reasoning** | HallucinationGuard & Arbitration | **Stable** | Dual-model consensus (`llama3.2`/`antares-350m`) on verdict mismatch |
| **Forensics** | Streaming Disk Forensics | **Stable (Linux)** | Read-only chunked E01/DD traversal via `pytsk3` and `libewf` |
| **Forensics** | Volatility 3 Memory Forensics | **Stable** | `pslist`, `netscan`, `malfind`, and ATT&CK timeline reconstruction |
| **Interface** | Conversational Analyst REPL | **Stable** | Natural-language query interface with bounded context and grounding |
| **Evidence** | `scripts/hx` Validation Suite | **Stable** | Reproducible evaluation runner, provenance generator, and CI gates |

---

## Terminal Interface Preview

When launched via `./Heimdall-CLI.sh`, Heimdall bootstraps local services, verifies model checkpoints, and launches an interactive analyst console:

```text
  [✓] Python environment (3.12.3)
  [✓] Python dependencies
  [✓] Configuration (.env)
  [✓] LSTM model weights (models/lstm/lstm_threat_model_retrained.keras)
  [✓] CNN model weights (models/cnn/cnn_cicids.pt)
  [✓] LLM runtime (Ollama reachable)
  [✓] SOC analyst model (phi4-mini)
  [✓] Natural-language SOC analyst
  [✓] Wazuh alert ingestion (alerts.json)

HEIMDALL-CLI READY

heimdall> explain alert alert-10492

╭─ Feature attributions — alert alert-10492 ────────────────────────────────╮
│ Alert flagged as anomalous: destination bytes and connection count        │
│ strongly elevated risk; service rate within normal parameters.            │
│                                                                           │
│   ↑ dst_bytes                       ############################## +0.842 │
│   ↑ count                           ######################         +0.623 │
│   ↓ same_srv_rate                   ###########                    -0.318 │
╰───────────────────────────────────────────────────────────────────────────╯

heimdall> what is your triage verdict on this host?
Verdict: ESCALATE (Confidence: 0.92)
Kersten Stage 4: Extracted IOC 198.51.100.24 confirmed in alert payload.
Recommendation: Initiating memory acquisition and Volatility3 netscan.
```

---

## Quick Start

### Prerequisites
- **Linux (Ubuntu 22.04+ / Debian 12+)**.
- **Python 3.11** or **Python 3.12**.
- **Ollama** installed and running (`ollama serve`).
- **Git LFS** (required to pull model checkpoints).
- **Optional**: `libewf-dev` and `libtsk-dev` (for raw disk forensics on Linux).

### 1. Clone & Fetch Model Checkpoints
```bash
git clone https://github.com/AdityaDotEnv/Heimdall-CLI.git
cd Heimdall-CLI
git lfs install && git lfs pull
```

### 2. Launch the Agent
Heimdall includes a unified launcher that automatically prepares virtual environments, installs requirements, checks Ollama models, and starts the analyst REPL:

```bash
# Standard interactive launch
./Heimdall-CLI.sh

# Run health checks without starting interactive REPL
./Heimdall-CLI.sh --check

# Run offline (refuses external threat-intel lookups)
./Heimdall-CLI.sh --offline
```

> **Windows 11 Setup**: The Wazuh manager runs inside WSL2, while Ollama and PostgreSQL run natively. Refer to [docs/install.md](docs/install.md) for the native Windows service configuration.

---

## Command Surfaces: Runtime vs. Validation

Heimdall-CLI cleanly separates runtime operations from testing and evidence generation:

| Tool | Role | Intended Usage |
|---|---|---|
| **`./Heimdall-CLI.sh`** | **Operational Runtime Launcher** | Production analyst startup, environment bootstrap, Ollama service management, background ingestion, and REPL console. |
| **`./scripts/hx`** | **Evaluation & Validation CLI** | Portable unit testing, ML model evaluations, provenance manifest generation, and local release gating. |

---

## Technical Stack

```
Heimdall-CLI/
├── Orchestration & Core    LangGraph • SQLite Checkpointer • Pydantic v2 • pydantic-settings
├── Deep Learning Models    PyTorch (CNN) • TensorFlow/Keras (LSTM) • scikit-learn
├── Explainable AI (XAI)    SHAP (GradientExplainer) • LIME (LimeTabular) • Rich ANSI Render
├── LLM Reasoning & Triage  Ollama (phi4-mini, llama3.2, antares-350m) • httpx
├── Digital Forensics       Volatility 3 • pytsk3 • libewf-python • libtsk
├── Ingestion & Network     Wazuh alerts.json reader • tshark • python-dotenv
└── Local Verification      scripts/hx • pytest • jsonschema • SHA-256 Provenance Manifests
```

---

## Evaluation & Evidence

Every quantitative claim in Heimdall-CLI is linked to an authoritative artifact recorded in `results/` and registered in `configs/doc_claim_registry.yaml`.

| Component | Dataset & Split | Metric | Value | Evidence Tier | Authoritative Artifact |
|---|---|---|---|---|---|
| **LSTM Anomaly Detector** | NSL-KDD `KDDTest+`<br/>(22,525 held-out windows) | ROC-AUC<br/>PR-AUC<br/>FPR | **0.9503**<br/>**0.9547**<br/>**0.0624** (6.24% $\le 9.5\%$) | `benchmark` | [`results/lstm/retrained_authoritative_result.json`](results/lstm/retrained_authoritative_result.json) |
| **CNN Flow Classifier** | CIC-IDS2017<br/>(424,182 held-out flows) | ROC-AUC<br/>PR-AUC<br/>FPR | **0.9999**<br/>**0.9996**<br/>**0.0574** (5.74% $\le 9.5\%$) | `benchmark` | [`results/cnn/authoritative_result.json`](results/cnn/authoritative_result.json) |
| **XAI SHAP Attribution** | Shipped CIC-IDS2017 Fixtures | Top-10 Jaccard<br/>Faithfulness | **0.35** stability<br/>Faithful under masking | `synthetic` | [`results/xai_eval.json`](results/xai_eval.json) |
| **XAI LIME Attribution** | Shipped NSL-KDD Windows | Narrative Consistency | **Unvalidated** under realistic masking | `synthetic` | [`docs/xai_evaluation.md`](docs/xai_evaluation.md) |
| **Triage Production Quality** | Synthetic Incident Labels | SOC Decision Accuracy | **Unvalidated** on live telemetry | `synthetic` | [`results/system_authoritative_report.json`](results/system_authoritative_report.json) |
| **Alert Reduction vs. Rule Baseline** | Generated APT stream<br/>(3 seeds) | Cases presented to analyst | **45.7 → 7.3**<br/>(**−83.8%**) | `synthetic` | [`results/comparison.json`](results/comparison.json) |
| **Detection Latency vs. Rule Baseline** | Generated streams<br/>(3 seeds) | MTTD speedup | **12.0×** (APT)<br/>**0.72×** (phishing — *slower*) | `synthetic` | [`results/comparison.json`](results/comparison.json) |
| **Analyst Effort vs. Rule Baseline** | Generated streams<br/>(3 seeds) | Manual steps per incident | **−39.3%** (APT)<br/>**+38.8%** (ransomware — *worse*) | `synthetic` | [`results/comparison.json`](results/comparison.json) |
| **Response-Time Improvement** | Generated streams<br/>(3 seeds) | MTTR speedup | **Unsupported** — 1.00× on every stream; the auto-approval path never ran | `synthetic` | [`results/comparison.md`](results/comparison.md) |
| **Adversarial Robustness** | 25 adversarial & degraded-data cases | Cases passed | **23 passed, 0 failed**<br/>2 live-model cases **not run** | `synthetic` | [`results/robustness.json`](results/robustness.json) |

### Important Claim Boundaries & Known Limitations
1. **Benchmark vs. Deployment Scope**: Offline test set accuracy on NSL-KDD and CIC-IDS2017 does not establish temporal generalization onto live production networks.
2. **Telemetry Schema Gaps**: Real-world Wazuh events do not natively provide all 41 NSL-KDD or 78 CIC-IDS2017 flow attributes. The pipeline safely degrades unmapped alerts to `insufficient_data` rather than fabricating predictions.
3. **LIME Narrative Caution**: LIME explanations for LSTM sequence windows are experimental and should not be relied upon for mission-critical attribution without independent verification.
4. **Analyst Workload Savings**: Durations and false-positive reduction estimates are assumption-driven simulations and not human-observed production measurements. The analyst-hours figures in [`docs/challenge/business-value.md`](docs/challenge/business-value.md) rest on one stated assumption — 240 s to review an incident — and the attack-free control stream shows Heimdall *adding* 0.51 h where the baseline adds none.
5. **Comparison Scope**: The baseline comparison is **not a uniform win**. Alert reduction holds on every stream containing an attack; detection is slower on the phishing stream, analyst effort is higher on ransomware, and MTTR is at parity because every simulated attacker address falls in a TEST-NET range that `ip_risk_tier` reads as internal, so the risk-tiered auto-approval path never ran.
6. **Triage Source in Evaluations**: The Heimdall arm's detection-quality figures come from a CI-safe triage stand-in with configured error rates, not the LLM reasoning path, and are labelled `provisional` in the source reports. Alert reduction, correlation and effort structure do not depend on the triage source and are real.

Every headline number in the challenge notes is registered in
[`configs/doc_claim_registry.yaml`](configs/doc_claim_registry.yaml) and checked
against its artifact by `tests/evaluation/test_challenge_claims.py`, which — unlike
the general gate — **fails rather than skips** when an artifact is missing. The
unfavourable results are registered alongside the favourable ones, so a regression
cannot be dropped from the notes while the suite stays green.

See the complete [Claim-Evidence Matrix](docs/claim_evidence_matrix.md) and [Release Validation Report](docs/release_validation_report.md).

---

## Project Status — Challenge Milestone

The challenge proof-of-concept work (TG#1–TG#9) is complete. What each piece
delivers, and where to read the evidence:

| # | Deliverable | Where |
|---|---|---|
| TG#1 | Response action module with simulated containment | [`docs/response.md`](docs/response.md) |
| TG#2 | Human-in-the-loop approval gate and tamper-evident decision log | [`docs/approval_audit.md`](docs/approval_audit.md) |
| TG#3 | Phishing-led credential compromise scenario | `scripts/enterprise_event_generator/scenarios.py` |
| TG#4 | Rule baseline and MTTD/MTTR/false-positive harness | [`docs/baseline.md`](docs/baseline.md) · [`results/comparison.md`](results/comparison.md) |
| TG#5 | MITRE ATT&CK mapping for detections and incidents | `src/mitre/` |
| TG#6 | SIEM/SOAR/EDR integration adapters | [`docs/integrations.md`](docs/integrations.md) |
| TG#7 | Adversarial robustness and degraded-data suite | [`results/robustness.md`](results/robustness.md) |
| TG#8 | End-to-end demo, alert to containment | [`docs/demo_script.md`](docs/demo_script.md) |
| TG#9 | Architecture, governance and business-value notes | [`docs/challenge/`](docs/challenge/) |

**Not delivered, and not claimed:** no screen recording of the demo is committed
(the demo saves a replayable transcript instead); the Wazuh active-response
backend has never been run against a live manager; the two live-model
prompt-injection cases have not been executed; and token volume per investigation
is unmeasured, so no cost-per-investigation figure exists. The full list is in
[`docs/architecture.md`](docs/architecture.md) under "Not built, and not claimed".

---

## Testing & Validation

Heimdall-CLI enforces local verification via `scripts/hx`. Testing does not require remote CI minutes or Docker daemon privileges:

```bash
# 1. Portable unit & consistency tests (fixtures only, no GPU/downloads needed)
./scripts/hx test-unit

# 2. Integration tests (requires checkpoints and system dependencies)
./scripts/hx test-integration

# 3. Model & triage evaluation benchmarks
./scripts/hx eval-lstm
./scripts/hx eval-cnn
./scripts/hx eval-triage
./scripts/hx eval-xai

# 4. End-to-end investigation scenario execution
./scripts/hx e2e

# 5. Full release validation roll-up and consistency gates
./scripts/hx release-check

# 6. Generate clean-environment reproducibility report
./scripts/hx clean-env-report
```

---

## Security, Privacy & Limitations

- **Local Execution**: Inference runs through local Ollama instances (`phi4-mini`). Prompts and alert payloads remain inside host memory.
- **Log Redaction**: Outbound logging passes through `src/security/log_redaction.py`, masking AWS credentials, private keys, bearer tokens, and internal network indicators.
- **Opt-in Threat Intelligence**: External threat-intelligence queries (AbuseIPDB, AlienVault OTX, URLScan) require explicit API keys in `.env` and can be completely disabled with `--offline`.
- **Hallucination Protection**: Primary triage verdicts are grounded against the input payload. Extracted indicators that do not appear in the source telemetry are rejected as hallucinated IOCs.
- **Investigation Assistant**: Heimdall-CLI is designed to automate Tier-1 evidence collection and triage. It is not an autonomous replacement for human analysts in incident response.

---

## Documentation Index

| Topic | Document | Description |
|---|---|---|
| **Getting Started** | [`docs/install.md`](docs/install.md) | Full installation guide for Linux, macOS, and Windows 11 (WSL2) |
| **Architecture** | [`docs/architecture.md`](docs/architecture.md) | 7-layer architecture, data contracts, and component responsibilities |
| **Design Decisions** | [`DESIGN.md`](DESIGN.md) | Foundational design principles, hardware targets, and trade-offs |
| **System Operations** | [`docs/application.md`](docs/application.md) | CLI commands, interactive REPL syntax, and session management |
| **Telemetry Schemas** | [`docs/input_schemas.md`](docs/input_schemas.md) | Input specifications and feature mapping matrices across telemetry sources |
| **LSTM Evaluation** | [`docs/lstm_evaluation.md`](docs/lstm_evaluation.md) | Held-out evaluation, calibration methodology, and threshold derivation |
| **CNN Evaluation** | [`docs/cnn_evaluation.md`](docs/cnn_evaluation.md) | Multi-class network flow classification benchmarks and confusion matrices |
| **XAI Methodology** | [`docs/xai_evaluation.md`](docs/xai_evaluation.md) | Faithfulness and stability analysis for SHAP and LIME explainers |
| **Triage Evaluation** | [`docs/triage_evaluation.md`](docs/triage_evaluation.md) | Kersten 4-stage evaluation framework and hallucination guard benchmarks |
| **Release Evidence** | [`docs/claim_evidence_matrix.md`](docs/claim_evidence_matrix.md) | Full mapping of quantitative claims to authoritative result artifacts |
| **Release Checklist** | [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) | Pre-release verification criteria and gating checklist |
| **Contributing** | [`CONTRIBUTING.md`](CONTRIBUTING.md) | Conventional commit standards, branch conventions, and PR guidelines |

---

## Contributing & License

Contributions are welcome. Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) for commit standards, branch naming conventions, and review guidelines before opening a pull request.

Heimdall-CLI is developed for open, reproducible security research. All dependencies, pre-trained weights, and evaluation artifacts are provided in compliance with their respective upstream licenses.
