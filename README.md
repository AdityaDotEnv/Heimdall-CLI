# Heimdall-CLI

## Autonomous Terminal-Based AI Agent for SOC Triage and Forensic Investigation

> A locally-deployed AI agent that replicates and augments the decision-making of a Tier 1 SOC analyst — from alert ingestion to root cause analysis — entirely within your terminal.

---

## What this project is

Modern Security Operations Centers are drowning in alert volume. Exact false-positive rates and analyst-time savings depend on environment and workflow; Heimdall does not claim measured values for those outcomes. See release validation report for current evidence and limits.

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

**Forensics** — when the reasoning layer flags something serious, the agent automatically runs memory and disk forensics using Volatility3, pytsk3, and libewf, reconstructs an attack timeline, and generates a report.

**Interface** — everything is accessible through a conversational terminal interface. You can ask questions in plain English: "what triggered this alert?", "show me the last five high-severity events", "run a full investigation on this host".

---

## Why local deployment matters

Sending raw security alerts and internal log data to a third-party API is a significant privacy and compliance risk. This agent runs entirely on-premises — the LLM, the detection models, and the forensic tools all execute locally. Your incident data never touches an external server, except for optional outbound queries to public threat intelligence feeds, which can be disabled.

---

## Who this is for

The immediate user is a Tier 1 SOC analyst who spends much of their shift doing repetitive triage. Heimdall is designed to assist this work; measured workload reduction is not yet available. See the [authoritative validation report](results/system_authoritative_report.json).

It is also designed as a learning tool — the explanations and reasoning traces help junior analysts understand why something was flagged, building their intuition over time rather than replacing it.

---

## A note on the Wazuh integration

Heimdall-CLI deliberately runs Wazuh's manager without its indexer/dashboard stack, since the indexer alone typically needs more RAM than this project's target hardware has in total. Instead of querying alerts through a REST API, the agent reads Wazuh's `alerts.json` output directly — the manager writes every alert there regardless of whether an indexer is attached. This keeps the footprint small without losing any alert fidelity.

`AlertFileReader` tracks file rotation by inode **and** a hash of the file's leading bytes, not inode alone — on some filesystems (tmpfs in particular) a deleted file's inode number can be reused immediately by its replacement, which a naive inode-only check would miss. It also only advances its read offset past complete, newline-terminated lines, so a log line caught mid-write is safely re-read on the next poll instead of being silently skipped.

---

## Getting Started

### Quick start (Linux)

```bash
git clone https://github.com/AdityaDotEnv/Heimdall-CLI.git
cd Heimdall-CLI
git lfs install && git lfs pull     # model weights
./Heimdall-CLI.sh
```

That is the whole installation. The launcher creates the Python environment,
installs dependencies, starts the LLM runtime, pulls `phi4-mini`, checks the
ML weights and Wazuh, and drops you at a SOC analyst prompt:

```text
  [✓] Python environment (3.11.9)
  [✓] Python dependencies
  [✓] Configuration
  [✓] LSTM model weights
  [✓] CNN model weights
  [✓] LLM runtime
  [✓] SOC analyst model (phi4-mini)
  [✓] Natural-language SOC analyst
  [✓] Wazuh alert ingestion

HEIMDALL-CLI READY

heimdall> what happened with the latest high severity alert?
```

First launch downloads dependencies and the model; later launches are fast.
`./Heimdall-CLI.sh --check` validates the installation without starting
anything, and `--offline` refuses to touch the network. Full details, the
tool list and the release checklist are in
[`docs/application.md`](docs/application.md).

You can talk to Heimdall in plain English or use explicit commands
(`help`, `status`, `investigate <id>`, `ingest <file>`, `quit`) — anything
that is not a command is routed to the SOC analyst, which answers only from
real Heimdall data and will say when something is not stored rather than
inventing it.

### Disk image forensics

Install native forensic dependencies with `./setup_env.sh`, then analyze an
E01, raw, DD, or IMG image without loading it into memory:

```bash
python -m disk_forensics analyze evidence.E01 --output result.json
```

Use `--recover-content` only when recovered deleted-file content is required;
it streams each file to `evidence.E01.recovered/`. Filesystem traversal uses
1 MiB chunks. Evidence lists cap at 500,000 records by default; surplus rows
go to an adjacent `.forensics.jsonl` sidecar. Tune the cap and materialisation
guard with `--entry-cap` and `--max-memory-mb`.

### Manual setup

The steps below are the manual equivalent of what `./Heimdall-CLI.sh` does for you. Use them when you want control over individual services. Complete installation steps are in [docs/install.md](docs/install.md).

### 1. Native Setup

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

### 2. Dependency Tiers & Execution

Heimdall-CLI dependencies are structured into distinct sets to handle ML frameworks, optional forensic extensions, and platform constraints:

- **Complete Installation (`requirements.txt`)**: Installs core orchestration, local storage, terminal interface, ML detection (TensorFlow/PyTorch/scikit-learn), explainable AI (SHAP/LIME), and dataset tooling.
- **Lightweight Terminal Agent (`requirements-agent.txt`)**: Installs the orchestration engine, terminal REPL (`prompt_toolkit`, `rich`), HTTP client (`httpx`), and storage drivers, omitting heavy ML runtimes when using a remote inference API.
- **CI Dependency Manifest (`requirements-ci.txt`)**: Curated dependency list used in automated GitHub Actions testing on Ubuntu runners without requiring native C-extensions or pre-compiled GPU libraries.
- **Native Forensic Dependencies**: Disk image analysis requires native system packages (`libewf-dev`, `libtsk-dev`) before installing Python bindings (`libewf-python`, `pytsk3`). These libraries are native to Linux and are not supported on Windows.
- **External Services**:
  - **Wazuh Manager**: Ingests alerts directly from `alerts.json` (no OpenSearch/Indexer required).
  - **PostgreSQL**: Optional persistent database for `AlertStore` and `ConflictStore` via `POSTGRES_DSN` (falls back to local SQLite when omitted).
  - **Ollama**: Local LLM server hosting `phi4-mini` and secondary validator models.

### 3. Investigation State & Checkpoint Persistence

LangGraph workflows maintain resumable state across restarts using an embedded SQLite checkpointer (`src/orchestration/graph.py`):
- **Default Path**: Stored in a durable user state directory:
  - Linux: `$XDG_STATE_HOME/heimdall/checkpoints.db` (or `~/.local/state/heimdall/checkpoints.db`)
  - Windows: `%LOCALAPPDATA%\heimdall\checkpoints.db`
- **Override**: Configure `CHECKPOINT_DB_PATH` in `.env` or system environment. Volatile `/tmp` paths are avoided by default to guarantee state survival across reboots.

### 4. Verification & Testing

- **Verify Test Collection**:
  ```bash
  python -m pytest --collect-only -q
  ```
- **Run Portable Test Suite**:
  ```bash
  pytest -q --ignore=tests/forensics/test_disk.py --ignore=tests/forensics/test_disk_integration.py --ignore=tests/forensics/test_memlabs_integration.py
  ```
- **Verify Checkpoint Persistence**:
  ```bash
  pytest tests/orchestration/test_checkpoint_path.py -v
  ```
*(Note: Linux CI executes a two-job workflow in `.github/workflows/ci.yml` separating portable unit tests from native forensic C-extension tests; Linux CI verification runs remotely on push).*

---

## Project status

**Milestone 1 — Data Collection Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| Wazuh alert ingestion | `src/wazuh` | ✅ |
| System log collection (journalctl, osquery) | `collectors/` | ✅ |
| Threat intelligence enrichment (AbuseIPDB, URLScan.io, OTX) | `src/threat_intel` | ✅ |
| Network traffic capture (tshark → CICIDS2017-shaped flows) | `src/network` | ✅ |

Verified test status: `python -m pytest --collect-only -q` passes cleanly with 0 errors across platforms. The portable test suite passes with 0 failures on Windows (with platform-specific Linux shell/container tests cleanly skipped). Native disk forensic tests run in dedicated Linux CI with `libewf-dev` and `libtsk-dev` installed.
(`tests/test_wazuh_client.py` tested a REST-based `get_alerts()` method
from before the project switched to file-based alert ingestion — see the
note above — and was removed rather than resurrecting that approach.)

Milestone 2 (Threat Detection Layer) and Milestone 3 (Explainable AI Layer)
are both complete. Milestone 4 (LLM Reasoning Layer) is in progress.

| Layer | Module | Status |
|---|---|---|
| Natural-language SOC analyst | `src/soc_agent/` | ✅ `phi4-mini` with Heimdall tool calling, bounded context, grounded answers. See [`docs/application.md`](docs/application.md) |
| Single-command launcher | `Heimdall-CLI.sh` | ✅ Bootstraps env, deps, LLM runtime, models; health checks; graceful shutdown |
| Continuous Wazuh ingestion | `src/ingestion/pipeline.py` | ✅ Background polling, incremental reads, dedup, bounded non-blocking queue; throughput via `status`. See [`docs/ingestion.md`](docs/ingestion.md) |
| Threat-intel enrichment | `src/orchestration/enrichment.py` | ✅ `enrich` node in the investigation graph; cached and rate-limited; failures degrade to a skip |
| LSTM sequence anomaly detection | `src/detection` | ✅ Retrained & calibrated on held-out NSL-KDD `KDDTest+` (22,525 windows; ROC-AUC 0.9503, FPR 0.0624 $\le 0.095$). Authoritative evidence: [`docs/lstm_evaluation.md`](docs/lstm_evaluation.md) / [`results/lstm/retrained_authoritative_result.json`](results/lstm/retrained_authoritative_result.json) |
| CNN network-flow classification | `src/detection`, `docs/notebooks/` | ✅ Architecture, training notebook, and multi-split evaluation on 424,182 held-out CIC-IDS2017 flows (ROC-AUC 0.9999, FPR 0.0574). Authoritative evidence: [`docs/cnn_evaluation.md`](docs/cnn_evaluation.md) / [`results/cnn/authoritative_result.json`](results/cnn/authoritative_result.json) |
| Model serving / inference API | `src/api` | ✅ FastAPI `/classify`, `/healthz`, `/metrics` |
| Dataset download & preprocessing | `scripts/` | ✅ CICIDS2017, NSL-KDD, UNSW-NB15 |

**Milestone 3 — Explainable AI Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| SHAP explainability (CNN) | `src/xai/shap_explainer.py` | ✅ GradientExplainer, top-N attributions, summary-plot export, explanation provenance. Held-out evaluation: faithful but unstable (top-10 Jaccard 0.35) — [`docs/xai_evaluation.md`](docs/xai_evaluation.md) |
| LIME explainability (LSTM) | `src/xai/lime_explainer.py` | ✅ Flattened-window LIME, signed timestep aggregation, plain-English narrative, wired into `LSTMDetector`/`POST /classify`. ⚠️ Held-out evaluation: not stable or faithful under realistic masking — narrative is unvalidated ([`docs/xai_evaluation.md`](docs/xai_evaluation.md)) |
| Terminal explanation renderer | `src/xai/render.py`, `scripts/render_explanation.py` | ✅ Colour-coded ASCII bar chart, `--no-color`, snapshot-tested |

**Milestone 4 — LLM Reasoning Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| `LLMClient` (retry, timeout, token-usage logging) | `src/reasoning/llm_client.py` | ✅ |
| Antares-350M agent loop (sandboxed terminal execution) | `src/reasoning/antares_client.py`, `src/reasoning/sandbox.py` | ✅ Model weights tracked via Git LFS in `models/antares/` |
| Model selection config (`primary=phi4-mini`, `validator=cisco-antares-350m`) | `src/config/settings.py` | ✅ |
| Ollama pulls models automatically on startup | `Heimdall-CLI.sh` / `scripts/check_env.py` | ✅ |
| Cross-alert campaign correlation | `src/reasoning/campaign_correlator.py` | ✅ |
| Chain-of-thought triage reasoning over detection + XAI output | `src/reasoning/triage.py`, `src/reasoning/triage_prompts.py` | ✅ |
| Triage evaluation & evidence validation (benchmark v2, baselines, IOC grounding, fail-safe conflicts) | `src/evaluation/triage/`, `src/reasoning/ioc_grounding.py`, `src/reasoning/decision_policy.py` | ✅ Framework and offline baselines; LLM v2 results not yet run — see [`docs/triage_evaluation.md`](docs/triage_evaluation.md) |
| LLM response validation / hallucination guard (dual-model arbitration, audit log) | `src/reasoning/hallucination_guard.py` | ✅ |

**Milestone 5 — Forensic Investigation Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| Volatility3 memory forensics client | `src/forensics/client.py` | ✅ pslist, netscan, malfind, modscan |
| Fileless attack indicator detection | `src/forensics/timeline.py` | ✅ |
| Artifact timeline generation | `src/forensics/timeline.py` | ✅ |
| Final forensic report generation | `src/forensics/report.py` | ✅ |
| Automated case study against MemLabs-style image | `scripts/run_forensics_demo.py` | ✅ |

**Milestone 6 — Orchestration & Agent UI: complete.**

| Layer | Module | Status |
|---|---|---|
| LangGraph workflow wiring | `src/orchestration/graph.py` | ✅ Connects ingest → detect → triage → forensics |
| Interactive analyst REPL | `agent/__main__.py` | ✅ `rich.prompt`-powered chat interface (`heimdall>`) |
| Wazuh alert simulator for local testing | `scripts/alert_simulator.py` | ✅ |
| End-to-end validation script | `scripts/run_e2e_demo.py` | ✅ |

### Hallucination guard (issue #18 / #11)

`HallucinationGuard` runs two independent checks on every triage result:

1. **Verdict cross-check** — the primary LLM's `TriageVerdict`
   (escalate/monitor → "malicious", benign → "benign") is compared against
   the CNN/LSTM detection layer's `ThreatClassification.predicted_class`
   (anything other than `"benign"` → "malicious") for the same alert.
   Disagreement is flagged `CONFLICT`; `insufficient_data` verdicts are
   marked `INSUFFICIENT_DATA` rather than forced into a false
   agreement/conflict.
2. **IOC grounding check** — every IOC the LLM claims to have extracted is
   independently re-checked against the alert/log/context text it was
   given. A value that doesn't actually appear there is recorded as a
   `HallucinatedIOC`.

When either check finds a problem, a **dual-model secondary arbitration**
is triggered (Issue #11). The guard concurrently queries both `llama3.2` and
`cisco-antares-350m` for their independent verdicts. The secondary
call is best-effort: transport failures or unparseable responses are
logged and the guard still returns a usable `ConflictRecord` without failing the
whole check.

Every non-`AGREEMENT` result (or one with hallucinated IOCs) is persisted
via `ConflictStore` with the full triage prompt and raw response, for
audit.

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

The live network capture path was successfully validated on Linux Mint:

```bash
python scripts/run_network_capture.py --interface lo --duration 10
```

Example output:

```text
[udp] 127.0.0.1:43035 -> 127.0.0.53:53 dur=0.066s pkts=2 bytes=352
[udp] 127.0.0.1:52808 -> 127.0.0.53:53 dur=0.070s pkts=2 bytes=352
[udp] 127.0.0.1:10237 -> 127.0.0.53:53 dur=0.059s pkts=2 bytes=307
[udp] 127.0.0.1:28088 -> 127.0.0.53:53 dur=0.028s pkts=2 bytes=352
[udp] 127.0.0.1:41246 -> 127.0.0.53:53 dur=0.032s pkts=2 bytes=352
[udp] 127.0.0.1:65279 -> 127.0.0.53:53 dur=0.020s pkts=2 bytes=307
[udp] 127.0.0.1:36252 -> 127.0.0.53:53 dur=0.010s pkts=4 bytes=719
[tcp] 127.0.0.1:52182 -> 127.0.0.1:9200 dur=0.000s pkts=2 bytes=128
[tcp] 127.0.0.1:52188 -> 127.0.0.1:9200 dur=0.000s pkts=2 bytes=128
[tcp] 127.0.0.1:52576 -> 127.0.0.1:9200 dur=0.000s pkts=2 bytes=128
[tcp] 127.0.0.1:52582 -> 127.0.0.1:9200 dur=0.000s pkts=2 bytes=128
```

This confirms successful TShark capture and flow extraction. For offline
capture, `--pcap` must point to an actual PCAP/PCAPNG file; JSONL fixtures
are not valid TShark capture inputs.

---

## Model serving / inference API

`src/api/inference_service.py` is a FastAPI service that wraps the CNN
(`src/detection/cnn_detector.py`) and LSTM (`src/detection/lstm_detector.py`)
detectors behind one endpoint.

**Native:**

```bash
python scripts/run_inference_service.py            # 0.0.0.0:8000
python scripts/run_inference_service.py --port 8001 --reload   # dev mode
```


**Endpoints:**

| Endpoint | Method | Purpose |
|---|---|---|
| `/classify` | POST | Classify an `Alert` (routed to the LSTM) or `NetworkFlow` (routed to the CNN) |
| `/healthz` | GET | Per-model load status; `"degraded"` if either model failed to load |
| `/metrics` | GET | Inference count, avg/p50/p95/p99 latency, uptime |

`POST /classify` body:

```json
{"kind": "network_flow", "payload": { "...NetworkFlow fields..." }}

{"kind": "alert", "payload": { "...Alert fields..." }, "sequence_key": "agent-1"}
```

The LSTM classifies a *sequence* of 20 events, not a single alert. The
service buffers alerts per `sequence_key` (defaults to the alert's
`agent_id`/`source_ip`) in memory and returns `"status": "buffering"`
until the window fills, then returns `"status": "classified"` on every
subsequent call for that key. CNN classification is single-shot.

### Pipeline Validation & Evaluation

The repository includes several automated evaluation scripts to validate the pipeline end-to-end and measure component performance.

**End-to-end Pipeline Demonstration:**
```bash
python scripts/run_e2e_demo.py
```
Runs a single synthetic alert through the entire graph (ingest → detect → explain → triage → investigate → report), gracefully degrading missing models. Outputs `results/e2e_demo_state.json`.

**Forensics Pipeline Validation:**
```bash
python scripts/run_forensics_demo.py --dry-run
```
Validates the memory forensics pipeline against MemLabs-style synthetic data. Identifies anomalies (e.g. `cmd.exe` spawned from `svchost.exe`), active C2 connections, injected memory regions, and builds an ATT&CK phase-labeled timeline. See `results/forensics_case_study.md` for a full writeup.

**Unified release validation:**
```bash
python scripts/run_release_validation.py --config configs/release_validation.yaml
python -m pytest scripts/test_validation_suite.py tests/evaluation -q
```
Produces one run artifact at [`results/system_authoritative_report.json`](results/system_authoritative_report.json) and a scope-qualified [validation report](docs/release_validation_report.md). It reports LSTM benchmark metrics, fixture-only SHAP/LIME stability and masking checks, mock-path latency, and an assumption-driven analyst workflow simulation. It withholds triage production accuracy because available labels are synthetic.

**Every quantitative claim, its artifact and its scope are indexed in [`docs/evaluation.md`](docs/evaluation.md)** — including prerequisites for reproducing each one from a clean checkout.

**Metric claim boundary:** Historic claims have been formally calibrated and audited against held-out corpora. The original shipped LSTM checkpoint barely discriminated (ROC-AUC 0.5418, FPR 1.0); the retrained calibrated checkpoint achieves **ROC-AUC 0.9503**, **PR-AUC 0.9547**, and **FPR 0.0624** (complying with the $\le 9.5\%$ operational budget) on held-out `KDDTest+`. The CNN detector has been independently evaluated on 424,182 held-out CIC-IDS2017 flows, achieving **ROC-AUC 0.9999**, **PR-AUC 0.9996**, and **FPR 0.0574** (5.74% $\le 9.5\%$ budget) across 14 attack classes. Detailed evaluation methodologies and claim boundaries are documented in [`docs/lstm_evaluation.md`](docs/lstm_evaluation.md) and [`docs/cnn_evaluation.md`](docs/cnn_evaluation.md). True temporal generalization onto live deployment telemetry remains unproven: these are benchmark results on rows that map natively onto the training schemas. Live Wazuh alerts map onto neither schema and receive no ML verdict (`insufficient_data`); tshark flows map only partially. See [`docs/input_schemas.md`](docs/input_schemas.md) for the feature capability matrix per telemetry source.

---

### Verification (issue #18: hallucination guard)

```bash
# Full guard test suite (mocked Ollama HTTP layer, no live model needed)
pytest tests/reasoning/test_hallucination_guard.py tests/reasoning/test_conflict_store.py -v

# Settings for the secondary validator model
pytest tests/test_config.py -k secondary_validator -v

# Whole reasoning-layer suite, to confirm nothing else regressed
pytest tests/reasoning -q
```

For a live sanity check against a real Ollama instance (requires
`phi4-mini` and the configured `LLM_SECONDARY_VALIDATOR_MODEL` both
pulled — see [docs/install.md §1c](docs/install.md#1c-hallucination-guard-secondary-validator)):

```bash
python scripts/demo_hallucination_guard.py
```

This runs two canned scenarios end to end — a verdict conflict (LLM says
benign, ML model says attack) and a hallucinated IOC (verdicts agree, but
one extracted IOC never appeared in the alert data) — and prints the
resulting `ConflictRecord` for each, including the secondary validator's
arbitration. Pass `--no-store` to skip writing to the demo SQLite
conflict log (`demo_conflicts.db`).

---

## Explainable AI layer

`src/xai/` turns raw model output into attributions and narratives an
analyst can act on, per DESIGN.md's "explainability over raw accuracy"
principle — see `src/xai/shap_explainer.py` (CNN) and
`src/xai/lime_explainer.py` (LSTM).

**SHAP (CNN).** `CNNExplainer` wraps a loaded `CNNDetector` with
`shap.GradientExplainer` (default) or `DeepExplainer`, caching a background
dataset to disk so a fresh process doesn't rebuild it every restart.
`explain_features()` returns the top-N `FeatureAttribution`s for one flow;
`export_shap_summary_plot()` renders a beeswarm PNG across a batch of flows.

**LIME (LSTM).** `LSTMExplainer` wraps a loaded `LSTMDetector` with
`lime.lime_tabular.LimeTabularExplainer`. The `(20, 41)` sequence window is
flattened to 820 cells, explained with continuous (non-discretised)
perturbation, then the per-cell weights are aggregated back to the 41 base
NSL-KDD features by signed sum across all 20 timesteps — this preserves
direction (positive = increases anomaly risk) while ranking by magnitude.
`explain_sequence()` returns `(list[FeatureAttribution], narrative: str)`.
It's wired into `LSTMDetector.predict_sequence(explain=True)` /
`predict_from_alerts(explain=True)`, and `POST /classify` calls it with a
graceful fallback to an unannotated classification if explanation raises.

**Terminal renderer.** `src/xai/render.py` pretty-prints either explainer's
`FeatureAttribution` list (or a full `ThreatClassification`) as a
colour-coded ASCII bar chart, matching DESIGN.md's Terminal UI palette:
`bright_red` for risk-increasing features, `steel_blue` for risk-decreasing,
with `↑`/`↓` directional arrows and feature names truncated to 30 characters.

```bash
# Render a saved ThreatClassification JSON (e.g. a POST /classify response body)
python scripts/render_explanation.py results/classification.json

# --no-color for piping to a file or a non-colour terminal
python scripts/render_explanation.py results/classification.json --no-color > report.txt

# from stdin
cat results/classification.json | python scripts/render_explanation.py -
```

Example output:

```text
╭─ Feature attributions — alert alert-42 ──────────────────────────────────╮
│ Alert triggered because dst bytes (increases risk), count (increases    │
│ risk), same srv rate over a very long window (decreases risk).          │
│                                                                          │
│   ↑ dst_bytes                       ##############################  +0.842  (value=4.82e+04) │
│   ↑ count                           ######################          +0.623  (value=17)        │
│   ↓ same_srv_rate_over_a_very_l...  ###########                     -0.318  (value=0.12)       │
╰──────────────────────────────────────────────────────────────────────────╯
```

Library callers (e.g. the future terminal NLI layer) use
`render_attributions()` / `render_explanation()` to get the rendered string
directly, or `print_explanation()` to write straight to a stream.

---

## Dataset download & preprocessing

Reproducible scripts for the three datasets the detection layer trains
against: CICIDS2017, NSL-KDD, UNSW-NB15.

```bash
# 1. Download (needs the Kaggle CLI: pip install kaggle, with
#    ~/.kaggle/kaggle.json configured — see https://www.kaggle.com/docs/api)
scripts/download_datasets.sh --dataset all          # or cicids2017 / nslkdd / unswnb15

# 2. Preprocess: clean, normalise, 70/15/15 split -> data/processed/<dataset>/
python scripts/preprocess.py --dataset nslkdd --input data/raw/nslkdd
python scripts/preprocess.py --dataset cicids2017 --input data/raw/cicids2017
python scripts/preprocess.py --dataset unswnb15 --input data/raw/unswnb15
```

Each `scripts/preprocess.py` run writes `train.parquet` / `val.parquet` /
`test.parquet`, a fitted `scaler.pkl` (fit on the train split only), and a
`manifest.json` (row counts, feature columns, label balance per split) to
`data/processed/<dataset>/`.

**Expected disk usage and runtime** (approximate — varies by Kaggle mirror
version; measured on a laptop-class 4-core machine with an SSD):

| Dataset | Raw download | Extracted | `data/processed/` output | Preprocess runtime |
|---|---|---|---|---|
| NSL-KDD | ~20 MB | ~25 MB | ~15 MB | a few seconds |
| CICIDS2017 | ~500 MB–1 GB | ~2.5–3 GB (8 daily CSVs) | ~800 MB | 2–5 minutes |
| UNSW-NB15 | ~25–30 MB (pre-split train/test CSVs)* | ~30 MB | ~40 MB | a few seconds |

\* This project's `load_unswnb15` reads the pre-split, headered
`UNSW_NB15_training-set.csv` / `-testing-set.csv` files rather than the
four raw unheadered CSVs (which total closer to 600 MB–1 GB) — see
`scripts/preprocess.py`'s docstring for why.

Budget roughly **4 GB free disk** to have all three raw downloads, their
extracted CSVs, and processed parquet output on disk simultaneously; drop
the raw downloads afterward (`data/raw/`) if space is tight, since only
`data/processed/` is needed for training.

**Checksums:** Kaggle doesn't publish official per-file checksums, so
`scripts/download_datasets.sh` uses trust-on-first-download — the first
successful download's sha256 is recorded in `scripts/checksums.txt`, and
later downloads are verified against it. Commit that file once your team
has confirmed a download is good.

**CI:** `.github/workflows/ci.yml` runs `scripts/preprocess.py` against
the small, schema-faithful synthetic samples in `fixtures/datasets/` on
every PR that touches the preprocessing script or detection layer. This
verifies the script runs cleanly end-to-end without requiring Kaggle
credentials or multi-GB downloads in CI — it does not validate against
real dataset quality issues, only that the pipeline itself doesn't break.
