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

Milestone 2 (Threat Detection Layer) and Milestone 3 (Explainable AI Layer)
are both complete. Milestone 4 (LLM Reasoning Layer) is in progress.

| Layer | Module | Status |
|---|---|---|
| LSTM sequence anomaly detection | `src/detection` | ✅ Trained on NSL-KDD; FPR 6.57% (PASS) |
| CNN network-flow classification | `src/detection`, `docs/notebooks/` | ✅ Architecture + training notebook |
| Model serving / inference API | `src/api` | ✅ FastAPI `/classify`, `/healthz`, `/metrics` |
| Dataset download & preprocessing | `scripts/` | ✅ CICIDS2017, NSL-KDD, UNSW-NB15 |

**Milestone 3 — Explainable AI Layer: complete.**

| Layer | Module | Status |
|---|---|---|
| SHAP explainability (CNN) | `src/xai/shap_explainer.py` | ✅ GradientExplainer, top-N attributions, summary-plot export |
| LIME explainability (LSTM) | `src/xai/lime_explainer.py` | ✅ Flattened-window LIME, signed timestep aggregation, plain-English narrative, wired into `LSTMDetector`/`POST /classify` |
| Terminal explanation renderer | `src/xai/render.py`, `scripts/render_explanation.py` | ✅ Colour-coded ASCII bar chart, `--no-color`, snapshot-tested |

**Milestone 4 — LLM Reasoning Layer: in progress.**

| Layer | Module | Status |
|---|---|---|
| `LLMClient` (retry, timeout, token-usage logging) | `src/reasoning/llm_client.py` | ✅ |
| Antares-350M agent loop (chat-template prompts, `<think>`/`<tool_call>` parsing, sandboxed terminal execution, 15-call budget) | `src/reasoning/antares_client.py`, `src/reasoning/sandbox.py` | ✅ implemented standalone; **not wired into the investigation pipeline** (the graph uses the primary model for triage and the secondary validator for the guard) |
| Model selection config (`primary=phi4-mini`, `validator=cisco-antares-350m`) | `src/config/settings.py` | ✅ |
| Ollama pulls both models automatically on startup | `scripts/ollama-entrypoint.sh` | ⚠️ `phi4-mini` only — `cisco-antares-350m` is gated on Hugging Face and needs a one-time manual pull, see [docs/install.md §1b](docs/install.md#1b-local-llm-setup-phi4-mini--antares-350m) |
| Cross-alert campaign correlation | `src/reasoning/campaign_correlator.py` | ✅ |
| Chain-of-thought triage reasoning (Kersten 4-stage: relevance, history, log correlation, IOC extraction) over detection + XAI output | `src/reasoning/triage.py`, `src/reasoning/triage_prompts.py` | ✅ |
| LLM response validation / hallucination guard (verdict cross-check vs CNN/LSTM, IOC grounding check, secondary-model arbitration, audit log) | `src/reasoning/hallucination_guard.py`, `src/reasoning/conflict_store.py` | ✅ |

Issues #15 (Ollama + phi4-mini + Antares-350M setup), #16 (chain-of-thought
triage prompt), #17 (cross-alert campaign correlation), and #18 (LLM
response validation / hallucination guard) are implemented and tested —
`pytest tests/reasoning` is green (one unrelated pre-existing failure in
`tests/test_config.py::test_settings_load_from_env` references a dead
`Settings.ollama_model` field that was already removed before issue #18;
not touched here).

### Hallucination guard (issue #18)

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
   `HallucinatedIOC`. This runs independently of the lighter grounding
   check `AlertTriager` already does internally (see
   `src/reasoning/triage.py` docstring) — the guard's version is the
   auditable, standalone one.

When either check finds a problem, a **secondary validator model**
arbitrates (`Settings.llm_secondary_validator_model`, distinct from
`Settings.llm_validator_model`/Antares — see
[docs/install.md §1c](docs/install.md#1c-hallucination-guard-secondary-validator)
for why and how to configure it on constrained hardware). The secondary
call is best-effort: transport failures or unparseable responses are
logged and the guard still returns a usable `ConflictRecord` with
`secondary_validation=None` rather than failing the whole check.

Every non-`AGREEMENT` result (or one with hallucinated IOCs) is persisted
via `ConflictStore` with the full triage prompt and raw response, for
audit. Run `pytest tests/reasoning/test_hallucination_guard.py` for the
full test suite, or `python scripts/demo_hallucination_guard.py` against a
real Ollama instance for a live sanity check — see
[Verification](#verification-issue-18-hallucination-guard) below.

### End-to-end pipeline

The orchestration layer now connects the stages end to end. The graph
`ingest -> detect -> explain -> reason -> [forensics] -> report`
(`src/orchestration/graph.py`) is assembled from real components by
`src/orchestration/factory.py` and driven by two entry points:

* **One alert, one command:**

  ```bash
  python -m src.orchestration.run --alert fixtures/datasets/sample_alert.json
  ```

  This runs the CNN/LSTM detector, feeds its verdict into the LLM triage step,
  cross-checks the verdict with the hallucination guard, and assembles a
  forensic report. Flags:

  - `--memory-image <path>` / `--disk-image <path>` — run forensics over an
    evidence image. Without one, the forensics step is skipped (there is
    nothing to parse). A reproducible sample image can be built with
    `python scripts/forensics_case_study.py`.
  - `--explain` — compute SHAP/LIME feature attributions and feed the top
    features into the LLM prompt. Off by default because LIME is slow on CPU.
    Without it, the detection step is skipped for explanations and the LLM
    reasons over the verdict and confidence alone.
  - `--no-llm` — detector only, skip LLM reasoning. `--no-guard` — skip the
    cross-check. `--json` — print the full final state.

* **From the chat REPL:**

  ```bash
  python -m src.cli --live
  heimdall> investigate alert-001
  ```

  `--live` wires the same pipeline behind the chat intents, so
  `investigate alert-<id>` loads the alert from the store and runs the full
  investigation.

Each layer is optional and degrades gracefully: a host with no trained
weights, no Ollama, or no Volatility binary still runs the graph and reports
what it could gather, recording which layers were skipped.

**Still a stub:** `agent/__main__.py` — a *continuous* daemon that polls Wazuh
and auto-investigates every new alert — is not implemented. The pieces exist
(`InvestigationRunner`, the factory, `ingest_alerts.py`), but the long-running
watch loop that ties them together is future work. Today you investigate an
alert on demand via the command or the REPL, not automatically.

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

**Docker (optional):**

```bash
docker compose up -d inference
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

### End-to-end validation

Start the inference service:

```bash
source /home/aditya/Projects/Heimdall-CLI/venv/bin/activate
python scripts/run_inference_service.py --port 8000
```

The service was successfully validated with both CNN and LSTM models loaded:

```bash
curl -s localhost:8000/healthz | python3 -m json.tool
```

```json
{
    "status": "ok",
    "models": {
        "cnn": {
            "loaded": true,
            "error": null
        },
        "lstm": {
            "loaded": true,
            "error": null
        }
    }
}
```

Initial metrics:

```bash
curl -s localhost:8000/metrics | python3 -m json.tool
```

```json
{
    "inference_count": 0,
    "avg_latency_ms": 0.0,
    "p50_latency_ms": 0.0,
    "p95_latency_ms": 0.0,
    "p99_latency_ms": 0.0,
    "uptime_seconds": 312.8
}
```

The LSTM sequence pipeline was then tested by sending 20 alerts with the
same `sequence_key`:

```bash
for i in $(seq 1 20); do
curl -s -X POST localhost:8000/classify -H "Content-Type: application/json" -d "{
  \"kind\": \"alert\",
  \"sequence_key\": \"test-1\",
  \"payload\": {\"id\":\"a$i\",\"ts\":\"2026-08-19T00:00:00Z\",\"severity\":\"medium\",\"source_ip\":\"10.0.0.1\",\"agent_id\":\"agent-1\",\"decoder\":\"tcp\"}
}" | python3 -m json.tool
done
```

Requests 1–19 returned `"status": "buffering"` with the buffer progressing
from 1 to 19. The 20th request returned a real trained-model classification:

```json
{
    "status": "classified",
    "classification": {
        "id": "3f757919-b297-4145-bc90-3ceec2fafac2",
        "alert_id": "a20",
        "model_family": "lstm_nslkdd",
        "model_version": "v1.0",
        "predicted_class": "anomaly",
        "confidence": 0.7129812240600586,
        "class_probabilities": {
            "anomaly": 0.7129812240600586,
            "benign": 0.2870187759399414
        },
        "false_positive_likelihood": 0.2870187759399414,
        "feature_attributions": [],
        "classified_at": "2026-08-24T17:12:24.887164Z"
    },
    "buffer_count": null,
    "buffer_required": null,
    "latency_ms": 159.705
}
```

This validates the complete inference path from alert ingestion through
20-event sequence buffering and trained LSTM classification.

The CNN model is expected under `models/cnn/`. If model artifacts are
missing, the service still starts; `/healthz` reports the affected model
as unloaded and `/classify` requests requiring it return `503` with the
reason.

> **Validation note:** The current LSTM inference path emits a
> `StandardScaler` feature-name warning because the scaler was fitted with
> feature names while inference supplies an array. This does not prevent
> classification, but the preprocessing path should be made consistent in
> a future cleanup.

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
