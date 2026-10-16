# Heimdall-CLI — Architecture

> System diagram and layer descriptions for contributors and reviewers.

---

## System diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         External sources                                │
│   Wazuh manager (alerts.json)   tshark (live/pcap)   journalctl/osquery│
└───────────────────────┬─────────────────┬──────────────────────────────┘
                        │                 │
                        ▼                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 1 — Data Collection (src/wazuh, src/network, collectors/)        │
│                                                                         │
│  AlertFileReader          NetworkCapture          LogCollectors         │
│  (inode+hash rotation)    (tshark → CICIDS flows) (journalctl, osquery) │
│           │                       │                        │           │
│           └──────────── TI Enrichment ────────────────────┘           │
│                  AbuseIPDB · URLScan.io · OTX (optional)               │
│                              │                                         │
│                         Alert object                                   │
│                         (normalised, enriched)                         │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                    stored → Postgres (AlertStore)
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 2 — Threat Detection  (src/detection, src/api)                  │
│                                                                         │
│  ┌──────────────────┐      ┌──────────────────┐                        │
│  │  CNN detector    │      │  LSTM detector   │                        │
│  │  (cnn_cicids)    │      │  (lstm_nslkdd)   │                        │
│  │  Network flows   │      │  20-event window │                        │
│  │  SHAP ← GradExp  │      │  LIME ← LimeTbl  │                        │
│  └──────────────────┘      └──────────────────┘                        │
│           │                        │                                   │
│           └────── POST /classify ──┘                                   │
│                  FastAPI inference service                              │
│                  (src/api/inference_service.py)                        │
│                        │                                               │
│                  ThreatClassification object                           │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 3 — Explainable AI  (src/xai)                                   │
│                                                                         │
│  CNNExplainer (SHAP GradientExplainer)                                 │
│  LSTMExplainer (LIME, flattened 20×41 window, signed-sum aggregation)  │
│  render.py  — colour-coded ASCII bar chart, narrative text             │
│                                                                         │
│  Output: list[FeatureAttribution] + plain-English narrative            │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 4 — LLM Reasoning  (src/reasoning)                              │
│                                                                         │
│  AlertTriager                                                           │
│  Kersten 4-stage chain-of-thought:                                     │
│    1. Relevance   2. History   3. Log correlation   4. IOC extraction  │
│                                                                         │
│  ┌──────────────────────┐  ┌────────────────────────────────────────┐  │
│  │  phi4-mini (primary) │  │  cisco-antares-350m (validator)        │  │
│  │  via LLMClient       │  │  vulnerability localisation only       │  │
│  │  (Ollama)            │  │  via AntaresClient (multi-turn loop)   │  │
│  └──────────────────────┘  └────────────────────────────────────────┘  │
│                                                                         │
│  HallucinationGuard                                                     │
│    · Verdict cross-check (LLM verdict vs CNN/LSTM predicted_class)     │
│    · IOC grounding check (each IOC against source alert text)          │
│    · Secondary validator arbitration (llama3.2 or configured model)    │
│    · ConflictStore → Postgres (triage_conflicts table)                  │
│                                                                         │
│  CampaignCorrelator — cross-alert pattern detection                    │
│                                                                         │
│  Output: TriageResult (verdict, confidence, action, IOCs, trace)       │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                           if verdict ≠ benign(≥0.85)
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 5 — Forensic Investigation  (src/forensics, disk_forensics.py)  │
│                                                                         │
│  Memory forensics: Volatility3 (vol)                                   │
│    · Running processes · Network connections                           │
│    · Injected code / unsigned modules                                  │
│                                                                         │
│  Disk forensics: pytsk3 + libewf / disk_forensics.py                   │
│    · Filesystem traversal (1 MiB chunks, 500k-record cap)              │
│    · Deleted file recovery · Timeline reconstruction                   │
│    · Evidence sidecar (.forensics.jsonl) for overflow                  │
│                                                                         │
│  Executive summary generated by LLM reasoning layer from raw findings  │
│                                                                         │
│  Output: ForensicReport (timeline, IOCs, summary, remediation steps)   │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 6 — Orchestration  (src/orchestration)                          │
│                                                                         │
│  LangGraph state machine                                               │
│    ingest → detect → explain → reason ──┬──→ forensics → report        │
│                                         └──→ report (benign skip)      │
│                                                                         │
│  Nodes: InvestigationNodes (ingest, detect, explain,                   │
│          reason, forensics, report)                                    │
│  State: InvestigationState (TypedDict, checkpointed)                   │
│  Checkpoint: SQLite (SqliteSaver) — investigations survive restart     │
│                                                                         │
│  CrewAI agent roles:                                                   │
│    DetectionAgent  · AnalysisAgent  · ForensicsAgent  · ReportingAgent │
│                                                                         │
│  interrupt_before: any node can pause for analyst review before        │
│  expensive steps (e.g. memory image parse)                             │
│                                                                         │
│  BENIGN_SKIP_CONFIDENCE = 0.85 — only explicit high-confidence benign  │
│  verdicts bypass forensics; missing/failed/low-confidence routes in    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Layer 7 — Natural Language Interface  (agent/)                        │
│                                                                         │
│  prompt_toolkit — interactive terminal REPL                            │
│  Rich — colour-coded panels, tables, progress spinners                 │
│                                                                         │
│  Intent routing:                                                        │
│    recognised query → pipeline component                               │
│    free-form question → LLM reasoning layer (with current alert ctx)   │
│                                                                         │
│  Design constraints (DESIGN.md):                                       │
│    · Fixed semantic colour palette (8 roles, never interchanged)       │
│    · Panels / tables / badges — no raw JSON, no stack traces           │
│    · 80-column minimum, 120-column ideal                               │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Layer descriptions

### Layer 1 — Data collection

**Modules:** `src/wazuh/`, `src/network/`, `collectors/`, `src/threat_intel/`

Ingests raw events, normalises them into `Alert` objects, and enriches them with threat intelligence before anything else sees them.

- **`AlertFileReader`** reads `alerts.json` directly (Wazuh writes every alert there regardless of whether its indexer is running). Tracks file rotation by inode *and* a hash of the leading 256 bytes — inode alone can be reused immediately on tmpfs after deletion.
- **`NetworkCapture`** wraps `tshark` to produce CICIDS2017-shaped flow records from live interfaces or pcap files.
- **TI enrichment** queries AbuseIPDB, URLScan.io, and OTX. Each source is optional — a missing API key is skipped, not a fatal error. Set `TI_ENABLED=false` to disable all outbound calls.

### Layer 2 — Threat detection

**Modules:** `src/detection/`, `src/api/`

Classifies whether an alert or network flow is a genuine threat.

- **CNN** (`cnn_cicids`) — operates on fixed-length CICIDS2017 network-flow feature vectors; pattern recognition across single flows. Trained on CICIDS2017.
- **LSTM** (`lstm_nslkdd`) — operates on sequences of 20 log events; captures temporal patterns. Trained on NSL-KDD. Buffers events per `sequence_key` in memory; returns `"buffering"` until the window fills.
- Both are served behind a single FastAPI endpoint (`POST /classify`) that routes by `kind`. Upstream layers receive a `ThreatClassification` object and do not know which model produced it.
- **Feature mapping** (`src/detection/feature_registry.py`, `src/detection/mapping.py`) — the single authoritative definition of both input schemas, and the adapters that map each telemetry source onto them. Every adapter returns a `MappingReport` (per-feature provenance, coverage, status `mapped`/`partial`/`unsupported`); only inputs the `MappingPolicy` permits reach a model, and only `mapped` inputs yield an authoritative verdict. Ordinary Wazuh alerts map onto neither schema and produce `detection.status = "insufficient_data"`. See [`input_schemas.md`](input_schemas.md).

### Layer 3 — Explainable AI

**Modules:** `src/xai/`

Turns model outputs into human-readable justifications.

- **SHAP** (`CNNExplainer`) — `GradientExplainer` for the CNN; globally consistent feature attributions; background dataset cached to disk.
- **LIME** (`LSTMExplainer`) — `LimeTabularExplainer` on the flattened 20×41 window; weights aggregated back to 41 base features by signed sum across timesteps; direction preserved.
- `render.py` produces colour-coded ASCII bar charts matching the DESIGN.md palette.

### Layer 4 — LLM reasoning

**Modules:** `src/reasoning/`

Synthesises detection + explanation output into a triage decision, replicating the Tier 1 analyst workflow.

- **`AlertTriager`** implements Kersten et al.'s four-stage triage (relevance → history → log correlation → IOC extraction) as a chain-of-thought prompt.
- **`LLMClient`** handles prompt-in / text-out calls to either model by name via Ollama. Supports retry, timeout, and token-usage logging.
- **`AntaresClient`** drives Antares-350M's own multi-turn terminal-agent loop (chat-template prompting, `<think>`/`<tool_call>` parsing, sandboxed shell execution, 15-call budget) — this is a narrowly scoped task (CWE → file localisation) distinct from general triage.
- **`HallucinationGuard`** cross-checks verdict against ML classification and re-grounds every extracted IOC against the source data. Conflicts trigger a third model (secondary validator) for arbitration and are persisted in `ConflictStore`.
- **`CampaignCorrelator`** groups related alerts into attack campaigns by source IP, timing, and IOC overlap.

### Layer 5 — Forensic investigation

**Modules:** `src/forensics/`, `disk_forensics.py`

Deep investigation triggered automatically when the reasoning layer produces a non-benign verdict above the configured threshold (default: skip forensics only on benign ≥ 0.85 confidence).

- **Memory forensics** via Volatility3: running processes, network connections, injected code, unsigned modules.
- **Disk forensics** via pytsk3 and libewf (`libewf-python` / `pyewf`) / `disk_forensics.py`: filesystem traversal, deleted file recovery, timeline reconstruction. Supports E01, raw, DD, IMG formats. Streams recovered content to avoid loading images into RAM. Configuration setting `autopsy_cli_bin` is retained for optional external integrations.
- The LLM reasoning layer generates an executive summary from the raw forensic findings.

### Layer 6 — Orchestration

**Modules:** `src/orchestration/`

Coordinates all layers into a coherent, resumable workflow.

- **LangGraph** state machine: `ingest → detect → explain → reason → [forensics] → report`. State is typed (`InvestigationState`), checkpointed to SQLite after every node.
- **Routing:** `route_after_reason` evaluates `TriageVerdict` and confidence. Only an explicit `BENIGN` verdict at ≥ 0.85 confidence skips forensics. A missing verdict, a failed reasoning step, or a low-confidence benign call all route into forensics.
- **`interrupt_before`**: any node can be configured to halt before execution, allowing an analyst to review before expensive steps.
- **Specialised agent roles** (`DetectionAgent`, `AnalysisAgent`, `ForensicsAgent`, `ReportingAgent` in `src/orchestration/agents.py`) define distinct optimisation targets (speed/recall, precision/explainability, completeness, presentation).

### Layer 7 — Natural language interface

**Modules:** `src/cli/`, `src/soc_agent/`, `agent/`

Terminal REPL built on `prompt_toolkit` (input) and `Rich` (output). Routes recognised intents to the appropriate pipeline component. Passes free-form questions to the LLM reasoning layer with the current alert context.

Design is constrained by DESIGN.md: fixed semantic colour palette, no raw JSON in output, no stack traces surfaced to the analyst, LLM responses buffered and shown complete (no streaming tokens).

---

## Data flow (end-to-end)

```
Wazuh alert file
      │
      ▼
AlertFileReader ──► TI enrichment ──► Alert{} ──► Postgres (AlertStore)
                                           │
                                           ▼
                                    IngestNode (graph)
                                           │
                                           ▼
                                    DetectNode ──► ThreatClassification{}
                                           │
                                           ▼
                                    ExplainNode ──► FeatureAttribution[] + narrative
                                           │
                                           ▼
                                    ReasonNode ──► TriageResult{}
                                           │                │
                                    benign ≥ 0.85?    hallucination?
                                           │                │
                                     ┌─────┘         ConflictStore
                                     ▼
                              ForensicsNode ──► ForensicReport{}
                                     │
                                     ▼
                               ReportNode ──► results/<inv-id>.json
                                     │
                                     ▼
                          NLI renders panels to terminal
```

At every stage, intermediate outputs are persisted. An analyst can inspect not just the final verdict but every step that produced it.

---

## Key design decisions

| Decision | Rationale |
|---|---|
| Local-only LLM inference via Ollama | Security incident data cannot leave the network |
| File-based alert ingestion (not Wazuh REST API) | The REST API does not expose alert data; the indexer (OpenSearch) is too RAM-heavy for target hardware |
| Rotation detection by inode + hash, not inode alone | Freed inodes can be reused immediately on tmpfs; inode-only check was a real bug found during M1 verification |
| BENIGN_SKIP_CONFIDENCE = 0.85 | Cost of missing a real incident >> cost of running unnecessary forensics |
| Separate `AntaresClient` from `LLMClient` | Antares uses a multi-turn chat-template + tool-call loop; the shape does not fit `LLMClient.generate()` |
| Third model role for hallucination guard | Antares is narrow-purpose (CWE localisation); it cannot produce a triage arbitration verdict |
| SQLite checkpoint for LangGraph | Zero-config durability in persistent user state directory (`~/.local/state/heimdall/` or `%LOCALAPPDATA%\heimdall\`, overridable via `CHECKPOINT_DB_PATH`); interrupted investigations resume across reboots |
| No active response capability | Automated remediation in a security context requires a validation level beyond this project's scope |

---

## Implementation status (as of M6)

| Layer | Module | Status |
|---|---|---|
| Data collection | `src/wazuh`, `src/network`, `collectors/`, `src/threat_intel` | ✅ Complete |
| Threat detection | `src/detection`, `src/api` | ✅ Complete |
| Explainable AI | `src/xai` | ✅ Complete |
| LLM reasoning | `src/reasoning` | ✅ Complete (M4) |
| Forensic investigation | `src/forensics`, `disk_forensics.py` | ✅ Complete (M5) |
| Orchestration | `src/orchestration` | ✅ Complete (M6) |
| NLI / terminal interface | `src/cli`, `src/soc_agent`, `agent/` | ✅ Complete |
