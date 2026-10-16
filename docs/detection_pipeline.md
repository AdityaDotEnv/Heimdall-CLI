# Detection Pipeline Architecture

## Pipeline Overview

```
Event Generation → Event Buffering → Model Inference → Investigation
    (ingest)       (DetectionService)   (CNN / LSTM)    (reason → report)
```

### Stage 1: Event Generation (Ingest Node)

**What happens**: Raw alerts arrive from Wazuh (via `AlertFileReader` or API),
are validated as `Alert` pydantic models, and persisted to the alert store
(SQLite or Postgres).

**Latency**: < 10 ms per alert.

**Minimum data**: 1 alert.

### Stage 2: Feature Mapping and Event Buffering (DetectionService)

**What happens**: `DetectionService.ingest_alert()` (and `ingest_flow()` for
tshark `NetworkFlow`s) first maps the input onto each detector's feature
schema with `src/detection/mapping.py`. Each mapping returns a
`MappingReport` with a status of `mapped`, `partial` or `unsupported`; only
inputs the `MappingPolicy` permits reach a model. See
[`docs/input_schemas.md`](input_schemas.md) for the full capability matrix.

- **CNN path** (stateless): an input that maps onto the 78-feature CICIDS2017
  schema is classified immediately. Ordinary Wazuh alerts are `unsupported`
  (no packet-level flow statistics) and are not classified.
- **LSTM path** (buffered): each permitted 41-feature NSL-KDD record is
  pushed into a `SlidingWindowBuffer` keyed by `source_ip` (configurable). The
  LSTM fires only when the buffer contains **≥ 20 permitted records** for that
  key. Records that cannot be mapped are **not** buffered.
- When no model could run because nothing mapped, `detection.status` is
  `insufficient_data` -- never a benign prediction.

Which inputs map today: dataset-replay alerts (embedding `nslkdd_record` /
`cicids2017_record` in `full_log`) map natively; tshark flows are `partial`
(CICIDS2017 coverage 0.72, NSL-KDD 0.68 with a flow history) and run only
with `DETECTION_ALLOW_PARTIAL_INFERENCE=true`, as advisory results; Wazuh,
enterprise-generator, journalctl and osquery events are `unsupported`.

**Buffer keying**: By default, `source_ip` → `agent_name` → `agent_id` →
`"__global__"`. Each key maintains an independent buffer so different hosts
never pollute each other's sequences.

**Pre-seeding**: When an `AlertStore` is available, new buffers are pre-seeded
from historical alerts (up to 19), reducing warm-up time.

**Latency**:
- CNN: ~5–50 ms (PyTorch forward pass, CPU).
- LSTM buffer push: < 1 ms.
- LSTM inference (when window full): ~50–200 ms (TensorFlow forward pass, CPU).

**Minimum data**:
- CNN: 1 mappable input (fires immediately).
- LSTM: 20 mappable records for the same sequence key.

### Stage 3: Model Inference

**CNN (CICIDS-2017)**:
- Input: Single flow-level feature dict (78 features), validated by the mapping layer.
- Output: `ThreatClassification` with `model_family=CNN_CICIDS2017`, plus
  `source`, `adapter_version`, `mapping_status`, `coverage`,
  `defaulted_features` and `reason`.
- Runs: Every permitted input.

**LSTM (NSL-KDD)**:
- Input: `(20, 41)` window of preprocessed feature vectors.
- Output: `ThreatClassification` with `model_family=LSTM_NSLKDD`.
- Runs: Only after 20+ events accumulated for the sequence key.

**Both models produce independent results**. Neither blocks the other.
If only CNN is available, LSTM results are `null`. If only LSTM is available,
CNN results are `null`.

A result is **authoritative** only when its input was fully `mapped`
(`ThreatClassification.is_authoritative`). Results from `partial` mappings
are advisory: the detect node keeps them under `detection` but does not
promote them to `classification`, the explain node withholds their
attributions from the LLM, and the hallucination guard ignores them.

### Stage 4: Investigation (Reason → Report)

**What happens**: The LangGraph investigation graph continues through:
- **explain**: Lifts LIME/SHAP attributions from detection into state.
- **reason**: LLM-based triage verdict using alert + detection + context.
- **forensics**: Memory/disk image analysis (conditional on verdict). Never
  skipped when `detection.status` is `insufficient_data` or the detection
  result is not authoritative, even for a confident benign LLM verdict.
- **report**: Final forensic report assembly.

**Latency**: Dominated by LLM inference (1–30 s depending on model).

## State Shape

The detect node populates two state keys:

```json
{
  "detection": {
    "lstm": { ... } | null,
    "cnn": { ... } | null,
    "status": "ready" | "warming_up" | "insufficient_data",
    "buffer_depth": 20,
    "sequence_key": "10.0.0.1",
    "authoritative": true,
    "lstm_mapping": {"mapping_status": "mapped", "coverage": 1.0, "source": "dataset_replay", ...},
    "cnn_mapping":  {"mapping_status": "unsupported", "reason": "...", ...}
  },
  "classification": { ... } | null  // backward-compat: authoritative primary result only
}
```

## Warming-Up Behavior

When the LSTM buffer has fewer than 20 events:
- `detection.status` = `"warming_up"`
- `detection.lstm` = `null`
- `detection.cnn` = CNN result (if available)
- The investigation continues with whatever data is available
- **No exception is thrown**

## Running the Pipeline

```bash
# Start Ollama (if using LLM reasoning)
ollama serve &
ollama pull phi4-mini

# Start the agent
python -m agent
```

### CLI Commands

```
heimdall> ingest mock          # Generate a mock alert
heimdall> investigate <id>     # Run full investigation graph
heimdall> status               # Show agent status
```

## Configuration

Key settings in `.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `MODELS_DIR` | `./models` | Base directory for model artifacts |
| `POSTGRES_DSN` | `sqlite:///alerts.db` | Alert store backend |
| `OLLAMA_HOST` | `http://localhost:11434` | LLM server URL |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `DETECTION_MIN_FEATURE_COVERAGE` | schema default (0.9) | Minimum schema coverage for an authoritative verdict |
| `DETECTION_ALLOW_PARTIAL_INFERENCE` | `false` | Run models on partially mapped inputs (advisory results only) |

## Architecture Diagram

```
┌─────────────┐     ┌──────────────────────────────────────┐
│  AlertFile   │────▶│           AlertStore                 │
│  Reader      │     │  (SQLite / Postgres)                 │
└─────────────┘     └──────────┬───────────────────────────┘
                               │
                    ┌──────────▼───────────────────────────┐
                    │        DetectionService               │
                    │  ┌───────────┐  ┌──────────────────┐ │
                    │  feature mapping (MappingReport/policy)│
                    │  │ CNN       │  │ LSTM              │ │
                    │  │ (instant) │  │ (buffered, ≥20)   │ │
                    │  └─────┬─────┘  └────────┬─────────┘ │
                    │        │                 │           │
                    │        └────────┬────────┘           │
                    │                 │                     │
                    │         DetectionResult               │
                    │  {lstm, cnn, status, buffer_depth}    │
                    └──────────┬───────────────────────────┘
                               │
                    ┌──────────▼───────────────────────────┐
                    │     LangGraph Investigation           │
                    │  ingest → detect → explain → reason   │
                    │          → [forensics] → report       │
                    └──────────────────────────────────────┘
```
