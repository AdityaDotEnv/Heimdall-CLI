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

### Stage 2: Event Buffering (DetectionService)

**What happens**: `DetectionService.ingest_alert()` routes each alert to the
appropriate model(s).

- **CNN path** (stateless): Every alert is converted to a CICIDS-2017 feature
  dict and classified immediately. No buffering required.
- **LSTM path** (buffered): Each alert is converted to a 41-feature NSL-KDD
  vector and pushed into a `SlidingWindowBuffer` keyed by `source_ip`
  (configurable). The LSTM model fires only when the buffer contains
  **≥ 20 events** for that key.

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
- CNN: 1 alert (fires immediately).
- LSTM: 20 alerts for the same sequence key.

### Stage 3: Model Inference

**CNN (CICIDS-2017)**:
- Input: Single flow-level feature dict (78 features).
- Output: `ThreatClassification` with `model_family=CNN_CICIDS2017`.
- Runs: Every alert.

**LSTM (NSL-KDD)**:
- Input: `(20, 41)` window of preprocessed feature vectors.
- Output: `ThreatClassification` with `model_family=LSTM_NSLKDD`.
- Runs: Only after 20+ events accumulated for the sequence key.

**Both models produce independent results**. Neither blocks the other.
If only CNN is available, LSTM results are `null`. If only LSTM is available,
CNN results are `null`.

### Stage 4: Investigation (Reason → Report)

**What happens**: The LangGraph investigation graph continues through:
- **explain**: Lifts LIME/SHAP attributions from detection into state.
- **reason**: LLM-based triage verdict using alert + detection + context.
- **forensics**: Memory/disk image analysis (conditional on verdict).
- **report**: Final forensic report assembly.

**Latency**: Dominated by LLM inference (1–30 s depending on model).

## State Shape

The detect node populates two state keys:

```json
{
  "detection": {
    "lstm": { ... } | null,
    "cnn": { ... } | null,
    "status": "ready" | "warming_up",
    "buffer_depth": 20,
    "sequence_key": "10.0.0.1"
  },
  "classification": { ... }  // backward-compat: primary result (LSTM preferred)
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
