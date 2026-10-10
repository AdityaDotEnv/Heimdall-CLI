# LSTM evaluation: evidence and claim boundary

This document is the authoritative source for what Heimdall's LSTM evidence supports. It separates a saved-model benchmark from deployment-representative temporal evaluation. Do not describe one as the other.

## Dataset provenance and schema

The checked-in evaluation config targets `data/processed/nslkdd/test.parquet`, a repository sample from the NSL-KDD benchmark lineage. Its manifest records only 200 processed records total, with 30 rows in the test file. This is a small smoke benchmark, not the complete KDDTest+ corpus. The configured file is an explicitly held-out test split. NSL-KDD records have no event timestamps or stable session chronology. A row order can therefore not establish time. Windowing these rows makes a benchmark sequence classification task; it does not reconstruct traffic sessions.

Each input row has 41 model features from `src/detection/feature_extraction.py::NSL_KDD_FEATURE_NAMES` and one binary `label`. The feature vector contains three categorical columns (`protocol_type`, `service`, `flag`) and 38 numeric columns. The configured parquet is pre-scaled. The model consumes windows of 20 rows, stride 1, and labels each window from its final row. Windows are created only within the supplied split. The evaluator never combines train, validation, and test rows into one window stream.

The configured checkpoint is `models/lstm/lstm_threat_model.keras`; decision threshold comes from `models/lstm/threshold.json` (currently 0.01). Evaluation reports accuracy, precision, recall, F1, FPR, FNR, TP/TN/FP/FN, sequence count, and inference latency/throughput. Dataset, checkpoint, and config SHA-256 values plus Python/library versions and seed are recorded in `results/lstm/authoritative_result.json`. That file is the single run artifact; each run atomically replaces it.

When a configured timestamp column is present, evaluator parses timestamps as UTC, stable-sorts rows, partitions them chronologically into 70% train / 15% validation / 15% test, and constructs windows separately within each partition. Test metrics use only final test partition. This prevents window overlap across boundaries. A temporal holdout in this script still does not prove training/test independence unless checkpoint training provenance confirms the same time split and excludes the test period.

When timestamps are absent, fallback is permitted only for configured NSL-KDD. It evaluates that isolated NSL-KDD file as benchmark-only and emits a warning. It does not claim temporal evaluation. Current repository data has no timestamps, so current configured run is benchmark-only.

## Evidence ladder

```text
Model Implemented
       ↓
Benchmark Evaluated       ← current evidence: NSL-KDD-derived windows
       ↓
Temporal Evaluation Performed  ← requires ordered, timestamped telemetry and boundary-safe splits
       ↓
Temporal Generalization Demonstrated  ← also requires independent deployment-representative telemetry
```

Each arrow requires new evidence. Passing a benchmark does not advance the claim to temporal evaluation or generalization. A chronological split alone does not establish generalization when its data is synthetic, from another domain, or overlaps model training provenance.

## Supported claims and limitations

The LSTM is implemented and can be evaluated on an NSL-KDD-derived sequence benchmark. Benchmark metrics describe only the configured input file, checkpoint, threshold, and windowing procedure. They are not measured performance on Heimdall production telemetry.

**Sequential benchmark criteria may pass, but true temporal generalization onto real-world deployment telemetry remains unproven because current timestamped, labeled deployment telemetry is unavailable.** This is the project's claim boundary. The model's feature domain also remains NSL-KDD network connection statistics, while Heimdall telemetry includes SIEM and host events; an adapter that fills unsupported features cannot close that domain gap. Do not publish benchmark values as expected production accuracy, detection rate, or latency without a representative evaluation.

Latency values are measured in-process with the active runtime and hardware. Batch latency is apportioned evenly across windows, so average/P50/P95 are estimates at the configured batch size, not a per-request service-level benchmark. Throughput covers measured model prediction calls and can vary with accelerator, runtime, and load.

## Reproduction

From the repository root, run:

```bash
python scripts/eval_lstm.py --config configs/lstm_eval.yaml
```

Run regression checks after evaluation:

```bash
python scripts/test_lstm_eval.py
```

For real temporal evaluation, configure a timestamped, labeled telemetry file with the exact expected feature schema and set `dataset.timestamp_column`. Preserve source provenance and ensure the checkpoint was trained without access to the test interval. Output remains `results/lstm/authoritative_result.json` unless config changes it.
