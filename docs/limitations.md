# Known limitations and honest scope

This document states, plainly, what Heimdall-CLI does and does not currently
demonstrate. It exists so that the IEEE write-up and the README do not overclaim.
Each item maps to a gap identified in the project review.

## Detection models are trained on academic datasets, not live telemetry

The CNN is trained on CICIDS2017 (78 engineered flow features) and the LSTM on
NSL-KDD (41 connection features). Neither feature set can be reconstructed in
full from the data Heimdall actually collects at run time:

- **CNN (gap 6).** A live captured flow currently yields about 14 of the 78
  CICIDS2017 features; the remaining columns are zero-filled before inference
  (`src/detection/cnn_detector.py`). Offline test metrics on CICIDS2017 therefore
  do **not** establish performance on the live 14-feature path.
- **LSTM (gap 5).** A Wazuh alert is mapped to the 41 NSL-KDD feature names, but
  most of those features (connection counts, byte ratios, flags) cannot be
  derived from SIEM alert metadata and default to zero
  (`src/detection/feature_extraction.py::alert_to_features`). Good NSL-KDD test
  numbers do not imply good Wazuh-alert detection.
- **LSTM sequences are not temporal (gap 4).** NSL-KDD has no timestamps or
  session identifiers. The 20-record windows the LSTM trains on are built by
  sliding over shuffled records (`results/lstm_eval.md`), so the model learns
  feature-space co-occurrence, not real temporal attack behaviour.

**Position taken for the paper:** the detection models are an offline
proof-of-concept. We report only offline dataset metrics and state explicitly
that transfer to live telemetry is unproven and requires retraining on
Heimdall-native features. We do not claim live detection performance.

### Single-alert triage and the padded window

The investigation pipeline triages one alert at a time, but the LSTM needs a
20-event window. For single-alert triage the detection layer classifies the
current event against a window padded with copies of that event
(`src/orchestration/agents.py::DetectionAgent`). This is a deliberate
proof-of-concept accommodation so detection still produces a verdict the LLM and
guard can use; it is **not** a claim of temporal detection. A deployment with a
real event stream would pass the true preceding window instead.

## Evaluation scope

- **CNN methodology (gap 7).** Metrics come from a single random 70/15/15 split
  at one seed, with no cross-validation, variance, or per-attack-class
  breakdown. `scripts/evaluate_cnn.py` adds a majority-class baseline so the
  headline accuracy can be read against it, but multi-seed variance and
  per-class analysis still require retraining runs.
- **LLM triage (gap 8).** Evaluated on 20 synthetic, hand-labelled alerts
  (`fixtures/datasets/triage_eval_20.json`). These are a smoke test of SOC
  triage behaviour, not production ground truth. Recorded results live in
  `results/triage_eval.{json,md}`.
- **Forensics (gap 10).** Validated with a reproducible, synthetically generated
  case-study image rather than real incident evidence. See
  `results/forensics_case_study.md`.

## Reproducibility

- Raw datasets are not committed. `scripts/download_datasets.sh` fetches them
  from their Kaggle mirrors and records SHA-256 checksums in
  `scripts/checksums.txt`; `scripts/preprocess.py` regenerates the processed
  parquet files. NSL-KDD must be preprocessed from only `KDDTrain+.txt` and
  `KDDTest+.txt` to avoid the subset-file duplication that previously inflated
  its row counts (gap 13).
- Model weight files are committed under `models/`.
