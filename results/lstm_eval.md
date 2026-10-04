# LSTM Sequence Anomaly Detection — Evaluation Report

> **Dataset provenance (read first).** The authoritative processed NSL-KDD split
> is now `data/processed/nslkdd/` and its `manifest.json`: **148,517 rows**
> (KDDTrain+.txt + KDDTest+.txt only), split **70/15/15** at seed 42
> (103,961 / 22,278 / 22,278). Earlier revisions of this report and of
> `docs/evaluation_results.md` quoted different corpus sizes and a 60/20/20
> split; those figures are superseded. The model metrics below were produced on
> the earlier split and have **not** been refreshed against the regenerated
> data — re-run training and evaluation on the current split before quoting
> numbers in the paper. See `docs/limitations.md`.


## Model

| Property     | Value                                                                    |
| ------------ | ------------------------------------------------------------------------ |
| Architecture | LSTM(64) → Dropout(0.2) → LSTM(32) → Dense(16, relu) → Dense(1, sigmoid) |
| Framework    | TensorFlow / Keras                                                       |
| Input shape  | (20, 41) — 20-event window × 41 NSL-KDD features                         |
| Window size  | 20 events                                                                |
| Parameters   | 40,097                                                                   |
| Threshold    | 0.01 (selected on validation set; see below)                             |

## Dataset

| Property              | Value                                                                            |
| --------------------- | -------------------------------------------------------------------------------- |
| Dataset               | NSL-KDD (KDDTrain+, KDDTest+)                                                    |
| Source                | [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/nsl.html) |
| Total records         | ~125,973 (KDDTrain+)                                                             |
| Features              | 41 (3 categorical, 38 numeric)                                                   |
| Label strategy        | Last-event labelling — each window labelled by its final record's class          |
| Sequence construction | Sliding window (stride 1) over shuffled records within each split                |

## Sequence Construction — Important Limitation

NSL-KDD does not contain temporal ordering, timestamps, or session identifiers.
Each row is an independent network connection record, deduplicated from KDD Cup '99.

Sequences of 20 records are constructed by sliding a window over shuffled
(seed=42) records within each split. The resulting windows are synthetic —
they do not represent real temporal sessions observed on a network.

The LSTM therefore learns feature-space co-occurrence patterns, not true
temporal dynamics. This serves as a proof-of-concept that the architecture
works for sequence classification. Production deployment should retrain on
temporally-ordered data from the actual Wazuh/collector pipeline.

## Training

| Parameter          | Value                                                               |
| ------------------ | ------------------------------------------------------------------- |
| Split strategy     | Stratified shuffle (seed=42): 60% train / 20% validation / 20% test |
| Preprocessing      | LabelEncoder (categoricals) → StandardScaler (all features)         |
| Leakage prevention | Encoders and scaler fitted on training split only                   |
| Batch size         | 64                                                                  |
| Optimizer          | Adam (lr=0.001)                                                     |
| Loss               | binary_crossentropy                                                 |
| Early stopping     | patience=5 on val_loss                                              |
| Checkpointing      | Best val_loss model saved                                           |
| Class weighting    | Computed from training label distribution                           |

## Results

Evaluated on the held-out test set (25,176 windows) using the threshold
selected on the validation set. The test set was used exactly once.

| Metric    |  Value |
| --------- | -----: |
| Accuracy  | 0.9645 |
| Precision | 0.9297 |
| Recall    | 0.9991 |
| F1        | 0.9632 |
| FPR       | 0.0657 |
| TP        |  11704 |
| TN        |  12577 |
| FP        |    885 |
| FN        |     10 |

```
FPR = 6.57% ≤ 10%: PASS
```

## Threshold Selection

Threshold selected on the **validation set** by sweeping 0.01–0.99 and
choosing the lowest threshold (highest recall) where FPR ≤ 10%. The selected
threshold of **0.01** was then locked and applied exactly once to the held-out
test set.

The low threshold (0.01) produces very high recall (0.9991) at the cost of
increased false positives (FPR 6.57%). This is an intentional trade-off for
a security detection context where missed attacks are more costly than false
alarms.

## Local Integration Test

The following is an **integration test** of the inference pipeline using
synthetic data. It is **not** a measure of model accuracy on real-world data.

**Setup**: 20 synthetic Heimdall `Alert`-like objects, cycling through severity
levels (info → low → medium → high → critical), each with a distinct source IP,
common destination IP, and `tcp` decoder. Processed through
`alert_to_features()` → `preprocess_event()` → `SlidingWindowBuffer` →
`LSTMDetector.predict_sequence()`.

**Result**:

| Field         | Value        |
| ------------- | ------------ |
| Prediction    | anomaly      |
| Anomaly prob. | 0.9244       |
| Benign prob.  | 0.0756       |
| Model family  | lstm_nslkdd  |
| Model version | v1.0         |
| Alert ID      | synthetic-20 |

The result confirms that the full inference pipeline loads correctly and
executes end-to-end. The prediction reflects the model's behaviour on synthetic
SIEM metadata, not on real network traffic.

LSTM model has been trained on the specified dataset successfully.
Pytests specific to each scenario have all passed, albeit a few with warnings mostly related to module versions. Can be skipped for now, and locked down before shipping to deployment, as part of the final verification and end-to-end testing phase.
Git LFS has successfully committed the model file.
Model has been validated against dummy logs on the Linux machine.

## Limitations

1. **Synthetic sequences**: Windows are artificial groupings of shuffled
   records, not real temporal sessions.

2. **Feature domain mismatch**: NSL-KDD features are derived from packet-level
   connection records. Heimdall processes SIEM alerts and system logs.
   `alert_to_features()` is a best-effort adapter — the majority of NSL-KDD
   features (byte counts, error rates, host statistics) cannot be derived from
   real Heimdall events and are padded with zeros.

3. **Last-event labelling**: Each window is labelled by its final event.
   The model predicts whether the current observation is anomalous given recent
   context, not whether the entire sequence contains an attack.

4. **Dataset age**: NSL-KDD is derived from 1998 DARPA data. Attack patterns
   have evolved substantially; the model should not be expected to detect
   modern attacks without retraining on current traffic.

5. **Binary classification only**: Predicts benign vs. anomaly. Does not
   distinguish attack types (DoS, Probe, R2L, U2R).
