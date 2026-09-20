# Evaluation results

Generated `2026-09-20T13:57:32+00:00` by `scripts/run_evaluation.py`. Every figure below is produced by that script against the local models and processed splits; nothing is hand-entered.

**Environment** — Python 3.11.9, Linux-7.0.0-31-generic-x86_64-with-glibc2.39, 16 CPUs. Inference on CPU.

## Headline results

| Dataset | Model | Records | Accuracy | FPR | FNR | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| NSL-KDD | LSTM | 2,783 | 0.9206 | 0.0674 | 0.0908 | 0.9347 | 0.9092 | 0.9218 |
| CICIDS2017 | CNN | 424,182 | 0.9980 | 0.0015 | 0.0039 | 0.9938 | 0.9961 | 0.9950 |

![Error rates by dataset](assets/evaluation/error_rates.png)

![Classification performance by dataset](assets/evaluation/metrics.png)

## Confusion matrices

**NSL-KDD** — LSTM

|  | Predicted attack | Predicted benign |
|---|---|---|
| **Actual attack** | 1,302 | 130 |
| **Actual benign** | 91 | 1,260 |

**CICIDS2017** — CNN

|  | Predicted attack | Predicted benign |
|---|---|---|
| **Actual attack** | 83,161 | 323 |
| **Actual benign** | 521 | 340,177 |

## Alert processing latency

Measured through the LangGraph investigation pipeline, using the per-node timings the orchestration layer already records — so these are the figures the running system reports, not a separate stopwatch.

| Stage | Samples | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |
|---|---|---|---|---|---|
| `ingest` | 200 | 0.020 | 0.022 | 0.027 | 0.043 |
| `detect` | 200 | 0.002 | 0.002 | 0.003 | 0.004 |
| `explain` | 200 | 0.001 | 0.001 | 0.002 | 0.002 |
| `reason` | 200 | 0.022 | 0.024 | 0.027 | 0.042 |
| `forensics` | 200 | 0.001 | 0.001 | 0.002 | 0.002 |
| `report` | 200 | 0.089 | 0.097 | 0.112 | 0.147 |
| `end_to_end` | 200 | 0.135 | 0.143 | 0.167 | 0.239 |

![Per-stage latency](assets/evaluation/latency.png)

> The `reason` stage uses a stubbed verdict, so the end-to-end figure of **0.14 ms p50** measures pipeline overhead, not model inference. A live Ollama call dominates this by three to four orders of magnitude; see *Known limitations*.

## Model inference cost

| Dataset | Records | p50 (ms/record) | p95 | p99 |
|---|---|---|---|---|
| NSL-KDD | 2,783 | 0.1900 | 0.9210 | 0.9210 |
| CICIDS2017 | 424,182 | 0.3530 | 0.3790 | 0.4050 |

Batched inference, cost attributed evenly across each batch's rows — per-row timing would measure Python loop overhead rather than the model.

## Comparison against baselines

The acceptance criterion refers to *Table 2.1 of the report*, which is not present in this repository. The comparison below is therefore against baselines that **are** verifiable here: the metrics each model recorded at training time. Substitute the report's figures when available.

| Dataset | Metric | Recorded baseline | This run | Delta | Baseline source |
|---|---|---|---|---|---|
| CICIDS2017 | Accuracy | 0.9980 | 0.9980 | +0.0000 | models/cnn/test_metrics.csv |
| CICIDS2017 | Precision | 0.9938 | 0.9938 | -0.0000 | models/cnn/test_metrics.csv |
| CICIDS2017 | Recall | 0.9959 | 0.9961 | +0.0002 | models/cnn/test_metrics.csv |
| CICIDS2017 | F1 | 0.9948 | 0.9950 | +0.0001 | models/cnn/test_metrics.csv |

## Method

### Scaler rebasing

`scripts/preprocess.py` standardises each split with a scaler it fits itself. Each model was trained with a **different** scaler, fitted during training. On NSL-KDD the two differ by up to **18,091 in mean and 2,282,206 in scale**.

Feeding a processed parquet straight into a model therefore yields numbers that look entirely reasonable and mean nothing. Every loader here inverts the preprocessing scaler to recover raw units, then applies the model's own — exact for the `StandardScaler` both sides use. The NSL-KDD FPR below reproduces the 6.57% recorded for this model at training time, which is the check that the rebasing is right.

### Per-dataset notes

**NSL-KDD**

- rebased from the preprocessing scaler into the model's (41 features)
- split is a {'train': 0.7, 'val': 0.15, 'test': 0.15} random partition of the full corpus (seed 42), not the canonical KDDTest+ file
- sequence model: 2,783 windows of 20, labelled by last event
- decision threshold 0.01
- 8 trailing rows dropped: not enough for a full window
- the split is a random partition, so consecutive rows are not a real event sequence; windowing it is a structural approximation

**CICIDS2017**

- rebased from the preprocessing scaler into the model's (78 features)
- split is a {'train': 0.7, 'val': 0.15, 'test': 0.15} random partition of all weekdays (seed 42); the parquet carries no day column, so a Friday-only subset cannot be recovered from it
- decision threshold 0.5

## Known limitations

These are stated because the acceptance criteria ask for figures the available data cannot fully support. The numbers above are real; these caveats bound what they mean.

- The NSL-KDD split on disk is a 70/15/15 random partition of the full corpus (55,668 test records), not the canonical KDDTest+ file of 22,544 records the criterion names. KDDTest+ deliberately contains attack types absent from KDDTrain+, so results on a random partition are optimistic by comparison.
- The LSTM is a sequence model, but a random partition has no temporal order. Windowing it produces structurally valid input with no real sequence in it; the figure measures the model, not its behaviour on live traffic.
- The CICIDS2017 parquet carries no day column, so the Friday-only subset the criterion names cannot be recovered from it. The split covers all weekdays.
- Table 2.1 of the report is not in the repository, so the baseline comparison uses each model's own recorded training metrics instead.
- End-to-end latency uses a stubbed LLM verdict. A live Ollama call is the dominant cost in production and is not represented here.

## Reproducing

```bash
git lfs pull --include="data/processed/**"
python scripts/run_evaluation.py
```
