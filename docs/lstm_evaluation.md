# LSTM evaluation: authoritative evidence and claim boundary

This document is the **single source of truth** for every LSTM performance claim
in this repository. Any number quoted elsewhere — README, release notes, the
research write-up, a slide — must either match
[`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json)
or be labelled as superseded.

The evaluation separates a saved-model **benchmark** from
deployment-representative **temporal** evaluation. These are different claims.
This repository currently supports only the first.

---

## 1. Summary

| | |
|---|---|
| **Evaluation mode** | `nsl_kdd_benchmark_only` |
| **Claim scope** | `benchmark_only` |
| **Dataset** | NSL-KDD `KDDTest+` — full canonical held-out corpus, 22,544 records |
| **Sequences evaluated** | 22,525 windows (size 20, stride 1) |
| **Checkpoint** | `models/lstm/lstm_threat_model.keras` |
| **Preprocessing** | the deployed transform (`models/lstm/label_encoders.pkl` → `models/lstm/scaler.pkl`) |
| **Temporal evaluation performed?** | **No** — NSL-KDD has no timestamps |
| **Temporal generalization demonstrated?** | **No** |

Reproduce from a clean checkout:

```bash
scripts/download_datasets.sh --dataset nslkdd
python scripts/eval_lstm.py --config configs/lstm_eval.yaml
```

Raw corpora are gitignored, so the download step is required once per
checkout; after that the evaluation is a single command.

---

## 2. Dataset provenance and temporal limitations

### Provenance

`data/raw/nslkdd/KDDTest+.txt` is the published held-out test partition of
NSL-KDD (Canadian Institute for Cybersecurity, University of New Brunswick),
checked into this repository. NSL-KDD derives from the 1998 DARPA / KDD Cup 99
network intrusion simulation. Its records are **aggregated connection
summaries**, not raw packets and not live deployment telemetry.

| Property | Value |
|---|---|
| Records | 22,544 |
| Benign / attack | 9,711 / 12,833 |
| Features | 41, from `src/detection/feature_extraction.py::NSL_KDD_FEATURE_NAMES` |
| Categorical features | `protocol_type`, `service`, `flag` |
| Label column | attack name, mapped to binary (`normal` → 0, everything else → 1) |
| Timestamps | **none** |

`KDDTest+` also contains 17 attack categories that never appear in
`KDDTrain+`, which is the point of the NSL-KDD test partition: it measures
behaviour on novel attacks rather than memorised ones.

### Why this corpus, and why it is leakage-safe

The checkpoint ships with its own fitted preprocessing artifacts. Their
statistics identify the corpus they were fitted on:

- `models/lstm/scaler.pkl` feature means match `KDDTrain+` (for example
  `protocol_type` mean 1.0532 against 1.0532 for `KDDTrain+`), not the
  200-row sample under `data/processed/nslkdd/`.
- The fitted `service` encoder holds 68 classes — exactly `KDDTrain+`'s 70
  distinct services minus two values that occur in 3 rows in total.

The evidence is therefore that the checkpoint was fitted on `KDDTrain+` (or a
split of it), which makes `KDDTest+` a genuinely disjoint held-out corpus. This
is inferred from artifact statistics, **not** from a recorded training manifest:
no training run manifest is checked in, so the provenance chain is
evidence-based rather than certified. See *Limitations*.

### Checkpoint identity and a Git LFS hazard

`models/lstm/lstm_threat_model.keras` is declared Git LFS-tracked in
`.gitattributes`, but its history shows it has been replaced twice outside that
mechanism:

| Commit | Effect on the file |
|---|---|
| `a52a91f` | Real 521,091-byte model added through Git LFS |
| `4fd56d4` | Replaced by the 131-byte LFS **pointer**, committed as an ordinary blob |
| `0461046` | Replaced by a **193,648-byte real Keras binary**, committed directly, bypassing LFS |

The checkpoint on `main` today is therefore the 193,648-byte model,
SHA-256 `584f49af…`, and `git lfs` reports
`Encountered 1 file that should have been a pointer, but wasn't` on checkout.
The authoritative result is generated against that model — the one the
repository actually ships.

This matters beyond tidiness. A checkout whose LFS state differs from another's
yields a *different model under the same path*, so two people can run the same
command and get different metrics. The artifact therefore records
`checkpoint_sha256`, and `tests/evaluation/test_lstm_evaluation.py` asserts that
the checkpoint on disk is the one the artifact was generated from, skipping only
when the file is an unfetched LFS pointer and there is nothing to compare.

Note also that the 193 KB checkpoint arrived in a commit titled "fix the agent
error", with the preprocessing artifacts (`scaler.pkl`, `label_encoders.pkl`,
`feature_config.json`) left unchanged. Its input shape `(20, 41)` matches, and
it is evaluated through those artifacts, but **no record ties this checkpoint to
a training run**. That is a provenance gap in the repository, not something this
evaluation can close.

### Temporal limitations

NSL-KDD rows carry no event timestamp and no stable session chronology. Row
order is file order. Sorting or windowing it cannot reconstruct time, so
windows built over it form a **sequence-classification benchmark**, not a
temporal deployment evaluation.

The other corpora in this workspace do not close that gap for *this* model:

| Corpus | Timestamps | Usable for the LSTM? |
|---|---|---|
| NSL-KDD | None | Yes — but benchmark-only, as above |
| UNSW-NB15 (`data/raw/unswnb15/`) | Yes (`Stime` / `Ltime`, epoch seconds, in the raw CSVs) | No — 47-column schema, incompatible with the LSTM's 41 NSL-KDD features, and no checkpoint is trained on it |
| CICIDS2017 (`data/raw/cicids2017/`) | No timestamp column in the distributed ML-ready CSVs | No — 78 flow features, consumed by the CNN |

So timestamped data exists in the workspace, but none of it is timestamped
telemetry *in the LSTM's feature schema*. That is the precise reason temporal
evaluation is not performed, and it is recorded here rather than papered over
with a synthetic time axis.

---

## 3. Evaluation methodology

### Preprocessing

Evaluation applies the **same transform the deployed detector applies**
(`src/detection/preprocessing.py::preprocess_event`): fitted `LabelEncoder`s for
the three categorical columns, then the fitted `StandardScaler`. The script's
vectorised implementation is bit-identical to the per-event runtime path.

This matters. Scaling evaluation data with any *other* fitted scaler puts the
inputs in a different space from the one the checkpoint was trained in, and the
resulting metrics describe nothing at all. A previous iteration of this
evaluation did exactly that — see *Resolution of earlier results*.

Policies, all declared in `configs/lstm_eval.yaml`:

- **Missing values** — `missing_value_policy: fail`. Evaluation never imputes.
- **Non-finite values** — hard error.
- **Unseen categoricals** — fall back to the runtime default, exactly as
  deployment does, and the fallback count is recorded in the artifact
  (0 for `KDDTest+`).
- **Random seed** — 42, applied to `random`, `numpy` and TensorFlow.

### Sequence construction

| Parameter | Value |
|---|---|
| Window size | 20 events |
| Stride | 1 |
| Window label | label of the final event (`last_event`) |
| Minimum events for inference | 20 |
| Windows crossing a split boundary | **not permitted** |

22,544 records at window 20 / stride 1 yield 22,525 windows.

### Splitting, and how leakage is prevented

```text
Earlier events
      ↓
   Training
      ↓
Validation period
      ↓
     Test
      ↓
Later unseen events
```

When `dataset.timestamp_column` names a real column, the evaluator parses it as
UTC, stable-sorts the corpus, and partitions it 70 / 15 / 15 in time. **Windows
are built independently inside each partition**, so no window spans a boundary
and no future event can inform a past one. `allow_windows_across_split_boundaries`
is validated to be `false`; setting it `true` is rejected by the config loader.

When no timestamp column exists, the fallback is permitted **only** for the
explicitly configured NSL-KDD benchmark, emits a warning, and stamps the
artifact `benchmark_only`. Any other dataset without timestamps is a hard error,
so a deployment corpus can never be silently downgraded into a benchmark while
keeping a temporal-sounding label.

Both behaviours are covered by tests in
`tests/evaluation/test_lstm_evaluation.py`, including the chronological path
that NSL-KDD itself cannot exercise.

---

## 4. Results

From `results/lstm/authoritative_result.json`, 22,525 sequences, decision
threshold 0.01 (read from `models/lstm/threshold.json`):

| Metric | Value |
|---|---|
| Accuracy | 0.5693 |
| Precision | 0.5693 |
| Recall | 1.0000 |
| F1 | 0.7256 |
| False positive rate | 1.0000 |
| False negative rate | 0.0000 |
| ROC-AUC | 0.5418 |
| PR-AUC | 0.6065 |

| Confusion matrix | |
|---|---|
| TP | 12,824 |
| TN | 0 |
| FP | 9,701 |
| FN | 0 |

| Latency (single-sequence, 200 sampled windows after warm-up) | |
|---|---|
| Average | 44.84 ms |
| P50 | 43.26 ms |
| P95 | 52.78 ms |
| Throughput (batched, batch size 256) | 3,810 sequences/s |

Latency percentiles are measured one window at a time so they describe real
single-request inference. Throughput is measured over the batched pass. Both are
properties of this host and runtime, not a service-level guarantee.

Classification metrics are deterministic and reproduce exactly at seed 42. The
latency figures above are from the recorded run and move by a few milliseconds
between runs and across machines; always read them from the artifact rather
than quoting this table.

### Reading these numbers honestly

**The checkpoint barely discriminates on this corpus.** Three facts say so:

1. **ROC-AUC is 0.5418** — only marginally above the 0.5 chance line. ROC-AUC is
   threshold-free, so this measures the ranking the model produces, independent
   of where the cut-off sits. There is a weak signal here, not a usable one.
2. **Output scores span 0.388–0.527** with a standard deviation of 0.019. The
   model emits nearly the same probability for every input, and its *maximum*
   score over 22,525 windows is 0.527.
3. **At the shipped threshold of 0.01, every window is labelled an attack.**
   Since the lowest score produced is 0.388, a 0.01 threshold cannot separate
   anything. Recall 1.0 and FNR 0.0 are therefore vacuous — a constant "attack"
   classifier scores identically — and the FPR of 1.0 is the same fact stated
   the other way. The threshold in `models/lstm/threshold.json` is badly
   miscalibrated for this checkpoint.

Accuracy of 0.5693 is simply the attack base rate of the corpus (12,824 /
22,525). It should not be read as 57% of anything being correctly identified.

This is reported rather than tuned away. The purpose of this issue is the
strongest *defensible* evaluation, not the most impressive number. The
checkpoint is a demo-grade artifact; raising its quality is model work, out of
scope here, and no threshold search or metric selection in this document would
change what ROC-AUC 0.5418 means.

### 4.2 Retrained LSTM checkpoint evaluation and calibration

Following the diagnostic trigger (`val_roc_auc < 0.60`), a retrained 2-layer LSTM model (`models/lstm/lstm_threat_model_retrained.keras`, SHA256: `d75f0203e3c1ca00...`) was trained on deduplicated `KDDTrain+` with early stopping and calibrated strictly on the validation partition under false-positive rate budget $FPR \le 0.095$.

Threshold calibration details (`models/lstm/threshold.json`):
- **Calibrated Decision Threshold**: `0.018148` (derived via `max_recall_at_fpr_budget` with budget `0.095` on validation partition)
- **Validation Metrics at Threshold**: Recall `0.9987`, FPR `0.0787`, ROC-AUC `0.9996`, PR-AUC `0.9996`

Authoritative held-out test evaluation (`results/lstm/retrained_authoritative_result.json`, evaluated once on `KDDTest+`, 22,525 sequences):

| Metric | Shipped Checkpoint | **Retrained Calibrated Model** |
|---|---|---|
| **ROC-AUC** | 0.5418 | **0.9503** |
| **PR-AUC** | 0.6065 | **0.9547** |
| **Accuracy** | 0.5693 | **0.8570** |
| **Precision** | 0.5693 | **0.9440** |
| **Recall** | 1.0000 (degenerate) | **0.7959** |
| **F1** | 0.7256 | **0.8637** |
| **FPR** | 1.0000 | **0.0624** (6.24% $\le$ 9.5% budget) |
| **FNR** | 0.0000 | **0.2041** |
| **Degenerate Classifier?** | **Yes** (TN=0) | **No** (TP=10,207, TN=9,096) |

Confusion Matrix on `KDDTest+`:
- **TP**: 10,207
- **FP**: 605
- **TN**: 9,096
- **FN**: 2,617

The retrained checkpoint resolves the degenerate classification failure, achieving an operational false positive rate of **6.24%** (comfortably within the 9.5% SOC alert-fatigue budget) while raising ROC-AUC from near-chance (0.5418) to **0.9503**.

---

## 5. Benchmark comparison

| | Previous repository result | **Authoritative result** |
|---|---|---|
| Dataset | `data/processed/nslkdd/test.parquet` | `data/raw/nslkdd/KDDTest+.txt` |
| Records | 30 (from a 200-row sample) | 22,544 |
| Sequences | 11 | 22,525 |
| Preprocessing | scaler fitted on a 140-row sample; categoricals as pandas `cat.codes` | the deployed encoders + scaler shipped with the checkpoint |
| Input space matches the checkpoint? | **No** | Yes |
| Checkpoint | `f3b80b9b…` (superseded, 521 KB) | `584f49af…` (current `main`, 193 KB) |
| Accuracy / F1 | 0.4545 / 0.6250 | 0.5693 / 0.7256 |
| FPR | 1.0 | 1.0 |
| ROC-AUC | not reported | 0.5418 |
| P50 / P95 latency | 17.80 / 17.80 ms (identical — a batch average) | 43.26 / 52.78 ms (measured per sequence) |
| Claim scope | benchmark-only | benchmark-only |

The two runs are **not** two readings of the same quantity. The earlier one fed
the model data scaled by a different scaler, so its metrics described an input
distribution the checkpoint had never seen. Its sample was also far below the
1,000-sequence adequacy floor in `configs/release_validation.yaml`; the current
run clears it at 22,525.

Both remain benchmark-only. The larger corpus buys statistical power and a
valid input space; it does not buy a temporal claim.

### Sources of bias and known limitations

- NSL-KDD descends from a 1998 simulation. Its traffic mix does not represent
  contemporary enterprise networks.
- The LSTM's feature domain is NSL-KDD connection statistics, while Heimdall
  ingests SIEM and host events. An adapter that fills unsupported features does
  not close that domain gap.
- Window labels use the final event, so a window is "attack" if its last record
  is an attack regardless of the preceding 19.
- Row order in `KDDTest+` is arbitrary, so adjacent events in a window have no
  real sequential relationship. This bounds how much any *sequence* model can
  demonstrate on this corpus.
- Training provenance is inferred from artifact statistics, not certified by a
  checked-in training manifest.

---

## 6. Claim Scope Audit

```text
[Model Implemented] → [Benchmark Evaluated] → [Temporal Evaluation Performed] → [Temporal Generalization Demonstrated]
        ✅                      ✅                          ❌                                 ❌
```

Each arrow requires new evidence. Clearing one stage never advances the claim to
the next.

### What this evaluation DOES demonstrate

- The LSTM is **implemented** and loads, preprocesses and scores sequences
  through the same path the deployed detector uses.
- It has been **benchmark evaluated** on the full held-out NSL-KDD `KDDTest+`
  corpus — 22,525 windows — with a reproducible, leakage-safe, seeded procedure.
- Every reported metric is **traceable** to a dataset hash, checkpoint hash,
  config hash, evaluation-script hash and repository commit.
- Single-sequence inference latency on this host is **measured**, not estimated.
- On this benchmark the checkpoint **does not discriminate** between benign and
  attack sequences (ROC-AUC 0.5418).

### What this evaluation DOES NOT demonstrate

- ❌ **Temporal evaluation.** NSL-KDD has no timestamps. No chronological split
  was performed, because performing one would require inventing a time axis.
- ❌ **Temporal generalization.** Not demonstrated, and not demonstrable from
  any corpus currently in this repository.
- ❌ **Deployment performance.** These are not measured results on Heimdall
  production telemetry, SIEM alerts or host events.
- ❌ **Any production detection-rate, false-positive-rate or latency SLO.** Do
  not quote the numbers in section 4 as expected production behaviour.
- ❌ **That the sequence model benefits from sequence structure.** `KDDTest+`
  row order is arbitrary.

### What would be required to advance a stage

| Target stage | Required evidence |
|---|---|
| Temporal Evaluation Performed | A labelled corpus in the LSTM's feature schema carrying genuine event timestamps; set `dataset.timestamp_column` and re-run. The chronological code path already exists and is tested. |
| Temporal Generalization Demonstrated | The above, **plus** certified checkpoint training provenance proving the model never saw the test interval, **plus** deployment-representative telemetry rather than a re-split benchmark. |

---

## 7. Resolution of earlier results

`results/lstm/authoritative_result.json` is the **one authoritative LSTM
result**. All of the following are superseded and must not be cited:

| Artifact | Status |
|---|---|
| `results/lstm_metrics.json` | **Superseded.** Written by `scripts/retrain_lstm.py` from a different pipeline; lacks dataset/checkpoint provenance. |
| `results/lstm_eval.md` | **Superseded.** Reports a window count not reproducible from checked-in data. |
| LSTM metrics inside `results/system_authoritative_report.json` | **Derived, not independent.** `scripts/run_release_validation.py` invokes `scripts/eval_lstm.py` and copies its output. It is the system-level roll-up; this artifact is the LSTM source of truth. |
| The 11-window / 30-row benchmark produced before this issue | **Obsolete.** Superseded by the 22,525-sequence run; its inputs were scaled with a non-matching scaler (see section 5). |
| Historical "FPR below 9.5%" claims | **Unverified.** Not reproduced by current repository evidence; measured FPR at the shipped threshold is 1.0. |

Older results may stay in the tree for historical comparison, but they carry an
explicit superseded marker. If a number appears somewhere in this repository and
does not match this document, this document wins.

---

## 8. Reproduction and regression checks

Regenerate the authoritative artifact:

```bash
# once per checkout: raw datasets are not committed (.gitignore)
scripts/download_datasets.sh --dataset nslkdd

python scripts/eval_lstm.py --config configs/lstm_eval.yaml
```

If the corpus is missing, the script says so and names the download command
rather than falling back to a smaller dataset.

The script fails loudly rather than writing a questionable artifact. Before the
file is written it self-validates: required keys present, classification metrics
finite and within [0, 1], confusion matrix consistent with the sequence count,
threshold-free metrics valid, latency values finite and correctly ordered,
provenance fields populated, window/stride/shape/schema matching the config, and
claim scope consistent with the evaluation mode. Failures are logged and the
artifact is **not** written (exit code 2). The outcome is recorded in the
artifact's `validation` block.

Run the regression suite:

```bash
python -m pytest tests/evaluation/test_lstm_evaluation.py -q
```

These tests cover dataset availability, feature schema agreement with the
runtime pipeline, label mapping, window/stride configuration, boundary-safe
windowing, chronological split ordering and disjointness, model-artifact
validity, result schema, required metrics and NaN rejection.

They deliberately assert **no performance thresholds**. A pass means the
evaluation is correct and reproducible — not that the model is good.

### Evaluating a timestamped corpus later

Point `dataset.input_path` at the corpus, set `dataset.timestamp_column`, and
confirm `preprocessing.transform` matches how the checkpoint was fitted. The
evaluator will sort chronologically, split 70/15/15 in time, build windows
inside each partition, and stamp the artifact
`chronological_temporal_holdout`. Note that this still only reaches *Temporal
Evaluation Performed*; the generalization claim additionally needs training
provenance proving the checkpoint never saw the test interval.
