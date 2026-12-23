# SHAP / LIME explanation-quality evaluation (issue #136)

This document defines how Heimdall's explanations are evaluated, states the
targets **before** any results, and then reports the observed results of the
committed run separately. Metric definitions live in
[`src/xai/quality.py`](../src/xai/quality.py) (`METRIC_DEFINITIONS_VERSION =
"1.0.0"`); they were fixed before the evaluation was run and are not to be
changed to make a result pass.

* Runner: [`scripts/eval_xai_v2.py`](../scripts/eval_xai_v2.py)
* Colab notebook: [`notebooks/colab/05_xai_evaluation.ipynb`](../notebooks/colab/05_xai_evaluation.ipynb)
* Committed run: [`results/xai/20261017-issue136/`](../results/xai/20261017-issue136/)
  (`run_config.json`, `summary.json`, per-explainer JSON, per-sample JSON, `plots/`)
* Superseded: [`results/xai_eval.json`](../results/xai_eval.json) and
  `scripts/eval_xai.py` (10 synthetic flows centred on the training mean). These
  inputs are now a **smoke fixture only** (`smoke_synthetic.json`), never
  evaluation evidence.

```bash
python scripts/eval_xai_v2.py --mode all --data-root data          # full run
python scripts/eval_xai_v2.py --mode smoke                         # synthetic smoke fixture only
python -m pytest tests/xai                                         # metric, consistency, golden, provenance tests
```

The runner never downloads data or checkpoints. It refuses to run when an
input is missing, when a checkpoint or input-schema hash differs from
[`fixtures/golden/xai_golden_samples.json`](../fixtures/golden/xai_golden_samples.json)
(unless `--allow-hash-mismatch`, which is recorded), when a threshold was not
selected on validation data, or when any preprocessing-consistency check fails.

---

## 1. What is evaluated

| Model | Checkpoint | Preprocessor | Explainer | Held-out samples | Background / masking data |
|---|---|---|---|---|---|
| CNN (authoritative) | `models/cnn/cnn_cicids_best.pt` | processed-data `scaler.pkl` | `shap.GradientExplainer` | CICIDS2017 `test.parquet` (424,182 flows) | CICIDS2017 `val.parquet` |
| CNN (runtime) | `models/cnn/cnn_cicids.pt` | scaler bundled in the checkpoint | `shap.GradientExplainer` | same | same |
| LSTM (authoritative) | `models/lstm/lstm_threat_model_retrained.keras` | `models/lstm/scaler.pkl` + encoders | `lime.LimeTabularExplainer` | NSL-KDD `KDDTest+` (22,525 windows) | `KDDTrain+` windows |
| LSTM (runtime) | `models/lstm/lstm_threat_model.keras` | same | same | same | same |

"Authoritative" is the checkpoint behind the published detection results and
behind `threshold.json` (`checkpoint_sha256` field). "Runtime" is the file the
detectors load by default. They differ for **both** model families — see §5.

Samples are drawn per stratum (seed 42): `benign_correct`,
`benign_misclassified`, `attack_correct`, `attack_missed`, and `borderline`
(the 2 % of samples closest to the decision threshold). A stratum may be
smaller than requested when the model produces few such cases (the
authoritative CNN has only 4 false negatives in the whole test split).
Thresholds come from `threshold.json`, which was selected on validation data;
the test split is used only for evaluation. Backgrounds and masking baselines
come from validation (CICIDS2017) or training (NSL-KDD) data, never test.

**LSTM scope.** Windows are 20 consecutive `KDDTest+` records labelled by the
last record. NSL-KDD has no timestamps, so this evaluates explanation quality
on NSL-KDD-shaped inputs; it does **not** establish real temporal detection
performance on live telemetry.

---

## 2. Preprocessing consistency (gate)

[`src/xai/consistency.py`](../src/xai/consistency.py) runs before any metric
and aborts the run on failure. The detectors and explainers now share one
implementation (`CNNDetector.raw_matrix` / `scale_batch`; the LIME
`predict_fn` and `LSTMDetector.predict_proba_windows` call the same model).

| Check | CNN / SHAP | LSTM / LIME |
|---|---|---|
| Feature count and order | checkpoint columns = scaler = expected schema | `feature_config.json` = scaler = `NSL_KDD_FEATURE_NAMES` |
| Preprocessing / scaling | explainer scaling ≡ detector scaling (max abs diff ≤ 1e-6) | inverse-scaled values re-scale to the model input |
| Input dimensionality | `(n, 1, 78)` | `(20, 41)` windows |
| Checkpoint identity | loaded SHA-256 = file on disk = pinned hash | same |
| Prediction consistency | `predict_features` (API, through the #134 mapping layer) = batch scoring = explainer's model call (≤ 1e-4; float32 single-row vs batched kernels differ by ~1e-5) | `predict_sequence` = `predict_proba_windows` = LIME `predict_fn` (≤ 1e-4) |
| Attribution mapping | names cover the checkpoint columns; values are the raw inputs | flat index ↔ (timestep, feature) round-trips; aggregation sums 20 timesteps per base feature |

Golden-sample tests ([`tests/xai/test_xai_golden_samples.py`](../tests/xai/test_xai_golden_samples.py))
pin checkpoint and schema hashes and the exact model output for fixed inputs
for both model families and all four checkpoints.

---

## 3. Metric definitions (pre-registered, v1.0.0)

**Stability.** Mean pairwise Jaccard similarity of the top-*k* feature sets
across *R* repeated explanations of the same input, each with a different
explainer seed (`seed*1000 + run`), so the metric measures sampling
variability rather than fixed-seed reproducibility. Ranking is by |attribution|
descending; ties go to the lower feature index, so exactly *k* features are
always selected. CNN: *k* = 10, *R* = 5. LIME: *k* = 5 base features (after
aggregating 20 timesteps) and *k* = 10 window cells, *R* = 5.

**Faithfulness (deletion / insertion).** Features are ordered by attribution
toward the predicted class. At fractions 0, 0.01, 0.02, 0.05, 0.1, 0.15, 0.2,
0.3, 0.4, 0.5, 0.6, 0.8, 1.0 of the features, deletion replaces the top prefix
by the masking baseline; insertion restores it from the input into the
baseline. The model's predicted-class score is recorded at every step — CNN:
the logit and the probability; LSTM: the log-odds. Each curve is summarised by
its trapezoid AUC and compared with the mean of 10 random feature orders:
`deletion_gap = random AUC − attribution AUC`, `insertion_gap = attribution AUC
− random AUC`. Positive gaps mean the explanation's order moves the model
faster than chance. LIME is evaluated at cell level (the 820 window cells it
actually ranks), not the aggregated 41 features.

**Masking baselines (controls).** `mean` (training mean, 0 in scaled space),
`median` (per-feature median of the background) and `background` (real
background rows, averaged over 5 draws). For each baseline the run records the
share of replacement values inside the background's observed range and,
for features that are integral in raw units (counts, flags, ports), the share
of replacements that are integral.

**Other.** Runtime per explanation (mean, p95), failure rate, share of
explained samples with a saturated probability (≥ 1−1e-6 or ≤ 1e-6).

---

## 4. Targets (fixed before running)

| Quantity | Target |
|---|---|
| SHAP stability, mean pairwise Jaccard (top-10) | ≥ 0.70 (the threshold used by the superseded evaluation) |
| LIME stability, mean pairwise Jaccard (top-5 base features) | ≥ 0.70 |
| Deletion gap, insertion gap | > 0 for every masking baseline, on the logit / log-odds score |
| Consistency checks | all pass |
| Explanation failure rate | 0 |

No target is lowered after seeing results; failures are reported as failures.

---

## 5. Findings about what is being explained

These were found by the consistency and provenance checks. They are reported
here because they change how every number below should be read.

1. **Runtime checkpoints differ from the authoritative ones, for both
   families.** `CNNDetector` loads `cnn_cicids.pt` (sha256 `c643dc3c…`) by
   default, but `threshold.json` and `results/cnn/authoritative_result.json`
   belong to `cnn_cicids_best.pt` (`daf4f3e9…`). `LSTMDetector` loads
   `lstm_threat_model.keras` (`584f49af…`), the original near-chance model
   (KDDTest+ ROC-AUC 0.5418; at the shipped threshold every window is flagged as
   an anomaly). Its `threshold.json` belongs to `lstm_threat_model_retrained.keras`
   (`d75f0203…`). The runtime detectors therefore apply a threshold calibrated
   for a different model. `run_config.json` records
   `threshold.checkpoint_matches = false` for both runtime configurations.
   This PR does not switch the runtime defaults. That is a deployment decision,
   and it changes detection behaviour, so it is flagged for maintainers instead.
   **Update (2026-12-23):** `LSTMDetector` now loads
   `lstm_threat_model_retrained.keras` by default, so the LSTM half of this
   finding is resolved. The CNN half still stands. The tables in this document
   record the runs as they were made, before that change.
2. **The CNN runtime checkpoint bundles a different scaler** from the
   processed-data `scaler.pkl` that the authoritative checkpoint was evaluated
   with. The authoritative configuration (`cnn_cicids_best.pt` + `scaler.pkl`)
   reproduces the published confusion matrix exactly (TP 83,480 / FP 19,572 /
   FN 4 / TN 321,126). The retrained LSTM, loaded through the detector's own
   preprocessing, gives KDDTest+ ROC-AUC 0.9501. The published figure is
   0.9503, and the confusion matrix differs by at most 7 of 22,525 windows.
3. **The original LSTM is degenerate.** It flags every window, so its
   `benign_correct` and `attack_missed` strata are empty. Any explanation of
   that model explains a constant decision.

---

## 6. Observed results (run `20261017-issue136`)

Inputs: 424,182 CICIDS2017 test flows, a 20,000-row validation background,
and 22,525 KDDTest+ windows with a KDDTrain+ background. Settings: seed 42,
8 samples per stratum (4 for runtime configurations), *R* = 5,
SHAP `nsamples` 200, LIME 1,000 samples. All checkpoint and schema hashes matched the pinned
fixture. All consistency checks passed for all four configurations. The
explanation failure rate was 0 everywhere. Bracketed ranges are 95 % bootstrap
CIs over explained samples (`confidence_intervals.json`). Wall time was 22 minutes
on 2 CPU cores. Inverse-transformed CICIDS2017 rows are snapped back to
their raw values (integers within 1e-6, |x| < 1e-9 → 0; max change 1.2e-7)
so that they pass the telemetry mapping layer's validation (#134).

### 6.1 CNN / SHAP (`shap.GradientExplainer`, real validation background)

| | Authoritative (36 samples) | Runtime (20 samples) | Target | Met? |
|---|---|---|---|---|
| Stability, mean Jaccard top-10 | **0.346** [0.316, 0.378] | 0.326 [0.288, 0.370] | ≥ 0.70 | **No** |
| Deletion gap, logit — mean baseline | 5.22 [−0.03, 10.91] | 3.92 [−6.43, 14.62] | > 0 | Auth. yes (CI touches 0) / runtime yes (CI spans 0) |
| Insertion gap, logit — mean baseline | 2.54 [−1.96, 7.06] | **−0.20** [−7.84, 7.26] | > 0 | Auth. yes (CI spans 0) / **runtime no** |
| Deletion gap, logit — median baseline | 4.51 [1.55, 7.53] | 6.31 [3.35, 9.45] | > 0 | Yes |
| Insertion gap, logit — median baseline | 8.80 [4.46, 13.53] | 11.76 [6.25, 18.21] | > 0 | Yes |
| Deletion gap, logit — background baseline | 5.63 [3.18, 8.24] | 7.22 [4.96, 9.76] | > 0 | Yes |
| Insertion gap, logit — background baseline | 7.24 [4.37, 10.04] | 8.45 [4.64, 12.20] | > 0 | Yes |
| Share of samples with deletion gap > 0 (background) | 0.78 | 0.95 | — | — |
| Runtime per explanation (mean / p95) | 0.20 s / 0.23 s | 0.20 s / 0.22 s | — | — |
| Explained samples with saturated probability | 47 % | 45 % | — | — |

On the probability scale every gap is small (≤ 0.09), and the mean-baseline
insertion gap is ≈ 0. Nearly half of the explained samples sit at a probability of
≤ 1e-6 or ≥ 1−1e-6, so moving any feature barely changes the probability.
The logit scale is the informative one; both are recorded.

**Masking-baseline validity (CNN).** `median` and `background` replacements
are always within the observed range and integral where the raw feature is
integral (29 such features in the background sample). The `mean` baseline puts
10 % of values outside the observed range and makes only 31 % of
integral-feature replacements integral. In other words, it builds
flows that cannot occur (fractional packet counts and flag counts). This is
why its curves are the noisiest.

**Verdict.** The SHAP explanations are **faithful**: removing features in
attribution order lowers the predicted-class logit much faster than a random
order, with realistic baselines and CIs clear of 0. They are **not stable**:
across explainer seeds the top-10 feature sets overlap at a mean Jaccard of
about 0.35, against a target of 0.70. Only the top few features should be read as signal.

### 6.2 Diagnosis of the old result (stability 0.236, faithfulness Δ −0.027)

Each candidate cause was tested in isolation, on one fixed set of held-out
samples (`shap_diagnosis.json`, authoritative checkpoint):

| Candidate cause | Evidence | Conclusion |
|---|---|---|
| Incorrect preprocessing / wrapper mismatch | All consistency checks pass. Explainer scaling and the detector's scaling are bit-identical. Predictions match to 1e-5. | **Not the cause** now. Explainer and detector now share one preprocessing path, and golden tests pin it. |
| Inappropriate background | Synthetic N(0,1) background: stability 0.19. Real validation background (same `nsamples`): 0.31. | **Contributes.** In the synthetic background, 41 % of the values in non-negative features are negative. |
| Invalid / unrealistic perturbations | 100 % of the old smoke flows contain a negative value in a feature that is never negative in real data. The mean baseline yields non-integral counts. | **Contributes**, mostly to faithfulness. |
| Probability saturation | 73 % of test flows have P(attack) ≤ 1e-6 and 9 % ≥ 1−1e-6. The median logit is −33.7. | **Main cause of the negative Δ.** The old metric was a probability drop after ablating the top 5 features. On a saturated model that drop is ~0 whatever the order. |
| Too few samples (`nsamples`) | Stability 0.25 at 50, 0.31 at 200, 0.43 at 1,000. Runtime 0.05 s, 0.20 s, 0.95 s per explanation. | **Main cause of low stability.** Stability rises with `nsamples` but is still < 0.70 at 5× the cost. |
| Sampling variability | Fixed `rseed`: max abs attribution difference 0.0. Different seeds: the Jaccard values above. | Variability comes entirely from expected-gradients sampling (`GradientExplainer`), not from nondeterminism elsewhere. |
| Alternative explainer | `shap.DeepExplainer` fails on this CNN: `RuntimeError` in SHAP's PyTorch DeepLIFT handler (tensor size mismatch at the pooling/flatten layers). | Not usable without changing the model. Recorded as a finding. |
| Additivity | Mean \|Σφ − (f(x) − E f)\| = 0.137 (probability units), max 0.431. | Expected for an expected-gradients approximation. Reported, not hidden. |

### 6.3 LSTM / LIME (reported separately; no conclusion carries over from SHAP)

| | Authoritative, retrained (40 samples) | Runtime, original (12 samples) | Target | Met? |
|---|---|---|---|---|
| Stability, top-5 base features (20 timesteps aggregated) | **0.126** [0.061, 0.208] | 0.267 [0.261, 0.274] | ≥ 0.70 | **No** |
| Stability, top-10 window cells | 0.534 [0.498, 0.580] | 0.039 [0.037, 0.042] | (reported) | — |
| Deletion gap, log-odds — mean baseline | **−0.77** [−1.50, −0.00] | −0.01 | > 0 | **No** |
| Insertion gap — mean baseline | −0.31 [−1.01, 0.39] | −0.02 | > 0 | **No** |
| Deletion gap — median baseline | 3.14 [2.32, 4.00] | 0.03 | > 0 | Yes |
| Insertion gap — median baseline | 2.58 [1.95, 3.22] | 0.04 | > 0 | Yes |
| Deletion gap — background baseline | **−0.18** [−0.79, 0.45] | −0.00 | > 0 | **No** |
| Insertion gap — background baseline | −0.19 [−0.84, 0.42] | −0.02 | > 0 | **No** |
| Runtime per explanation (mean / p95) | 0.46 s / 0.67 s | 0.48 s / 0.67 s | — | — |

Sample-count sensitivity (authoritative LSTM, 10 samples, *R* = 3,
`lime_sample_sensitivity.json`):

| LIME samples | 500 | 2,000 | 5,000 |
|---|---|---|---|
| Base-feature stability | 0.04 | 0.16 | 0.29 |
| Cell stability | 0.43 | 0.82 | 0.78 |
| Runtime / explanation | 0.31 s | 0.67 s | 1.41 s |
| Deletion gap, background | −0.55 | −0.63 | −0.60 |

**Index mapping is correct.** Flat-index round-trips and the aggregation tests
pass, and re-scaling the inverse-scaled attribution values reproduces the model
input exactly. The weak result is a property of the explanations, not a mapping
bug.

**Verdict.** LIME on the LSTM is **neither stable nor faithful under realistic
masking**. The ranking of individual window cells becomes reasonably stable at
≥ 2,000 samples. Summing 20 signed, noisy cell weights into a per-feature score,
however, gives an unstable top-5. With real background windows, deleting cells in
LIME order does not lower the anomaly log-odds faster than random. Only the median
baseline shows a positive gap. LIME's local linear surrogate, over 820
correlated cells, does not capture what this LSTM responds to. The analyst-facing
LIME narrative should be treated as **unvalidated**.

The runtime (original) LSTM numbers are uninformative: the model's output barely
moves under any perturbation (gaps ≈ 0), consistent with a degenerate classifier.

### 6.4 Smoke fixture

The old synthetic training-mean flows are still run
(`smoke_synthetic.json`). Stability was 0.146 and the faithfulness Δ was ≈ 0. They show only
that the pipeline executes, and they are not evidence.

---

## 7. Provenance and failed explanations

Every `ThreatClassification` carrying an explanation now has an
`explanation_provenance` ([`src/models/threat_classification.py`](../src/models/threat_classification.py)):
`status` (`ok` / `failed`), `failure_reason`, `model_family`,
`model_version`, `checkpoint_sha256`, `input_hash` (SHA-256 of the exact
scaled float32 model input), ordered `feature_names`, `explainer`,
`explainer_config` (seed, sample counts, background source and size),
`evaluation_context` and `generated_at`.

An explainer exception no longer propagates, and it no longer produces an empty
list that would read as "no feature mattered". The detector returns no
attributions with `status = failed` and the reason. The `explain` node then
skips the explanation (`"explanation failed: …"`), falling back to the other
model's explanation if that one succeeded. The terminal renderer shows "Explanation
unavailable (… failed: …)" instead of a chart, and
`ThreatClassification.explanation_usable` is `False`. A failed explanation
therefore never reaches the investigation report as supporting evidence. These
paths are covered in [`tests/xai/test_xai_quality_eval.py`](../tests/xai/test_xai_quality_eval.py)
and [`tests/xai/test_lime_quality.py`](../tests/xai/test_lime_quality.py).

---

## 8. Limitations

* The sample sizes are small: 36 or 40 explained samples per authoritative configuration
  (fewer for runtime). The CIs above are wide for the mean-baseline curves. The
  metric code and runner scale to larger runs (`--per-stratum`) on Colab.
* The CNN `attack_missed` stratum holds only 4 samples, because the model has only 4 false
  negatives in 424,182 test flows.
* NSL-KDD windows are consecutive records, not sessions or time-ordered
  telemetry. The LIME results describe explanation behaviour on NSL-KDD-shaped
  inputs only.
* Deletion and insertion curves perturb inputs in scaled space, with replacements
  from a baseline. Even the `background` baseline breaks dependencies between
  features (e.g. byte counts vs. packet counts), so some curve points lie
  off the data manifold. Validity is reported per baseline for that reason.
* `GradientExplainer` is an approximation. Its additivity error is reported above.
  `DeepExplainer` could not be evaluated on this architecture.
* No detector was retrained and no metric was changed after seeing results.
  Improving these explanations, for example by switching the SHAP explainer to
  `nsamples ≥ 1000`, using a different explainer for the LSTM, or calibrating the
  CNN to reduce saturation, is follow-up work. Any such change needs a new run
  against the same pre-registered targets.
