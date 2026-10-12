# Evaluation Methodology: Heimdall-CLI Threat Detectors

This document defines the formal methodology for evaluating and calibrating Heimdall's threat detection models: the LSTM sequence anomaly detector and the CNN network flow classifier.

---

## 1. Purpose & Scope

Heimdall-CLI operates as an autonomous Tier-1 SOC analyst agent. The machine learning layer provides rapid initial filtering of alerts and telemetry. Because SOC analysts depend on calibrated outputs to prioritize investigation queues, detector evaluation must adhere to strict reproducibility, leakage prevention, and class-imbalance safeguards.

---

## 2. Metric Definitions & SOC Operational Interpretation

All evaluation scripts follow the canonical positive class convention:
> **Positive Class = Attack (`label = 1`)**
> **Negative Class = Benign (`label = 0`)**

### 2.1 Confusion Matrix Orientation
- **True Positive (TP)**: Actual attack correctly classified as attack.
- **False Positive (FP)**: Benign activity incorrectly flagged as attack (causes analyst alert fatigue).
- **True Negative (TN)**: Benign activity correctly identified as benign.
- **False Negative (FN)**: Actual attack missed by the detector (causes security breach / undetected intrusion).

### 2.2 Formal Metrics
- **Accuracy**: `(TP + TN) / (TP + FP + TN + FN)`.
  *Limitation*: Highly deceptive under extreme class imbalance (e.g. 99% benign traffic allows a trivial dummy model to achieve 99% accuracy while catching 0% of intrusions).
- **Precision**: `TP / (TP + FP)`. Fraction of detector alerts that are genuine intrusions.
- **Recall (Detection Rate / TPR)**: `TP / (TP + FN)`. Fraction of true intrusions captured.
- **F1-Score**: Harmonic mean of Precision and Recall `2 * (P * R) / (P + R)`.
- **False Positive Rate (FPR)**: `FP / (FP + TN)`. Probability of alerting on benign traffic. In Heimdall, production FPR must stay within configured alert budgets (e.g. `FPR <= 0.095`).
- **False Negative Rate (FNR)**: `FN / (FN + TP) = 1 - Recall`. Miss rate.
- **ROC-AUC**: Area under the Receiver Operating Characteristic curve. Evaluates rank-ordering ability across all possible discrimination thresholds. Threshold-free metric.
- **PR-AUC**: Area under Precision-Recall curve. Crucial under heavy class imbalance where ROC-AUC can be overly optimistic due to large TN counts.

---

## 3. Data Split Policy & Leakage Prevention

### 3.1 Partitioning Strategies
- **NSL-KDD**:
  - `KDDTrain+.txt` is partitioned into **Train** (85%) and **Validation** (15%) splits, stratified by granular `attack_category`.
  - `KDDTest+.txt` serves as the held-out **Test** split.
  - Windows for the LSTM are strictly constructed *within* partitions; no window crosses partition boundaries.
- **CICIDS2017**:
  - Multi-split evaluation:
    1. **Split A**: Original 70/15/15 stratified split (reproducing baseline training notebooks).
    2. **Split B**: De-duplicated 70/15/15 stratified split.
    3. **Split C**: Grouped split (by capture day / capture source) when multi-file provenance exists.

### 3.2 Deduplication
Raw security datasets frequently feature automated scanners repeating identical packets millions of times. Exact duplicates between training and testing splits inflate benchmark performance artificially. Exact-match deduplication hashes rounded feature vectors (6 decimal places) and audits cross-split contamination.

### 3.3 Test-Set-Is-Touched-Once Rule (Guarded Evaluation)
The held-out test splits (`KDDTest+` and CICIDS2017 Test) must **never** be accessed for:
- Hyperparameter tuning
- Early stopping
- Threshold selection
- Feature selection

Evaluation on the test set occurs once on a frozen configuration. In execution notebooks, test evaluation cells are gated with explicit `CONFIRM_FINAL_TEST = True` flags and produce `test_evaluated.lock` locks.

---

## 4. Threshold Calibration

Models must not default blindly to an arbitrary `0.5` or unprovenanced `0.01` threshold:
1. **Primary Policy**: Highest-recall operating point subject to validation `FPR <= 0.095` (Heimdall's production alert budget).
2. **Secondary Policy**: Maximum F1-score on the validation Precision-Recall curve.
3. Threshold selection uses validation partitions exclusively.

---

## 5. Baselines Requirement

Every deep learning detector result must be paired with classical ML baselines evaluated on identical splits:
- **Majority-class dummy classifier** (predicts always-benign or always-attack base rate).
- **Logistic Regression**.
- **HistGradientBoostingClassifier / Random Forest**.

If an LSTM or CNN fails to meaningfully outperform a tree-based baseline on tabular or sequential features, this outcome is explicitly recorded.

---

## 6. Artifact Schema v3 & Provenance

Every evaluation output produces a JSON artifact conforming to Schema v3. It tracks:
- Complete metrics, confusion matrix, per-category breakdown, and bootstrap 95% confidence intervals.
- Git commit, branch, and clean-worktree status.
- SHA-256 hashes of the dataset, model checkpoint, evaluation script, and config.
- Pinned library runtime versions (`tensorflow`, `torch`, `scikit-learn`, `numpy`).

---

## 7. Reproduction Sequence

```bash
# 1. Download datasets (or fetch from mirrors)
scripts/download_datasets.sh --dataset nslkdd

# 2. Audit partitions for leakage and duplicates
python scripts/audit_splits.py --config configs/eval_splits.yaml

# 3. Model training, hyperparameter tuning, and threshold calibration (Google Colab)
# Run notebooks/colab/02_lstm_retrain_calibrate.ipynb on GPU/High-RAM runtime

# 4. Local checkpoint verification and consistency inspection
python scripts/check_consistency.py
python scripts/verify_checkpoint.py models/lstm/lstm_threat_model.keras

# 5. Model evaluations
python scripts/eval_lstm.py --config configs/lstm_eval.yaml
python scripts/evaluate_cnn.py --config configs/cnn_eval.yaml

# 6. Documentation and Claim Matrix Synchronization
python scripts/render_eval_docs.py
```

