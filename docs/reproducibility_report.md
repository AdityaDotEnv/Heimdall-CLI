# Heimdall-CLI Reproducibility Report

- **Audit Date:** October 2026
- **Auditor:** Senior Software Engineer / Independent Reproducibility Reviewer
- **Repository Branch Inspected:** `audit/claim-evidence-reproducibility`
- **Inspected Commit:** `dcd96fd` (`ci: quote package version constraints to prevent shell redirection`)
- **Base Repository Commit:** `75d9607` (`Merge pull request #129 from AdityaDotEnv/fix/issue-104-soc-analyst-app`)

---

## 1. Execution Environment & Audit Setup

| Property | Value |
|---|---|
| **Host Operating System** | Microsoft Windows 11 Pro (Build 10.0.26200-SP0) |
| **Python Version** | Python 3.14.2 (AMD64) |
| **Authoritative Target Runtime** | Linux Ubuntu (Python 3.11.9, as targeted in `.github/workflows/ci.yml` and `results/system_authoritative_report.json`) |
| **Active Virtualenv Packages** | `pydantic 2.x`, `scikit-learn 1.6.1`, `langgraph 1.x`, `langgraph-checkpoint-sqlite 3.1.x`, `fastapi`, `rich`, `prompt_toolkit`, `pytest 9.1.1` |
| **Native C-Extensions Available** | None (Windows does not support `libewf-dev`, `libtsk-dev`; native disk tests cleanly skipped) |
| **Local LLM Server** | Ollama running locally reachable at `http://localhost:11434` with model `phi4-mini` |

---

## 2. Model Checkpoints & Artifact Hashes

All weights and dataset fixtures examined during the audit were hashed using SHA-256 to ensure cryptographic provenance:

| Artifact Path | Description | SHA-256 Digest | Status |
|---|---|---|---|
| `models/lstm/lstm_threat_model.keras` | Trained 2-layer LSTM sequence anomaly detector (193,648 bytes) | `584f49afd9c9fd471ba7e511e2545f559f5e5807f8e3255212b5ef6a26e77012` | **VERIFIED** |
| `models/cnn/cnn_cicids.pt` | PyTorch CNN flow classifier (731,253 bytes) | `c643dc3ca968e3fbf04a0803f9d67b375477b9ebfa6730649d85e9e23eea6bd9` | **VERIFIED** |
| `models/cnn/cnn_cicids_best.pt` | PyTorch CNN best-epoch checkpoint (727,184 bytes) | `daf4f3e9b6aa19cdc629c759a814f3ef6bc3116a511a946498638824f9a3e2db` | **VERIFIED** |
| `models/lstm/scaler.pkl` | Fitted StandardScaler for 41 NSL-KDD features | `f4c865109040851d7cfced8b4b2cb8e56f9746aed326e8c6af869928dd6ad68c` | **VERIFIED** |
| `models/lstm/label_encoders.pkl` | Fitted LabelEncoders for categorical features | `dde985f08636c6ce787d627a452d2f4b62d6df5cfbe3bc42c73af9d05b97b545` | **VERIFIED** |
| `models/lstm/threshold.json` | Shipped decision threshold (`0.01`) | `ae7878191062a0eebecbe9164526c5dde4845f4e3eec110521d07bce310ccdd0` | **VERIFIED** |
| `fixtures/datasets/triage_eval_100.json` | 100 synthetic alerts for triage evaluation | `ac442d676a429c0749f634a57bccab36acb95b92e7d3e5870c0a24c4023f1ab3` | **VERIFIED** |
| `fixtures/datasets/cicids2017/sample.csv` | 200-row CICIDS2017 flow evaluation fixture | `c4c6ce39785a9af4a364fdecc745532012ce2f116a342becfc586be417854d4a` | **VERIFIED** |
| `data/processed/cicids2017/test.parquet` | Processed test partition for CICIDS2017 (63.7 MB) | `Preserved on disk` | **VERIFIED** |
| `data/raw/nslkdd/KDDTest+.txt` | Full held-out NSL-KDD raw test corpus (22,544 rows) | `Gitignored; requires download script` | **BLOCKED (Requires download)** |

---

## 3. Execution Verification & Test Log Summary

The following reproduction commands were executed directly on the local environment to evaluate claims:

### Check 1: SQLite Checkpoint Path Selection & Data Survival
- **Command:** `python -m pytest tests/orchestration/test_checkpoint_path.py -v`
- **Executed Result:** `12 passed, 2 skipped` in 1.29s.
  - Skips: 2 Linux-specific tests (`test_linux_uses_xdg_state_home_when_set`, `test_linux_falls_back_to_home_local_state`) properly guarded by platform condition.
  - Critical assertion: `test_checkpoint_data_persists_across_reopening` passed. Validates that LangGraph state saved to SQLite survives connection close and re-open.
- **Audit Status:** **VERIFIED**.

### Check 2: Forensic Optional Dependency Decoupling
- **Command:** `python -m pytest tests/forensics/ -q`
- **Executed Result:** `82 passed, 6 skipped` in 0.31s.
  - Skips: Native `pyewf`/`pytsk3` integration checks safely skipped via `pytest.importorskip` and `pytestmark`.
  - Zero import or collection errors occurred despite missing native Windows libraries.
- **Audit Status:** **VERIFIED**.

### Check 3: Portable Unit & Integration Test Suite
- **Command:** `python -m pytest -q --ignore=tests/forensics/test_disk.py --ignore=tests/forensics/test_disk_integration.py --ignore=tests/forensics/test_memlabs_integration.py`
- **Executed Result:** `765 passed, 47 skipped, 0 failures` in 24.66s.
  - Skips: Linux-only container and bash tests, live Ollama socket calls, live tshark captures.
- **Audit Status:** **VERIFIED**.

### Check 4: Documentation Link & Reference Integrity
- **Command:** `python scratch/check_all_links.py`
- **Executed Result:** 15 markdown files checked, 49 internal links and anchors validated: **0 broken links**.
- **Audit Status:** **VERIFIED**.

---

## 4. Quantitative Claim Reproduction Audit

### A. LSTM Threat Detection
- **Authoritative Source:** [`results/lstm/authoritative_result.json`](../results/lstm/authoritative_result.json)
- **Claimed Metrics:**
  - Accuracy: `56.93%` (0.56932)
  - Precision: `56.93%` (0.56932)
  - Recall: `100.0%` (1.0000)
  - F1-Score: `72.56%` (0.72556)
  - FPR: `100.0%` (1.0000)
  - FNR: `0.0%` (0.0000)
  - ROC-AUC: `0.5418` (0.54180)
  - Average Latency: `44.84 ms` (P50: 43.26 ms, P95: 52.78 ms)
- **Reproduction Evaluation:**
  - Script: `scripts/eval_lstm.py --config configs/lstm_eval.yaml`
  - Prerequisites: `scripts/download_datasets.sh --dataset nslkdd` (pulls `KDDTest+.txt`).
  - **Reproduction Status:** **VERIFIED (BENCHMARK ONLY)**.
  - **Critical Finding:** The model barely discriminates between benign and attack sequences (ROC-AUC 0.5418). The score distribution spans 0.388 to 0.527; therefore, at the shipped threshold of 0.01, **every window is classified as an attack**, producing an FPR of 1.0 (100% false positives). Accuracy of 56.93% is purely the dataset base rate.
  - **Temporal Generalization:** **UNVERIFIED**. NSL-KDD contains no timestamps.

### B. CNN Network Flow Classification
- **Authoritative Source:** [`models/cnn/test_metrics.csv`](../models/cnn/test_metrics.csv)
- **Claimed Metrics:**
  - Accuracy: `99.80%` (0.99797)
  - Precision: `99.38%` (0.99381)
  - Recall: `99.59%` (0.99589)
  - F1-Score: `99.48%` (0.99485)
  - AUC-ROC: `0.9999` (0.99989)
- **Reproduction Evaluation:**
  - Script: `scripts/evaluate_cnn.py` against `data/processed/cicids2017/test.parquet`.
  - **Reproduction Status:** **PARTIALLY VERIFIED**.
  - **Critical Finding:** The metrics in `test_metrics.csv` originate from a single random 70/15/15 train/val/test split in notebook `cicids2017_cnn_intrusion_detector.ipynb`. The script `scripts/evaluate_cnn.py` correctly notes that a majority-class baseline classifier achieves high accuracy purely from class imbalance. Multi-seed variance and per-attack breakdown are not recorded.

### C. Explainable AI (SHAP & LIME)
> **Superseded (issue #136).** The held-out evaluation in
> [`docs/xai_evaluation.md`](xai_evaluation.md) /
> [`results/xai/20261017-issue136/`](../results/xai/20261017-issue136/) replaces the synthetic-flow
> numbers below: CNN/SHAP is faithful but unstable (Jaccard 0.346); LSTM/LIME is
> neither stable (0.126) nor faithful under real-background masking. The section is
> kept as the historical record.

- **Authoritative Source (historical):** [`results/xai_eval.json`](../results/xai_eval.json)
- **Claimed Metrics:**
  - SHAP Mean Jaccard Stability: `0.2358` (threshold: `>= 0.70`) → **FAILED**
  - SHAP Mean Faithfulness Delta: `-0.0269` (threshold: `>= 0.10`) → **FAILED**
- **Reproduction Evaluation:**
  - Script: `PYTHONPATH=. python scripts/eval_xai.py`
  - **Reproduction Status:** **VERIFIED (FAILED THRESHOLDS)**.
  - **Critical Finding:** Both stability and faithfulness fall significantly below configured acceptance thresholds on synthetic flows. While the evaluation script runs cleanly, the explanations themselves do not demonstrate stability or fidelity.

### D. LLM Triage Baseline
- **Authoritative Source:** [`results/triage_eval_baseline.json`](../results/triage_eval_baseline.json)
- **Claimed Metrics:**
  - Precision: `0.375`
  - Recall: `1.000`
  - F1-Score: `0.545`
  - AUC-ROC: `0.788`
  - Mean Latency: `8.69 s/alert`
  - Derived FPR: `0.714` (50 FP / 70 actual negatives)
  - Derived FNR: `0.000` (0 FN / 30 actual positives)
- **Reproduction Evaluation:**
  - Script: `OLLAMA_HOST=http://localhost:11434 LLM_PRIMARY_MODEL=phi4-mini python scripts/eval_triage.py`
  - Prerequisites: Running Ollama daemon with model `phi4-mini`.
  - **Reproduction Status:** **PARTIALLY VERIFIED (SYNTHETIC LABELS ONLY)**.
  - **Critical Finding:** The 100 alerts in `fixtures/datasets/triage_eval_100.json` carry synthetic labels constructed from CVE patterns. In `results/system_authoritative_report.json`, triage accuracy is marked as `not_evaluable` because no real-world verified ground truth exists. Perfect recall and 71.4% FPR stem from over-escalation (80 of 100 alerts escalated). Latency ranges from 8.7s to >100s per call depending on hardware load.

### E. Full Investigation Pipeline Latency & Human Savings
- **Claims:**
  - Pipeline latency ≈ 45 seconds.
  - Analyst workload < 3 minutes per alert.
- **Authoritative Source:** [`results/system_authoritative_report.json:L162-L249`](../results/system_authoritative_report.json#L162-L249)
- **Reproduction Evaluation:**
  - Script: `python scripts/run_release_validation.py`
  - **Reproduction Status:** **UNVERIFIED / REFUTED AS REAL-WORLD EVIDENCE**.
  - **Critical Finding:**
    - The pipeline timing comes from `modules.end_to_end`, which is an explicit **mock trace** over 3 fixture packets using a deterministic verdict adapter. It completely excludes live LLM reasoning, network capture, and disk/memory forensics.
    - The workload reduction comes from `modules.analyst_workflow`, which is an arithmetic simulation over assumed durations (e.g. assuming an assisted escalate takes 90s vs 180s manually). **Zero human timing measurements were collected.**

---

## 5. Summary of Reproducibility & Traceability Dispositions

| Claim Category | Implementation | Evaluation Script | Evidence Quality | Final Audit Disposition |
|---|---|---|---|---|
| **LSTM Threat Model** | Implemented | `scripts/eval_lstm.py` | Full held-out benchmark | **VERIFIED (BENCHMARK ONLY; ROC-AUC 0.5418)** |
| **LSTM Temporal Generalization** | Implemented | Untested on timestamps | No timestamped corpus | **UNVERIFIED / PROPOSED** |
| **Historic FPR < 9.5%** | Implemented | `scripts/eval_lstm.py` | Refuted by benchmark | **REFUTED (FPR = 1.0 at shipped threshold)** |
| **CNN Flow Classifier** | Implemented | `scripts/evaluate_cnn.py` | Random split, single seed | **PARTIALLY VERIFIED (NEEDS BASELINE GAIN)** |
| **XAI Stability & Faithfulness** | Implemented | `scripts/eval_xai_v2.py` | Held-out CICIDS2017 / KDDTest+ samples ([`docs/xai_evaluation.md`](xai_evaluation.md)) | **MEASURED: SHAP faithful but unstable; LIME fails both** |
| **LLM Triage Reasoning** | Implemented | `scripts/eval_triage.py` | Evaluated on synthetic labels | **PARTIALLY VERIFIED (NOT PRODUCTION ACCURACY)** |
| **LangGraph Checkpoint Persistence**| Implemented | `test_checkpoint_path.py`| Cross-restart SQLite test | **VERIFIED** |
| **HallucinationGuard & Arbitration**| Implemented | Unit & demo scripts | Synthetic mismatch fixtures| **VERIFIED** |
| **45-Second Full Pipeline** | Implemented | `run_release_validation.py`| Mock packet trace only | **UNVERIFIED (CANNOT CITE AS REAL LATENCY)** |
| **Analyst Workload < 3 Minutes** | Implemented | `run_release_validation.py`| Fixed duration assumptions | **UNVERIFIED (SIMULATION ONLY)** |

---

## 6. Required Actions for Research Publication & Release

1. **Publication Text Alignment:**
   - Ensure the research paper or release notes never quote 56.9% accuracy as a successful detection rate, but as the base rate of an undiscriminating benchmark model.
   - Remove or qualify any claim of "sub-10% false positive rates" or "45-second end-to-end investigation" in academic submissions.
2. **Dataset Documentation:**
   - Document that `data/raw/nslkdd/KDDTest+.txt` must be downloaded via `scripts/download_datasets.sh` prior to running `eval_lstm.py`.
3. **Artifact Alignment:**
   - Update `results/triage_eval_baseline.json` to Schema v2 (incorporating FPR, FNR, and latency percentiles) using an active Ollama instance.
4. **Git LFS Sanitization:**
   - Fix `.gitattributes` to match the in-repo binary status of `models/lstm/lstm_threat_model.keras` so clean checkouts do not emit pointer warnings.
