# HANDOFF 1: Gate 1 Handoff for Split Audit (Phases 0-2)

1. What was built at this gate:
- `configs/dataset_hashes.yaml` — dataset SHA-256 hash tracking placeholders
- `configs/eval_splits.yaml` — centralized split, deduplication, and metric configurations
- `docs/eval_methodology.md` — formal evaluation methodology and rigor documentation
- `docs/lstm_evaluation.md` — corrected stale ROC-AUC references (0.4534 -> 0.5418)
- `.gitattributes` — enabled Git LFS tracking for `models/cnn/*.pt`
- `src/evaluation/__init__.py` — evaluation package root
- `src/evaluation/metrics.py` — canonical single-source-of-truth metric definitions (positive class = attack)
- `src/evaluation/reporting.py` — Schema v3 validation, metadata hashing, and clean-worktree enforcement
- `src/evaluation/splits.py` — split utilities, deduplication, and 9 data leakage audit checks
- `scripts/preprocess.py` — updated to retain granular `attack_category` across all datasets
- `scripts/audit_splits.py` — CLI runner for full-corpus partition and leakage auditing
- `scripts/check_consistency.py` — feature, scaler, and checkpoint provenance auditor
- `scripts/verify_checkpoint.py` — local model checkpoint and LFS integrity inspector
- `tests/evaluation/test_metrics.py` — unit tests for binary and multiclass metrics
- `tests/evaluation/test_schema.py` — schema validator and provenance test suite
- `tests/evaluation/test_splits.py` — unit tests for deduplication and partition boundaries
- `tests/evaluation/test_consistency.py` — regression checks for checkpoint consistency
- `notebooks/colab/01_split_audit.ipynb` — Colab notebook for remote full-dataset split auditing

2. Exact Colab steps:
   1. Open Google Colab (https://colab.research.google.com).
   2. Select "Upload Notebook" and upload `notebooks/colab/01_split_audit.ipynb`.
   3. Select runtime: "Standard CPU" or "T4 GPU" (High-RAM recommended if running full CICIDS2017).
   4. Configure Private Repository Access via one of two methods:
      - Option A (Recommended): Add your GitHub Personal Access Token (PAT) with repo scope to Colab Secrets (left sidebar -> Key icon) under the name `GH_TOKEN`.
      - Option B: If prompted or running without token, upload a `.zip` archive of your local working repository.
   5. In the Parameters cell, confirm or adjust `BRANCH` (e.g. `main` or current branch).
   6. Set `KAGGLE_USERNAME` and `KAGGLE_KEY` in Colab Secrets (or upload `kaggle.json`) for dataset downloads.
   7. Run all cells (`Runtime -> Run all`).
   8. Estimated duration: ~10 to 15 minutes.

3. What to bring back:
   - File name pattern: `heimdall_01_split_audit_<UTCstamp>.tar.gz`
   - Destination: Place the downloaded archive into `artifacts_incoming/` in this repository directory.

4. The next command to run when you return:
   `python scripts/ingest_colab_bundle.py artifacts_incoming/heimdall_01_split_audit_*.tar.gz`

5. Open questions / decisions needed:
   - None. Gate 1 scope is complete and verified locally.

6. Out-of-scope observations:
   - The shipped `models/lstm/lstm_threat_model.keras` has no training manifest sidecar (`training_manifest.json`) and `threshold.json` lacks provenance fields. These are documented provenance gaps that will be addressed in Phase 3 retraining and calibration.

