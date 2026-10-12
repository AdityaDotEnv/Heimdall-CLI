# HANDOFF 2: Gate 2 Handoff for LSTM Retraining & Calibration (Phase 3)

1. What was built at this gate:
- `src/evaluation/thresholds.py` — validation-only decision threshold selection (strictly refuses test data; rules: FPR budget <= 0.095, best-F1, Youden J)
- `src/evaluation/baselines.py` — reference baselines (majority-class, Logistic Regression, HistGradientBoosting, RandomForest)
- `configs/lstm_train.yaml` — configuration for LSTM grid search, partition-aware windowing, and calibration
- `scripts/retrain_lstm.py` — updated reproducible training and validation calibration runner
- `scripts/retrain_lstm_v1_deprecated.py` — preserved legacy 5-epoch demo script
- `scripts/eval_lstm.py` — updated with threshold provenance checks and degenerate classifier detection
- `tests/evaluation/test_thresholds.py` — test suite for validation-only threshold guards
- `tests/evaluation/test_baselines.py` — unit tests for reference baselines
- `notebooks/colab/02_lstm_retrain_calibrate.ipynb` — Colab notebook for remote retraining, diagnostic gate, and guarded test pass

2. Exact Colab steps:
   1. Open Google Colab (https://colab.research.google.com).
   2. Select "Upload Notebook" and upload `notebooks/colab/02_lstm_retrain_calibrate.ipynb`.
   3. Select runtime: **GPU** (T4 GPU recommended).
   4. Set `BRANCH = "fix/improve-lstm-detection"` in the Parameters cell.
   5. Run Steps 1 through 7:
      - Evaluates diagnostic gate on the shipped checkpoint (`lstm_threat_model.keras`).
      - Evaluates classical baselines (single-record and sequence-flattened).
      - Retrains LSTM on deduplicated `KDDTrain+` partitions with early stopping.
      - Calibrates threshold on the validation split for `FPR <= 0.095`.
   6. Review validation metrics and curves.
   7. In the Step 9 cell, set `CONFIRM_FINAL_TEST = True` and run it to perform the single guarded evaluation pass on `KDDTest+`.
   8. Run the Packaging cell to download the bundle.
   9. Estimated duration: ~15 to 20 minutes.

3. What to bring back:
   - File name pattern: `heimdall_02_lstm_retrain_<UTCstamp>.tar.gz`
   - Destination: Place the archive into `artifacts_incoming/` in the local repository.

4. The next command to run when you return:
   `python3 scripts/ingest_colab_bundle.py artifacts_incoming/heimdall_02_lstm_retrain_*.tar.gz`

5. Open questions / decisions needed:
   - Does the retrained model beat the tree-based baseline on sequential features? (The bundle results will document this).

6. Out-of-scope observations:
   - None.

