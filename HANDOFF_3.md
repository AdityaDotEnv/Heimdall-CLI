# HANDOFF_3.md — Gate 3: CNN Evaluation across Multi-Splits & Baselines

## Objective
Evaluate the CNN detector (`models/cnn/cnn_cicids_best.pt` and `models/cnn/cnn_cicids.pt`) on the CIC-IDS2017 flow benchmark across:
1. **Random Stratified Split (70/15/15)** at seed 42 with 5-fold / multi-seed variance.
2. **Cross-Day Grouped Split** (evaluating generalisation to held-out Friday DDoS/PortScan days).
3. **Classical ML Baselines** (Majority Class, Logistic Regression, HistGradientBoosting) on the same splits.
4. **Per-Attack Category breakdown** & **95% Bootstrap Confidence Intervals**.
5. **Threshold Calibration** under $FPR \le 0.095$ budget on validation partitions only.

---

## Instructions for Google Colab

1. **Open Google Colab** (GPU runtime recommended: `Runtime -> Change runtime type -> T4 GPU`).
2. Upload and open `notebooks/colab/03_cnn_eval_multi_split.ipynb`.
3. Provide GitHub Token (`GH_TOKEN`) if prompted via Colab secrets or environment.
4. Run cells sequentially:
   - **Cell 1**: Clone repository branch `fix/improve-lstm-detection` and install dependencies.
   - **Cell 2**: Download or verify CIC-IDS2017 dataset via Kaggle / mirror (`bash scripts/download_datasets.sh --dataset cicids2017`).
   - **Cell 3**: Load CSVs, preserve attack labels (`Label`), clean infs/nans.
   - **Cell 4**: Execute **Random Stratified Evaluation** with CNN and Baselines.
   - **Cell 5**: Execute **Cross-Day Grouped Evaluation** (Friday held out).
   - **Cell 6**: Calibrate operating threshold under $FPR \le 0.095$ budget on validation data.
   - **Cell 7**: Run the single guarded held-out test pass (`CONFIRM_FINAL_TEST = True`).
   - **Cell 8**: Package bundle `heimdall_03_cnn_eval_<UTC>.tar.gz` and download.
5. Ingest locally:
   ```bash
   mv ~/Downloads/heimdall_03_cnn_eval_*.tar.gz artifacts_incoming/
   python3 scripts/ingest_colab_bundle.py artifacts_incoming/heimdall_03_cnn_eval_*.tar.gz
   ```

