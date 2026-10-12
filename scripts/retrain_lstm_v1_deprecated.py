#!/usr/bin/env python3
import json
import logging
import os
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from src.detection.sequence import build_sequences, WINDOW_SIZE
from src.detection.lstm_detector import build_lstm_model

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
logger = logging.getLogger(__name__)

def main():
    data_dir = Path("data/processed/nslkdd")
    if not data_dir.exists():
        logger.error(f"{data_dir} does not exist. Run preprocess.py first.")
        return

    logger.info("Loading NSL-KDD datasets...")
    train_df = pd.read_parquet(data_dir / "train.parquet")
    val_df = pd.read_parquet(data_dir / "val.parquet")
    test_df = pd.read_parquet(data_dir / "test.parquet")

    def prep(df):
        labels = df["label"].values
        features = df.drop(columns=["label"]).values
        X, y = build_sequences(features, labels, window_size=WINDOW_SIZE)
        return X, y

    logger.info("Building sequences (temporal sliding window)...")
    X_train, y_train = prep(train_df)
    X_val, y_val = prep(val_df)
    X_test, y_test = prep(test_df)

    logger.info(f"Train sequences: {X_train.shape}")
    logger.info(f"Val sequences:   {X_val.shape}")
    logger.info(f"Test sequences:  {X_test.shape}")

    n_features = X_train.shape[2]
    model = build_lstm_model(n_features=n_features, window_size=WINDOW_SIZE)
    
    logger.info("Training LSTM (epochs=5 for demo)...")
    # In a real scenario we might train for 50 epochs, but let's do a fast one to get results
    # and prove the pipeline works.
    model.fit(
        X_train, y_train,
        validation_data=(X_val, y_val),
        epochs=5,
        batch_size=64,
        verbose=1
    )

    logger.info("Evaluating on test set...")
    preds = model.predict(X_test).ravel()
    y_pred = (preds > 0.5).astype(int)

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    logger.info(f"FPR: {fpr:.4f}")
    logger.info(f"FNR: {fnr:.4f}")

    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)
    
    results_file = results_dir / "lstm_metrics.json"
    with open(results_file, "w") as f:
        json.dump({
            "model": "lstm_nslkdd",
            "window_size": WINDOW_SIZE,
            "metrics": {
                "FPR": fpr,
                "FNR": fnr,
                "TP": int(tp),
                "TN": int(tn),
                "FP": int(fp),
                "FN": int(fn)
            }
        }, f, indent=2)
    logger.info(f"Saved results to {results_file}")

    # Optionally save weights
    models_dir = Path("models/lstm_nslkdd")
    models_dir.mkdir(parents=True, exist_ok=True)
    model.save_weights(models_dir / "model.weights.h5")
    logger.info("Saved model weights.")

if __name__ == "__main__":
    main()
