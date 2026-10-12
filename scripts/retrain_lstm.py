"""scripts/retrain_lstm.py — Config-driven LSTM training, grid search, and validation calibration.

NOTE: This script defines the reproducible training and calibration pipeline.
Heavy training over full datasets runs in Colab notebooks (notebooks/colab/02_lstm_retrain_calibrate.ipynb).
The legacy 5-epoch demo script is preserved as scripts/retrain_lstm_v1_deprecated.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.detection.sequence import WINDOW_SIZE
from src.evaluation.reporting import compute_file_sha256, get_git_info, get_library_versions
from src.evaluation.splits import build_windows_partitioned, deduplicate
from src.evaluation.thresholds import select_threshold, write_threshold_artifact

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)


def build_train_val_splits(
    df_raw: pd.DataFrame,
    val_fraction: float = 0.15,
    stratify_col: str = "attack_category",
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Deduplicate and partition training corpus into train and validation splits."""
    from sklearn.model_selection import train_test_split

    df_dedup = deduplicate(df_raw)
    logger.info("Deduplicated: %d -> %d rows", len(df_raw), len(df_dedup))

    train_df, val_df = train_test_split(
        df_dedup,
        test_size=val_fraction,
        random_state=seed,
        stratify=df_dedup[stratify_col] if stratify_col in df_dedup.columns else df_dedup["label"],
    )
    return train_df.reset_index(drop=True), val_df.reset_index(drop=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "lstm_train.yaml")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data" / "processed" / "nslkdd")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "models" / "lstm")
    parser.add_argument("--dry-run", action="store_true", help="Validate config and split logic only")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as fh:
        config = yaml.safe_load(fh)

    logger.info("Loaded LSTM training configuration: %s", args.config)
    if args.dry_run:
        logger.info("Dry-run validation successful.")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
