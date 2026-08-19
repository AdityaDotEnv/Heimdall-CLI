"""scripts/preprocess.py — clean, normalise, and split a raw dataset.

Supports the three datasets used by the threat detection layer:
CICIDS2017, NSL-KDD, and UNSW-NB15. Each has a dataset-specific cleaning
step (see the `_load_*` functions below) that converges on a common
shape: a numeric feature matrix + a binary label column. From there,
normalisation and splitting are identical across datasets.

Output layout::

    data/processed/<dataset>/
        train.parquet   (70%)
        val.parquet     (15%)
        test.parquet    (15%)
        scaler.pkl       — fitted StandardScaler (fit on train split only)
        manifest.json    — row counts, feature columns, split seed, label balance

Usage::

    # full dataset
    python scripts/preprocess.py --dataset nslkdd --input data/raw/nslkdd

    # CI / local smoke test on a 1% sample
    python scripts/preprocess.py --dataset cicids2017 --input data/raw/cicids2017 \\
        --sample-frac 0.01

See docs/install.md / README.md for expected disk usage and runtime per
dataset.
"""

from __future__ import annotations

import argparse
import glob
import json
import logging
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

# Running `python scripts/preprocess.py` puts scripts/ on sys.path, not the
# repo root — same shim used by the other scripts/run_*.py.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)

SEED = 42
TRAIN_FRAC = 0.70
VAL_FRAC = 0.15
TEST_FRAC = 0.15  # implied remainder; kept explicit for readability


# --------------------------------------------------------------------------- #
# Dataset-specific loading + cleaning                                          #
# --------------------------------------------------------------------------- #


def _find_csvs(input_path: Path, extensions: tuple[str, ...] = (".csv",)) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    found: list[Path] = []
    for ext in extensions:
        found.extend(Path(p) for p in glob.glob(str(input_path / "**" / f"*{ext}"), recursive=True))
    if not found:
        raise FileNotFoundError(f"No {'/'.join(extensions)} files found under {input_path}")
    return sorted(found)


def load_cicids2017(input_path: Path) -> tuple[pd.DataFrame, pd.Series]:
    """Load + clean CICIDS2017. Mirrors the cleaning steps in
    docs/notebooks/cicids2017_cnn_intrusion_detector.ipynb so preprocessing
    here and training there stay consistent."""
    csvs = _find_csvs(input_path)
    logger.info("Loading %d CICIDS2017 CSV(s)", len(csvs))
    frames = []
    for f in csvs:
        df = pd.read_csv(f, low_memory=False)
        df.columns = df.columns.str.strip()  # CICIDS2017 has leading-space column names
        frames.append(df)
    data = pd.concat(frames, ignore_index=True)

    data = data.drop(columns=[c for c in ["Flow ID", "Source IP", "Destination IP", "Timestamp"] if c in data.columns])
    data = data.replace([np.inf, -np.inf], np.nan).dropna()

    if "Label" not in data.columns:
        raise ValueError("Expected a 'Label' column in CICIDS2017 CSVs")
    labels = (data["Label"] != "BENIGN").astype(int).rename("label")

    features = data.drop(columns=["Label"]).select_dtypes(include=[np.number])
    return features, labels


def load_nslkdd(input_path: Path) -> tuple[pd.DataFrame, pd.Series]:
    """Load + clean NSL-KDD. Raw KDDTrain+.txt/KDDTest+.txt files have no
    header; columns are assigned from the same NSL_KDD_FEATURE_NAMES used
    by the runtime LSTM feature pipeline (src/detection/feature_extraction.py)
    so training-time and inference-time feature order always match."""
    csvs = _find_csvs(input_path, extensions=(".txt", ".csv"))
    logger.info("Loading %d NSL-KDD file(s)", len(csvs))
    columns = NSL_KDD_FEATURE_NAMES + ["label", "difficulty"]

    frames = []
    for f in csvs:
        df = pd.read_csv(f, header=None)
        if df.shape[1] == len(columns):
            df.columns = columns
        elif df.shape[1] == len(columns) - 1:
            # Some mirrors omit the difficulty column.
            df.columns = columns[:-1]
        else:
            raise ValueError(
                f"{f} has {df.shape[1]} columns; expected {len(columns)} "
                f"(41 features + label [+ difficulty])"
            )
        frames.append(df)
    data = pd.concat(frames, ignore_index=True)

    labels = (data["label"] != "normal").astype(int).rename("label_binary")
    features = data[NSL_KDD_FEATURE_NAMES].copy()

    # Encode the 3 categorical columns numerically (one-hot would change
    # column count across train/val/test if a category is split unevenly;
    # ordinal is sufficient here since the CNN/LSTM path already handles
    # categoricals via LabelEncoder at inference time — see preprocessing.py).
    for col in ("protocol_type", "service", "flag"):
        features[col] = features[col].astype("category").cat.codes.astype(float)

    labels.name = "label"
    return features, labels


def load_unswnb15(input_path: Path) -> tuple[pd.DataFrame, pd.Series]:
    """Load + clean UNSW-NB15.

    Expects the pre-split, headered:
      - UNSW_NB15_training-set.csv
      - UNSW_NB15_testing-set.csv

    Ignores the raw UNSW-NB15_1..4.csv files and metadata CSVs.
    """

    expected_files = [
        input_path / "UNSW_NB15_training-set.csv",
        input_path / "UNSW_NB15_testing-set.csv",
    ]

    missing = [f for f in expected_files if not f.exists()]
    if missing:
        raise FileNotFoundError(
            "Missing expected UNSW-NB15 file(s): "
            + ", ".join(str(f) for f in missing)
        )

    logger.info("Loading %d UNSW-NB15 file(s)", len(expected_files))

    frames = []

    for f in expected_files:
        try:
            df = pd.read_csv(
                f,
                low_memory=False,
                encoding="utf-8-sig",
            )
        except UnicodeDecodeError:
            logger.warning(
                "UTF-8 decode failed for %s; retrying with cp1252", f
            )
            df = pd.read_csv(
                f,
                low_memory=False,
                encoding="cp1252",
            )

        frames.append(df)

    data = pd.concat(frames, ignore_index=True)

    if "label" not in data.columns:
        raise ValueError(
            "Expected a 'label' column in UNSW_NB15 training/testing files."
        )

    # Fail loudly instead of silently converting missing labels.
    missing_labels = data["label"].isna().sum()
    if missing_labels:
        raise ValueError(
            f"Found {missing_labels} rows with missing labels in UNSW-NB15."
        )

    labels = data["label"].astype(int).rename("label")

    drop_cols = [c for c in ["id", "attack_cat", "label"] if c in data.columns]
    features = data.drop(columns=drop_cols)

    # Encode categorical columns numerically.
    non_numeric_cols = [
        c for c in features.columns
        if not pd.api.types.is_numeric_dtype(features[c])
    ]

    for col in non_numeric_cols:
        features[col] = (
            features[col]
            .astype("category")
            .cat.codes
            .astype(float)
        )

    features = (
        features
        .replace([np.inf, -np.inf], np.nan)
        .fillna(0.0)
    )

    return features, labels


LOADERS = {
    "cicids2017": load_cicids2017,
    "nslkdd": load_nslkdd,
    "unswnb15": load_unswnb15,
}


# --------------------------------------------------------------------------- #
# Shared: sample, split, scale, write                                          #
# --------------------------------------------------------------------------- #


def stratified_sample(features: pd.DataFrame, labels: pd.Series, frac: float, seed: int) -> tuple[pd.DataFrame, pd.Series]:
    from sklearn.model_selection import train_test_split

    sampled_features, _, sampled_labels, _ = train_test_split(
        features, labels, train_size=frac, random_state=seed, stratify=labels
    )
    return sampled_features, sampled_labels


def split_and_scale(
    features: pd.DataFrame, labels: pd.Series, seed: int
) -> tuple[dict[str, pd.DataFrame], Any]:
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    X_train, X_temp, y_train, y_temp = train_test_split(
        features, labels, test_size=(VAL_FRAC + TEST_FRAC), random_state=seed, stratify=labels
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=TEST_FRAC / (VAL_FRAC + TEST_FRAC), random_state=seed, stratify=y_temp
    )

    scaler = StandardScaler()
    X_train_scaled = pd.DataFrame(scaler.fit_transform(X_train), columns=features.columns, index=X_train.index)
    X_val_scaled = pd.DataFrame(scaler.transform(X_val), columns=features.columns, index=X_val.index)
    X_test_scaled = pd.DataFrame(scaler.transform(X_test), columns=features.columns, index=X_test.index)

    splits = {
        "train": X_train_scaled.assign(label=y_train.values),
        "val": X_val_scaled.assign(label=y_val.values),
        "test": X_test_scaled.assign(label=y_test.values),
    }
    return splits, scaler


def write_outputs(dataset: str, splits: dict[str, pd.DataFrame], scaler: Any, feature_columns: list[str], output_dir: Path) -> None:
    import joblib

    out = output_dir / dataset
    out.mkdir(parents=True, exist_ok=True)

    for name, df in splits.items():
        path = out / f"{name}.parquet"
        df.to_parquet(path, index=False)
        logger.info("Wrote %s (%d rows, %d cols)", path, len(df), df.shape[1])

    joblib.dump(scaler, out / "scaler.pkl")

    manifest = {
        "dataset": dataset,
        "seed": SEED,
        "split": {"train": TRAIN_FRAC, "val": VAL_FRAC, "test": TEST_FRAC},
        "feature_columns": feature_columns,
        "row_counts": {name: int(len(df)) for name, df in splits.items()},
        "label_balance": {
            name: {str(k): int(v) for k, v in df["label"].value_counts().to_dict().items()}
            for name, df in splits.items()
        },
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    logger.info("Wrote %s", out / "manifest.json")


# --------------------------------------------------------------------------- #
# CLI                                                                          #
# --------------------------------------------------------------------------- #


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", required=True, choices=sorted(LOADERS.keys()))
    parser.add_argument("--input", required=True, type=Path, help="Path to a raw dataset CSV or directory of CSVs")
    parser.add_argument("--output-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--sample-frac", type=float, default=None, help="Stratified subsample fraction (e.g. 0.01 for a 1%% CI smoke test)")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()

    loader = LOADERS[args.dataset]
    features, labels = loader(args.input)
    logger.info("Loaded %s: %d rows, %d feature columns", args.dataset, len(features), features.shape[1])

    if args.sample_frac is not None:
        features, labels = stratified_sample(features, labels, args.sample_frac, args.seed)
        logger.info("Sampled down to %d rows (frac=%.4f)", len(features), args.sample_frac)

    if len(features) < 10:
        raise ValueError(
            f"Only {len(features)} rows after loading/sampling — too few to "
            f"produce a meaningful 70/15/15 split. Check --input and --sample-frac."
        )

    splits, scaler = split_and_scale(features, labels, args.seed)
    write_outputs(args.dataset, splits, scaler, list(features.columns), args.output_dir)
    logger.info("Done: %s -> %s", args.dataset, args.output_dir / args.dataset)


if __name__ == "__main__":
    main()
