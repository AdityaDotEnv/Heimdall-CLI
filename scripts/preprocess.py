"""scripts/preprocess.py — clean, normalise, and split a raw dataset.

Supports the three datasets used by the threat detection layer:
CICIDS2017, NSL-KDD, and UNSW-NB15. Each has a dataset-specific cleaning
step (see the `_load_*` functions below) that converges on a common
shape: a numeric feature matrix + a binary label column + an optional
granular attack_category column. From there, normalisation and splitting
are identical across datasets.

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
    python scripts/preprocess.py --dataset cicids2017 --input data/raw/cicids2017 \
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


def load_cicids2017(input_path: Path) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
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

    attack_category = data["Label"].astype(str).rename("attack_category")
    labels = (data["Label"] != "BENIGN").astype(int).rename("label")

    features = data.drop(columns=["Label"]).select_dtypes(include=[np.number])
    return features, labels, attack_category


def load_nslkdd(input_path: Path) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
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

    attack_category = data["label"].astype(str).rename("attack_category")
    labels = (data["label"] != "normal").astype(int).rename("label")
    features = data[NSL_KDD_FEATURE_NAMES].copy()

    # Encode the 3 categorical columns numerically
    for col in ("protocol_type", "service", "flag"):
        features[col] = features[col].astype("category").cat.codes.astype(float)

    return features, labels, attack_category


def load_unswnb15(input_path: Path) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Load + clean UNSW-NB15. Works from any CSV(s) under input_path that
    already carry a binary `label` column."""
    csvs = _find_csvs(input_path)
    logger.info("Loading %d UNSW-NB15 file(s)", len(csvs))
    frames = [pd.read_csv(f, low_memory=False) for f in csvs]
    data = pd.concat(frames, ignore_index=True)

    if "label" not in data.columns:
        raise ValueError(
            "Expected a 'label' column — pass the UNSW_NB15_training-set.csv / "
            "-testing-set.csv files, not the raw UNSW-NB15_{1..4}.csv files."
        )
    labels = data["label"].astype(int).rename("label")

    if "attack_cat" in data.columns:
        attack_category = data["attack_cat"].fillna("Normal").astype(str).rename("attack_category")
    else:
        attack_category = pd.Series(["unknown"] * len(data), index=data.index, name="attack_category")

    drop_cols = [c for c in ["id", "attack_cat", "label"] if c in data.columns]
    features = data.drop(columns=drop_cols)

    # UNSW-NB15 has a handful of categorical columns (proto, service, state).
    non_numeric_cols = [c for c in features.columns if not pd.api.types.is_numeric_dtype(features[c])]
    for col in non_numeric_cols:
        features[col] = features[col].astype("category").cat.codes.astype(float)

    features = features.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return features, labels, attack_category


LOADERS = {
    "cicids2017": load_cicids2017,
    "nslkdd": load_nslkdd,
    "unswnb15": load_unswnb15,
}


# --------------------------------------------------------------------------- #
# Shared: sample, split, scale, write                                          #
# --------------------------------------------------------------------------- #


def stratified_sample(
    features: pd.DataFrame,
    labels: pd.Series,
    frac: float,
    seed: int,
    attack_category: pd.Series | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.Series | None]:
    from sklearn.model_selection import train_test_split

    if frac >= 1.0:
        return features, labels, attack_category

    strat_labels = labels
    if attack_category is not None:
        combined = pd.concat([features, labels, attack_category], axis=1)
        sampled, _ = train_test_split(
            combined, train_size=frac, random_state=seed, stratify=strat_labels
        )
        s_feat = sampled[features.columns]
        s_lab = sampled[labels.name]
        s_cat = sampled[attack_category.name]
        return s_feat, s_lab, s_cat
    else:
        sampled_features, _, sampled_labels, _ = train_test_split(
            features, labels, train_size=frac, random_state=seed, stratify=labels
        )
        return sampled_features, sampled_labels, None


def split_and_scale(
    features: pd.DataFrame,
    labels: pd.Series,
    seed: int,
    attack_category: pd.Series | None = None,
) -> tuple[dict[str, pd.DataFrame], Any]:
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    combined_extra = pd.DataFrame({"label": labels.values}, index=features.index)
    if attack_category is not None:
        combined_extra["attack_category"] = attack_category.values

    X_train, X_temp, extra_train, extra_temp = train_test_split(
        features, combined_extra, test_size=(VAL_FRAC + TEST_FRAC), shuffle=False
    )
    X_val, X_test, extra_val, extra_test = train_test_split(
        X_temp, extra_temp, test_size=TEST_FRAC / (VAL_FRAC + TEST_FRAC), shuffle=False
    )

    scaler = StandardScaler()
    X_train_scaled = pd.DataFrame(scaler.fit_transform(X_train), columns=features.columns, index=X_train.index)
    X_val_scaled = pd.DataFrame(scaler.transform(X_val), columns=features.columns, index=X_val.index)
    X_test_scaled = pd.DataFrame(scaler.transform(X_test), columns=features.columns, index=X_test.index)

    def _build_split_df(scaled_df: pd.DataFrame, extra_df: pd.DataFrame) -> pd.DataFrame:
        out = scaled_df.copy()
        out["label"] = extra_df["label"].values
        if "attack_category" in extra_df.columns:
            out["attack_category"] = extra_df["attack_category"].values
        return out

    splits = {
        "train": _build_split_df(X_train_scaled, extra_train),
        "val": _build_split_df(X_val_scaled, extra_val),
        "test": _build_split_df(X_test_scaled, extra_test),
    }
    return splits, scaler


def write_outputs(
    dataset: str,
    splits: dict[str, pd.DataFrame],
    scaler: Any,
    feature_columns: list[str],
    output_dir: Path,
) -> None:
    import joblib

    out = output_dir / dataset
    out.mkdir(parents=True, exist_ok=True)

    for name, df in splits.items():
        path = out / f"{name}.parquet"
        df.to_parquet(path, index=False)
        logger.info("Wrote %s (%d rows, %d cols)", path, len(df), df.shape[1])

    joblib.dump(scaler, out / "scaler.pkl")

    has_cat = "attack_category" in next(iter(splits.values())).columns
    cat_breakdown = {}
    if has_cat:
        for name, df in splits.items():
            cat_breakdown[name] = {
                str(k): int(v) for k, v in df["attack_category"].value_counts().to_dict().items()
            }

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
        "attack_categories": cat_breakdown if has_cat else None,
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
    parser.add_argument("--shuffle-rows", action="store_true", help="Deprecated. Shuffling breaks temporal sequence models.")
    args = parser.parse_args()

    if getattr(args, "shuffle_rows", False):
        logger.warning("Ignoring --shuffle-rows: shuffling breaks temporal sequences for LSTM windowing. Data will be kept in temporal order.")

    loader = LOADERS[args.dataset]
    loaded = loader(args.input)
    if len(loaded) == 3:
        features, labels, attack_category = loaded
    else:
        features, labels = loaded[0], loaded[1]
        attack_category = None

    logger.info("Loaded %s: %d rows, %d feature columns", args.dataset, len(features), features.shape[1])

    if args.sample_frac is not None:
        features, labels, attack_category = stratified_sample(
            features, labels, args.sample_frac, args.seed, attack_category=attack_category
        )
        logger.info("Sampled down to %d rows (frac=%.4f)", len(features), args.sample_frac)

    if len(features) < 10:
        raise ValueError(
            f"Only {len(features)} rows after loading/sampling — too few to "
            f"produce a meaningful 70/15/15 split. Check --input and --sample-frac."
        )

    splits, scaler = split_and_scale(features, labels, args.seed, attack_category=attack_category)
    write_outputs(args.dataset, splits, scaler, list(features.columns), args.output_dir)
    logger.info("Done: %s -> %s", args.dataset, args.output_dir / args.dataset)


if __name__ == "__main__":
    main()
