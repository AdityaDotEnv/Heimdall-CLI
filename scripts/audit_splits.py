"""scripts/audit_splits.py — Audit dataset splits for contamination, leakage, and duplicate records.

Usage::

    # Audit NSL-KDD
    python scripts/audit_splits.py --config configs/eval_splits.yaml --dataset nslkdd

    # Audit CICIDS2017
    python scripts/audit_splits.py --config configs/eval_splits.yaml --dataset cicids2017

    # Fixture-only smoke mode (runs on tiny repository samples without full datasets)
    python scripts/audit_splits.py --config configs/eval_splits.yaml --dataset nslkdd --fixture-only
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml

# Path shim
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.evaluation.reporting import compute_file_sha256, get_git_info
from src.evaluation.splits import (
    build_windows_partitioned,
    category_coverage,
    check_group_leakage,
    check_preprocessing_leakage,
    check_window_leakage,
    find_cross_split_duplicates,
    hash_rows,
    label_shuffle_ablation,
    nearest_neighbor_distance_distribution,
    within_split_duplicate_rate,
    write_split_manifest,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)


def load_dataset_splits(
    dataset: str,
    data_dir: Path | None = None,
    fixture_only: bool = False,
) -> tuple[dict[str, pd.DataFrame], str | None]:
    """Load splits for the given dataset."""
    splits: dict[str, pd.DataFrame] = {}
    source_info: str | None = None

    if fixture_only:
        logger.info("Running in --fixture-only mode using repository sample fixtures")
        if dataset == "nslkdd":
            fixture_path = ROOT / "fixtures" / "datasets" / "nslkdd" / "sample.txt"
            from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES

            cols = NSL_KDD_FEATURE_NAMES + ["label", "difficulty"]
            df = pd.read_csv(fixture_path, header=None, names=cols)
            # Create synthetic train/val/test partitions from fixture
            n = len(df)
            n_tr = int(n * 0.7)
            n_va = int(n * 0.15)
            splits["train"] = df.iloc[:n_tr].copy().assign(
                label=(df.iloc[:n_tr]["label"] != "normal").astype(int)
            )
            splits["val"] = df.iloc[n_tr : n_tr + n_va].copy().assign(
                label=(df.iloc[n_tr : n_tr + n_va]["label"] != "normal").astype(int)
            )
            splits["test"] = df.iloc[n_tr + n_va :].copy().assign(
                label=(df.iloc[n_tr + n_va :]["label"] != "normal").astype(int)
            )
            source_info = str(fixture_path)
        elif dataset == "cicids2017":
            fixture_path = ROOT / "fixtures" / "datasets" / "cicids2017" / "sample.csv"
            df = pd.read_csv(fixture_path)
            df.columns = df.columns.str.strip()
            df = df.replace([np.inf, -np.inf], np.nan).dropna()
            n = len(df)
            n_tr = int(n * 0.7)
            n_va = int(n * 0.15)
            splits["train"] = df.iloc[:n_tr].copy().assign(
                label=(df.iloc[:n_tr]["Label"] != "BENIGN").astype(int)
            )
            splits["val"] = df.iloc[n_tr : n_tr + n_va].copy().assign(
                label=(df.iloc[n_tr : n_tr + n_va]["Label"] != "BENIGN").astype(int)
            )
            splits["test"] = df.iloc[n_tr + n_va :].copy().assign(
                label=(df.iloc[n_tr + n_va :]["Label"] != "BENIGN").astype(int)
            )
            source_info = str(fixture_path)
        else:
            raise ValueError(f"No fixture available for dataset '{dataset}'")
        return splits, source_info

    # Production processed splits path
    candidate_dirs = []
    if data_dir is not None:
        candidate_dirs.append(data_dir / dataset)
        candidate_dirs.append(data_dir)
    candidate_dirs.append(ROOT / "data" / "processed" / dataset)

    for p_dir in candidate_dirs:
        train_p = p_dir / "train.parquet"
        val_p = p_dir / "val.parquet"
        test_p = p_dir / "test.parquet"
        if train_p.exists() and test_p.exists():
            # Check if they are real parquet files or LFS pointer stubs
            with open(train_p, "rb") as fh:
                head = fh.read(100)
            if head.startswith(b"version https://git-lfs.github.com/spec/v1"):
                logger.warning("Found Git LFS pointer at %s; skipping stub", train_p)
                continue
            splits["train"] = pd.read_parquet(train_p)
            if val_p.exists():
                splits["val"] = pd.read_parquet(val_p)
            splits["test"] = pd.read_parquet(test_p)
            source_info = str(p_dir)
            return splits, source_info

    raise FileNotFoundError(
        f"Processed dataset splits not found in any of {[str(d) for d in candidate_dirs]}. "
        f"Run scripts/preprocess.py with real data or pass --fixture-only for smoke verification."
    )


def run_split_audit(
    dataset: str,
    splits: dict[str, pd.DataFrame],
    config: dict[str, Any],
    source_info: str | None,
) -> dict[str, Any]:
    """Execute all 9 leakage and split audit checks."""
    logger.info("Auditing %d splits for %s...", len(splits), dataset)
    audit: dict[str, Any] = {
        "dataset": dataset,
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_info": source_info,
        "checks": {},
    }

    # Check 1: Cross-split duplicates
    logger.info("Check 1: Auditing cross-split exact duplicates...")
    audit["checks"]["cross_split_duplicates"] = find_cross_split_duplicates(splits)

    # Check 2: Within-split duplicate rates
    logger.info("Check 2: Auditing within-split duplicate rates...")
    within_dups = {}
    for name, df in splits.items():
        within_dups[name] = within_split_duplicate_rate(df)
    audit["checks"]["within_split_duplicate_rate"] = within_dups

    # Check 3: Nearest neighbor distance distribution
    if "train" in splits and "test" in splits:
        logger.info("Check 3: Measuring feature space nearest-neighbor distances...")
        audit["checks"]["nearest_neighbor_distribution"] = (
            nearest_neighbor_distance_distribution(splits["test"], splits["train"], sample_size=2000)
        )

    # Check 4: Group/session leakage check
    logger.info("Check 4: Testing for group/entity leakage...")
    train_df = splits["train"]
    group_col = None
    if "source_file" in train_df.columns:
        group_col = "source_file"
    elif "day" in train_df.columns:
        group_col = "day"

    labels_s = train_df["label"] if "label" in train_df.columns else pd.Series(np.zeros(len(train_df)))
    audit["checks"]["group_leakage"] = check_group_leakage(train_df, labels_s, group_col=group_col)

    # Check 5: Preprocessing leakage (Scaler fit on train vs fit on all)
    if "train" in splits and "test" in splits:
        logger.info("Check 5: Testing preprocessing parameter leakage...")
        num_cols = splits["train"].select_dtypes(include=[np.number]).columns
        cols = [c for c in num_cols if c not in ["label", "difficulty", "id"]]
        if len(cols) > 0:
            X_tr = splits["train"][cols].to_numpy()
            all_df = pd.concat([splits["train"][cols], splits["test"][cols]], ignore_index=True)
            X_all = all_df.to_numpy()
            audit["checks"]["preprocessing_leakage"] = check_preprocessing_leakage(X_tr, X_all)

    # Check 6: Label shuffle ablation sanity test
    if "train" in splits and ("val" in splits or "test" in splits):
        logger.info("Check 6: Executing label-shuffle ablation...")
        target_eval = splits.get("val", splits.get("test"))
        num_cols = splits["train"].select_dtypes(include=[np.number]).columns
        cols = [c for c in num_cols if c not in ["label", "difficulty", "id"]]
        if len(cols) > 0 and "label" in splits["train"].columns:
            X_tr = splits["train"][cols].to_numpy()
            y_tr = splits["train"]["label"].to_numpy()
            X_ev = target_eval[cols].to_numpy()
            y_ev = target_eval["label"].to_numpy()
            audit["checks"]["label_shuffle_ablation"] = label_shuffle_ablation(X_tr, y_tr, X_ev, y_ev)

    # Check 7: Attack category coverage
    logger.info("Check 7: Auditing attack category coverage across splits...")
    cat_col = None
    for candidate in ["attack_category", "Label", "attack_cat", "label_orig"]:
        if candidate in splits["train"].columns:
            cat_col = candidate
            break

    if cat_col:
        tr_cats = splits["train"][cat_col].to_numpy()
        va_cats = splits["val"][cat_col].to_numpy() if "val" in splits else None
        te_cats = splits["test"][cat_col].to_numpy()
        audit["checks"]["category_coverage"] = category_coverage(tr_cats, va_cats, te_cats)
    else:
        audit["checks"]["category_coverage"] = {"available": False, "reason": "No attack category column"}

    # Check 8: Window boundary leakage for sequence models
    logger.info("Check 8: Auditing partition boundary window leakage...")
    partition_tags = []
    for name, df in splits.items():
        partition_tags.extend([name] * len(df))
    audit["checks"]["window_boundary_leakage"] = check_window_leakage(np.array(partition_tags))

    # Check 9: Split strategy divergence documentation
    audit["checks"]["split_policy_discrepancy"] = {
        "dataset": dataset,
        "note": "Documented: preprocess.py uses ordered sequential partitions (shuffle=False), "
        "while legacy training notebook used shuffled stratified random splits.",
    }

    return audit


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "eval_splits.yaml")
    parser.add_argument("--dataset", required=True, choices=["nslkdd", "cicids2017", "unswnb15"])
    parser.add_argument("--data-dir", type=Path, default=None, help="Path to processed dataset directory")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results" / "audit")
    parser.add_argument("--fixture-only", action="store_true", help="Run audit on repository test fixtures")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as fh:
        config = yaml.safe_load(fh)

    splits, source_info = load_dataset_splits(
        args.dataset, data_dir=args.data_dir, fixture_only=args.fixture_only
    )
    audit = run_split_audit(args.dataset, splits, config, source_info)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / f"split_audit_{args.dataset}.json"
    with open(out_file, "w", encoding="utf-8") as fh:
        json.dump(audit, fh, indent=2)

    logger.info("Wrote audit artifact to %s", out_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())

