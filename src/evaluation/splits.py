"""src/evaluation/splits.py — Partitioning, deduplication, and data leakage audit utilities."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold, train_test_split
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler


def hash_rows(df: pd.DataFrame, *, precision: int = 6) -> pd.Series:
    """Generate SHA-256 hashes of individual dataframe rows after numeric rounding."""
    df_clean = df.copy()
    numeric_cols = df_clean.select_dtypes(include=[np.number]).columns
    for col in numeric_cols:
        df_clean[col] = df_clean[col].round(precision)

    def _hash_row(row: pd.Series) -> str:
        # Build canonical comma-delimited representation
        tokens = [str(x) for x in row.values]
        row_str = "|".join(tokens)
        return hashlib.sha256(row_str.encode("utf-8")).hexdigest()

    return df_clean.apply(_hash_row, axis=1)


def deduplicate(df: pd.DataFrame, *, precision: int = 6) -> pd.DataFrame:
    """Deduplicate dataframe by exact row match on rounded values, keeping first occurrence."""
    hashes = hash_rows(df, precision=precision)
    keep_mask = ~hashes.duplicated(keep="first")
    return df.loc[keep_mask].copy().reset_index(drop=True)


def within_split_duplicate_rate(df: pd.DataFrame, *, precision: int = 6) -> dict[str, Any]:
    """Measure internal duplicate rate and its impact on class balance."""
    total_rows = len(df)
    if total_rows == 0:
        return {
            "total_rows": 0,
            "unique_rows": 0,
            "duplicate_rows": 0,
            "duplicate_fraction": 0.0,
            "class_balance_before": {},
            "class_balance_after": {},
        }

    hashes = hash_rows(df, precision=precision)
    unique_count = int(hashes.nunique())
    duplicate_count = total_rows - unique_count
    dup_fraction = float(duplicate_count / total_rows)

    bal_before: dict[str, int] = {}
    bal_after: dict[str, int] = {}

    if "label" in df.columns:
        bal_before = {str(k): int(v) for k, v in df["label"].value_counts().to_dict().items()}
        dedup_df = df.loc[~hashes.duplicated(keep="first")]
        bal_after = {str(k): int(v) for k, v in dedup_df["label"].value_counts().to_dict().items()}

    return {
        "total_rows": total_rows,
        "unique_rows": unique_count,
        "duplicate_rows": duplicate_count,
        "duplicate_fraction": dup_fraction,
        "class_balance_before": bal_before,
        "class_balance_after": bal_after,
    }


def find_cross_split_duplicates(
    splits: dict[str, pd.DataFrame],
    *,
    precision: int = 6,
) -> dict[str, Any]:
    """Audit cross-split row overlap / contamination."""
    split_names = list(splits.keys())
    split_hashes: dict[str, set[str]] = {}
    split_dfs: dict[str, pd.DataFrame] = {}

    for name, df in splits.items():
        h = hash_rows(df, precision=precision)
        df_annotated = df.copy()
        df_annotated["_row_hash"] = h
        split_dfs[name] = df_annotated
        split_hashes[name] = set(h.tolist())

    results: dict[str, Any] = {}

    for i in range(len(split_names)):
        for j in range(i + 1, len(split_names)):
            s1 = split_names[i]
            s2 = split_names[j]
            pair_key = f"{s1}-{s2}"

            overlap_set = split_hashes[s1].intersection(split_hashes[s2])
            overlap_count = len(overlap_set)

            min_len = min(len(splits[s1]), len(splits[s2]))
            frac = float(overlap_count / min_len) if min_len > 0 else 0.0

            by_label: dict[str, int] = {}
            if "label" in splits[s1].columns:
                df1 = split_dfs[s1]
                overlapping_rows = df1[df1["_row_hash"].isin(overlap_set)]
                by_label = {
                    str(k): int(v)
                    for k, v in overlapping_rows["label"].value_counts().to_dict().items()
                }

            results[pair_key] = {
                "overlap_count": overlap_count,
                "overlap_fraction_of_smaller": frac,
                "by_label": by_label,
            }

    return results


def nearest_neighbor_distance_distribution(
    test_df: pd.DataFrame,
    train_df: pd.DataFrame,
    *,
    sample_size: int = 5000,
    seed: int = 42,
) -> dict[str, Any]:
    """Assess feature space proximity between test and train distributions to spot near-duplicates."""
    rng = np.random.default_rng(seed)

    # Filter to purely numeric features
    common_cols = [
        c
        for c in test_df.select_dtypes(include=[np.number]).columns
        if c in train_df.columns and c not in ["label", "difficulty", "id"]
    ]
    if not common_cols:
        return {"test_to_train": {}, "train_to_train": {}}

    X_test = test_df[common_cols].to_numpy(dtype=float)
    X_train = train_df[common_cols].to_numpy(dtype=float)

    if len(X_test) > sample_size:
        idx_test = rng.choice(len(X_test), size=sample_size, replace=False)
        X_test = X_test[idx_test]

    if len(X_train) > sample_size:
        idx_train = rng.choice(len(X_train), size=sample_size, replace=False)
        X_train_sub = X_train[idx_train]
    else:
        X_train_sub = X_train

    nn = NearestNeighbors(n_neighbors=2, metric="euclidean")
    nn.fit(X_train_sub)

    # Test to Train nearest distance
    dist_test, _ = nn.kneighbors(X_test, n_neighbors=1)
    dist_test_flat = dist_test.flatten()

    # Train to Train (leave-one-out, distance to 2nd neighbor)
    dist_train, _ = nn.kneighbors(X_train_sub, n_neighbors=2)
    dist_train_flat = dist_train[:, 1].flatten()

    def _dist_summary(arr: np.ndarray) -> dict[str, float]:
        if len(arr) == 0:
            return {}
        return {
            "mean": float(np.mean(arr)),
            "std": float(np.std(arr)),
            "min": float(np.min(arr)),
            "p25": float(np.percentile(arr, 25)),
            "median": float(np.median(arr)),
            "p75": float(np.percentile(arr, 75)),
            "max": float(np.max(arr)),
        }

    return {
        "test_to_train": _dist_summary(dist_test_flat),
        "train_to_train": _dist_summary(dist_train_flat),
    }


def check_group_leakage(
    features: pd.DataFrame,
    labels: pd.Series,
    group_col: str | None,
    *,
    seed: int = 42,
) -> dict[str, Any]:
    """Test for session or entity leakage by comparing random vs grouped split baseline models."""
    if group_col is None or group_col not in features.columns:
        return {"available": False, "reason": f"group column '{group_col}' not available in dataframe"}

    groups = features[group_col].to_numpy()
    X = features.drop(columns=[group_col]).select_dtypes(include=[np.number]).to_numpy()
    y = labels.to_numpy().astype(int)

    if len(np.unique(groups)) < 2:
        return {"available": False, "reason": "fewer than 2 distinct groups available"}

    # Random Split Model
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=seed, stratify=y)
    clf_rand = HistGradientBoostingClassifier(random_state=seed, max_iter=50)
    clf_rand.fit(X_tr, y_tr)
    y_score_rand = clf_rand.predict_proba(X_te)[:, 1]
    auc_rand = float(roc_auc_score(y_te, y_score_rand))

    # Grouped Split Model
    gkf = GroupKFold(n_splits=min(5, len(np.unique(groups))))
    tr_idx, te_idx = next(gkf.split(X, y, groups=groups))
    clf_group = HistGradientBoostingClassifier(random_state=seed, max_iter=50)
    clf_group.fit(X[tr_idx], y[tr_idx])
    y_score_group = clf_group.predict_proba(X[te_idx])[:, 1]
    auc_group = float(roc_auc_score(y[te_idx], y_score_group))

    return {
        "available": True,
        "group_col": group_col,
        "random_split_auc": auc_rand,
        "grouped_split_auc": auc_group,
        "delta": float(auc_rand - auc_group),
    }


def check_preprocessing_leakage(
    X_train: np.ndarray | pd.DataFrame,
    X_all: np.ndarray | pd.DataFrame,
) -> dict[str, Any]:
    """Detect whether standard scaler parameters fit on entire corpus differ from train-only fit."""
    X_tr_arr = np.asarray(X_train, dtype=float)
    X_all_arr = np.asarray(X_all, dtype=float)

    scaler_tr = StandardScaler().fit(X_tr_arr)
    scaler_all = StandardScaler().fit(X_all_arr)

    mean_diff = float(np.max(np.abs(scaler_tr.mean_ - scaler_all.mean_)))
    std_diff = float(np.max(np.abs(scaler_tr.scale_ - scaler_all.scale_)))

    leaked = mean_diff > 1e-6 or std_diff > 1e-6
    return {
        "leaked": leaked,
        "max_mean_diff": mean_diff,
        "max_std_diff": std_diff,
    }


def build_windows_partitioned(
    features: np.ndarray,
    labels: np.ndarray,
    partition_ids: np.ndarray,
    *,
    window_size: int = 20,
    stride: int = 1,
    label_strategy: str = "last_event",
) -> tuple[np.ndarray, np.ndarray]:
    """Extract sequence windows strictly confined to individual partitions to prevent boundary leakage."""
    windows: list[np.ndarray] = []
    window_labels: list[int] = []

    unique_parts = np.unique(partition_ids)
    for part in unique_parts:
        mask = (partition_ids == part)
        part_feats = features[mask]
        part_labs = labels[mask]

        n_events = len(part_feats)
        if n_events < window_size:
            continue

        for start in range(0, n_events - window_size + 1, stride):
            end = start + window_size
            windows.append(part_feats[start:end])
            if label_strategy == "last_event":
                window_labels.append(int(part_labs[end - 1]))
            else:
                # Any attack within window
                window_labels.append(int(np.any(part_labs[start:end] == 1)))

    if not windows:
        n_dim = features.shape[1] if features.ndim > 1 else 1
        return np.empty((0, window_size, n_dim)), np.empty((0,), dtype=int)

    return np.array(windows), np.array(window_labels, dtype=int)


def check_window_leakage(
    partition_ids: np.ndarray,
    window_size: int = 20,
    stride: int = 1,
) -> dict[str, Any]:
    """Verify that contiguous sliding windows will not span across partition boundaries."""
    n_partitions = len(np.unique(partition_ids))
    violations = 0
    total_windows = 0

    n_events = len(partition_ids)
    for start in range(0, n_events - window_size + 1, stride):
        end = start + window_size
        total_windows += 1
        window_partitions = np.unique(partition_ids[start:end])
        if len(window_partitions) > 1:
            violations += 1

    return {
        "safe": violations == 0,
        "n_partitions": n_partitions,
        "n_boundary_violations": violations,
        "total_possible_windows": total_windows,
    }


def category_coverage(
    train_categories: np.ndarray,
    val_categories: np.ndarray | None,
    test_categories: np.ndarray,
) -> dict[str, Any]:
    """Analyze attack categories across splits, identifying categories that appear solely in testing."""
    tr_set = set(np.asarray(train_categories).tolist())
    te_set = set(np.asarray(test_categories).tolist())
    va_set = set(np.asarray(val_categories).tolist()) if val_categories is not None else set()

    train_only = sorted(list(tr_set - te_set - va_set))
    test_only = sorted(list(te_set - tr_set - va_set))
    shared = sorted(list(tr_set.intersection(te_set)))

    return {
        "train_only": train_only,
        "test_only": test_only,
        "val_only": sorted(list(va_set - tr_set - te_set)) if val_categories is not None else None,
        "shared_train_test": shared,
        "train_category_count": len(tr_set),
        "test_category_count": len(te_set),
        "val_category_count": len(va_set) if val_categories is not None else None,
    }


def label_shuffle_ablation(
    X_train: np.ndarray | pd.DataFrame,
    y_train: np.ndarray,
    X_val: np.ndarray | pd.DataFrame,
    y_val: np.ndarray,
    *,
    seed: int = 42,
) -> dict[str, Any]:
    """Sanity test: Train model with permuted labels. AUC materially above 0.5 indicates leakage."""
    rng = np.random.default_rng(seed)
    y_train_shuffled = rng.permutation(np.asarray(y_train).astype(int))

    clf = HistGradientBoostingClassifier(random_state=seed, max_iter=50)
    clf.fit(X_train, y_train_shuffled)
    y_score = clf.predict_proba(X_val)[:, 1]

    auc_val = float(roc_auc_score(y_val, y_score))
    conclusion = "no leakage signal" if auc_val < 0.55 else "possible leakage"

    return {
        "shuffled_auc": auc_val,
        "expected_if_no_leakage": "~0.5",
        "conclusion": conclusion,
    }


def write_split_manifest(
    splits: dict[str, pd.DataFrame],
    config: dict[str, Any],
    path: Path | str,
) -> str:
    """Save split specification manifest with feature columns, row counts, and class balance."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    manifest = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "config": config,
        "splits": {
            name: {
                "rows": int(len(df)),
                "label_balance": {
                    str(k): int(v) for k, v in df["label"].value_counts().to_dict().items()
                }
                if "label" in df.columns
                else {},
                "feature_columns": [c for c in df.columns if c not in ["label", "attack_category"]],
            }
            for name, df in splits.items()
        },
    }

    content = json.dumps(manifest, indent=2)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(content)

    return hashlib.sha256(content.encode("utf-8")).hexdigest()

