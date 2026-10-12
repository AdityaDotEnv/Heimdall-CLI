"""tests/evaluation/test_splits.py — Unit tests for dataset partitioning and leakage audit."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.evaluation.splits import (
    build_windows_partitioned,
    category_coverage,
    check_group_leakage,
    check_preprocessing_leakage,
    check_window_leakage,
    deduplicate,
    find_cross_split_duplicates,
    hash_rows,
    label_shuffle_ablation,
    nearest_neighbor_distance_distribution,
    within_split_duplicate_rate,
    write_split_manifest,
)


def test_hash_rows_consistent():
    df = pd.DataFrame({"a": [1.1234567, 2.0], "b": ["x", "y"]})
    h1 = hash_rows(df, precision=6)
    h2 = hash_rows(df, precision=6)
    assert h1.tolist() == h2.tolist()


def test_hash_rows_detects_difference():
    df1 = pd.DataFrame({"a": [1.0, 2.0]})
    df2 = pd.DataFrame({"a": [1.0, 3.0]})
    h1 = hash_rows(df1)
    h2 = hash_rows(df2)
    assert h1.iloc[0] == h2.iloc[0]
    assert h1.iloc[1] != h2.iloc[1]


def test_find_cross_split_duplicates_detects_planted():
    train = pd.DataFrame({"f1": [1.0, 2.0, 3.0], "label": [0, 1, 0]})
    test = pd.DataFrame({"f1": [2.0, 3.0, 4.0], "label": [1, 0, 1]})
    res = find_cross_split_duplicates({"train": train, "test": test})
    assert res["train-test"]["overlap_count"] == 2


def test_find_cross_split_duplicates_no_overlap():
    train = pd.DataFrame({"f1": [1.0, 2.0]})
    test = pd.DataFrame({"f1": [3.0, 4.0]})
    res = find_cross_split_duplicates({"train": train, "test": test})
    assert res["train-test"]["overlap_count"] == 0


def test_within_split_duplicate_rate():
    df = pd.DataFrame({"f1": [1.0, 1.0, 2.0, 3.0], "label": [0, 0, 1, 1]})
    res = within_split_duplicate_rate(df)
    assert res["total_rows"] == 4
    assert res["unique_rows"] == 3
    assert res["duplicate_rows"] == 1


def test_deduplicate():
    df = pd.DataFrame({"f1": [1.0, 1.0, 2.0], "f2": ["a", "a", "b"]})
    dedup = deduplicate(df)
    assert len(dedup) == 2


def test_build_windows_partitioned_no_cross():
    # 2 partitions: 25 rows each. window_size=20 -> each partition should produce 6 windows
    features = np.arange(50).reshape(50, 1)
    labels = np.zeros(50, dtype=int)
    partition_ids = np.array([0] * 25 + [1] * 25)

    windows, w_labels = build_windows_partitioned(
        features, labels, partition_ids, window_size=20, stride=1
    )
    assert len(windows) == 12
    assert windows.shape == (12, 20, 1)


def test_build_windows_partitioned_small_partition():
    features = np.zeros((15, 2))
    labels = np.zeros(15, dtype=int)
    partition_ids = np.array([0] * 15)

    windows, _ = build_windows_partitioned(features, labels, partition_ids, window_size=20)
    assert len(windows) == 0


def test_check_window_leakage_safe():
    partition_ids = np.array([0] * 25)
    res = check_window_leakage(partition_ids, window_size=20)
    assert res["safe"] is True
    assert res["n_boundary_violations"] == 0


def test_category_coverage():
    train_cats = np.array(["dos", "probe", "normal"])
    test_cats = np.array(["dos", "r2l", "normal"])
    cov = category_coverage(train_cats, None, test_cats)
    assert cov["test_only"] == ["r2l"]
    assert cov["train_only"] == ["probe"]


def test_check_preprocessing_leakage_clean():
    X_train = np.array([[1.0, 2.0], [3.0, 4.0]])
    X_all = np.array([[1.0, 2.0], [3.0, 4.0], [50.0, 60.0]])
    res = check_preprocessing_leakage(X_train, X_all)
    assert res["leaked"] is True


def test_label_shuffle_ablation_random_data():
    rng = np.random.default_rng(42)
    X_train = rng.normal(size=(100, 4))
    y_train = rng.integers(0, 2, size=100)
    X_val = rng.normal(size=(50, 4))
    y_val = rng.integers(0, 2, size=50)

    res = label_shuffle_ablation(X_train, y_train, X_val, y_val, seed=42)
    assert "shuffled_auc" in res
    assert res["shuffled_auc"] < 0.70


def test_write_split_manifest(tmp_path: Path):
    df_tr = pd.DataFrame({"a": [1, 2], "label": [0, 1]})
    df_te = pd.DataFrame({"a": [3], "label": [0]})
    cfg = {"seed": 42}
    out_p = tmp_path / "manifest.json"

    h = write_split_manifest({"train": df_tr, "test": df_te}, cfg, out_p)
    assert len(h) == 64
    assert out_p.exists()
    with open(out_p) as fh:
        data = json.load(fh)
    assert "splits" in data


def test_nearest_neighbor_basic():
    df_te = pd.DataFrame({"f1": [1.0, 2.0], "f2": [0.5, 0.8]})
    df_tr = pd.DataFrame({"f1": [1.1, 2.1, 5.0], "f2": [0.4, 0.9, 2.0]})
    res = nearest_neighbor_distance_distribution(df_te, df_tr, sample_size=10)
    assert "test_to_train" in res
    assert "mean" in res["test_to_train"]


def test_check_group_leakage_no_group():
    feats = pd.DataFrame({"f1": [1, 2, 3]})
    labs = pd.Series([0, 1, 0])
    res = check_group_leakage(feats, labs, group_col=None)
    assert res["available"] is False

