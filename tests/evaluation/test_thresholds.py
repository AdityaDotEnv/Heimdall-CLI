"""tests/evaluation/test_thresholds.py — Unit tests for threshold calibration."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from src.evaluation.thresholds import select_threshold, write_threshold_artifact


def test_select_threshold_refuses_test_split():
    y_true = np.array([1, 0])
    y_score = np.array([0.9, 0.1])
    with pytest.raises(ValueError, match="refused split"):
        select_threshold(y_true, y_score, split_label="test_held_out")

    with pytest.raises(ValueError, match="refused split"):
        select_threshold(y_true, y_score, split_label="KDDTest+")


def test_select_threshold_budget_fpr():
    # 10 negatives, 10 positives
    # Positives have scores 0.6 to 0.95
    # Negatives have scores 0.05 to 0.5
    # One false positive at score 0.45 (FPR = 1/10 = 0.10)
    y_true = np.array([1] * 10 + [0] * 10)
    y_score = np.array([0.6, 0.7, 0.8, 0.9, 0.75, 0.85, 0.65, 0.7, 0.8, 0.95] +
                       [0.1, 0.2, 0.05, 0.15, 0.25, 0.3, 0.35, 0.4, 0.45, 0.5])

    # With budget fpr=0.095, threshold must be > 0.45 to keep FPR <= 0.095
    res = select_threshold(y_true, y_score, rule="max_recall_at_fpr_budget", fpr_budget=0.095)
    assert res["threshold"] >= 0.45
    assert res["achieved_metrics"]["fpr"] <= 0.095
    assert res["rule"] == "max_recall_at_fpr_budget"


def test_select_threshold_best_f1():
    y_true = np.array([1, 1, 1, 0, 0])
    y_score = np.array([0.9, 0.8, 0.4, 0.2, 0.1])
    res = select_threshold(y_true, y_score, rule="best_f1")
    assert 0.1 <= res["threshold"] <= 0.9
    assert res["achieved_metrics"]["f1"] > 0.0


def test_select_threshold_youden_j():
    y_true = np.array([1, 1, 0, 0])
    y_score = np.array([0.9, 0.8, 0.2, 0.1])
    res = select_threshold(y_true, y_score, rule="youden_j")
    assert 0.2 <= res["threshold"] <= 0.8
    assert res["achieved_metrics"]["accuracy"] == 1.0


def test_write_threshold_artifact(tmp_path: Path):
    thresh_data = {
        "threshold": 0.42,
        "rule": "max_recall_at_fpr_budget",
        "fpr_budget": 0.095,
        "source_split": "validation",
        "achieved_metrics": {"recall": 0.95, "fpr": 0.05},
    }
    out_file = tmp_path / "threshold.json"
    written = write_threshold_artifact(
        thresh_data,
        checkpoint_sha256="abc123sha",
        split_manifest_hash="split123hash",
        path=out_file,
    )
    assert written.exists()
    with open(written) as fh:
        loaded = json.load(fh)
    assert loaded["threshold"] == 0.42
    assert loaded["checkpoint_sha256"] == "abc123sha"
    assert loaded["split_manifest_hash"] == "split123hash"

