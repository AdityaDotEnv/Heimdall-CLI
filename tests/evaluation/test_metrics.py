"""tests/evaluation/test_metrics.py — Unit tests for canonical metrics module."""

from __future__ import annotations

import numpy as np
import pytest

from src.evaluation.metrics import (
    METRIC_NAMES,
    bootstrap_ci,
    compute_binary_metrics,
    compute_per_category_metrics,
    compute_per_class_metrics,
    is_degenerate_classifier,
)


def test_perfect_classifier():
    y_true = np.array([1, 1, 0, 0])
    y_pred = np.array([1, 1, 0, 0])
    y_score = np.array([0.9, 0.8, 0.1, 0.2])

    metrics = compute_binary_metrics(y_true, y_score, y_pred)
    assert metrics["accuracy"] == 1.0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert metrics["fpr"] == 0.0
    assert metrics["fnr"] == 0.0
    assert metrics["roc_auc"] == 1.0
    assert metrics["pr_auc"] == 1.0
    assert metrics["degenerate_classifier"] is False
    assert metrics["confusion_matrix"] == {"tp": 2, "fp": 0, "tn": 2, "fn": 0}


def test_degenerate_all_positive():
    y_true = np.array([1, 1, 0, 0])
    y_pred = np.array([1, 1, 1, 1])
    y_score = np.array([0.9, 0.8, 0.6, 0.7])

    metrics = compute_binary_metrics(y_true, y_score, y_pred)
    assert metrics["confusion_matrix"]["tn"] == 0
    assert metrics["degenerate_classifier"] is True
    assert metrics["recall"] == 1.0
    assert metrics["fpr"] == 1.0


def test_degenerate_all_negative():
    y_true = np.array([1, 1, 0, 0])
    y_pred = np.array([0, 0, 0, 0])

    metrics = compute_binary_metrics(y_true, None, y_pred)
    assert metrics["confusion_matrix"]["tp"] == 0
    assert metrics["degenerate_classifier"] is True
    assert metrics["recall"] == 0.0
    assert metrics["roc_auc"] is None


def test_known_confusion_matrix():
    y_true = np.array([1] * 5 + [0] * 5)
    y_pred = np.array([1, 1, 1, 0, 0, 1, 0, 0, 0, 0])

    metrics = compute_binary_metrics(y_true, None, y_pred)
    assert metrics["confusion_matrix"] == {"tp": 3, "fp": 1, "tn": 4, "fn": 2}
    assert metrics["precision"] == pytest.approx(3 / 4)
    assert metrics["recall"] == pytest.approx(3 / 5)
    assert metrics["fpr"] == pytest.approx(1 / 5)
    assert metrics["fnr"] == pytest.approx(2 / 5)


def test_roc_auc_pr_auc_known():
    y_true = np.array([1, 1, 1, 0, 0, 0])
    y_score = np.array([0.9, 0.7, 0.4, 0.3, 0.2, 0.1])
    y_pred = (y_score >= 0.5).astype(int)

    metrics = compute_binary_metrics(y_true, y_score, y_pred)
    assert metrics["roc_auc"] == 1.0
    assert metrics["pr_auc"] == 1.0


def test_y_score_none():
    y_true = np.array([1, 0])
    y_pred = np.array([1, 0])
    metrics = compute_binary_metrics(y_true, None, y_pred)
    assert metrics["roc_auc"] is None
    assert metrics["pr_auc"] is None


def test_per_class_metrics():
    y_true = np.array([0, 0, 1, 1, 2, 2])
    y_pred = np.array([0, 1, 1, 1, 2, 0])
    res = compute_per_class_metrics(y_true, y_pred, class_names=["benign", "dos", "probe"])
    assert len(res) == 3
    assert res[0]["class_name"] == "benign"
    assert res[0]["support"] == 2


def test_per_category_metrics():
    y_true = np.array([1, 1, 0, 0, 1, 0])
    y_pred = np.array([1, 0, 0, 1, 1, 0])
    categories = np.array(["dos", "dos", "benign", "benign", "probe", "probe"])

    res = compute_per_category_metrics(y_true, y_pred, categories)
    assert len(res) == 3
    cat_names = {r["category"] for r in res}
    assert "dos" in cat_names
    assert "probe" in cat_names


def test_bootstrap_ci_shape():
    y_true = np.array([1, 1, 0, 0, 1, 0, 1, 0])
    y_score = np.array([0.8, 0.7, 0.2, 0.3, 0.9, 0.1, 0.6, 0.4])

    def metric_fn(yt, ys):
        return float(np.mean(ys[yt == 1]))

    res = bootstrap_ci(y_true, y_score, metric_fn, n_iterations=100, seed=42)
    assert "mean" in res and "ci_lower" in res and "ci_upper" in res
    assert res["ci_lower"] <= res["mean"] <= res["ci_upper"]


def test_is_degenerate_classifier():
    assert is_degenerate_classifier({"tp": 0, "tn": 10}) is True
    assert is_degenerate_classifier({"tp": 10, "tn": 0}) is True
    assert is_degenerate_classifier({"tp": 10, "tn": 10}) is False


def test_empty_input():
    metrics = compute_binary_metrics(np.array([]), None, np.array([]))
    assert metrics["accuracy"] == 0.0
    assert metrics["support"]["total"] == 0


def test_single_class_input():
    y_true = np.array([1, 1, 1])
    y_score = np.array([0.8, 0.9, 0.7])
    y_pred = np.array([1, 1, 1])
    metrics = compute_binary_metrics(y_true, y_score, y_pred)
    assert metrics["roc_auc"] is None
    assert metrics["degenerate_classifier"] is True

