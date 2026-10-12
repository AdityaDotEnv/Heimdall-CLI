"""tests/evaluation/test_baselines.py — Unit tests for classical reference baselines."""

from __future__ import annotations

import numpy as np
import pytest

from src.evaluation.baselines import (
    majority_class_baseline,
    multi_seed_baseline,
    train_hist_gradient_boosting,
    train_logistic_regression,
)


def test_majority_class_baseline():
    y_train = np.array([1, 1, 1, 0, 0])  # majority is 1
    y_test = np.array([1, 1, 0, 0])
    res = majority_class_baseline(y_train, y_test)
    assert res["model_name"] == "majority_class"
    assert res["metrics"]["confusion_matrix"]["tp"] == 2
    assert res["metrics"]["confusion_matrix"]["tn"] == 0
    assert res["metrics"]["degenerate_classifier"] is True


def test_train_logistic_regression_fixture():
    rng = np.random.default_rng(42)
    # Simple linearly separable 2D data
    X_train = np.vstack([rng.normal(loc=0.0, scale=0.5, size=(30, 2)), rng.normal(loc=3.0, scale=0.5, size=(30, 2))])
    y_train = np.array([0] * 30 + [1] * 30)

    X_val = np.vstack([rng.normal(loc=0.0, scale=0.5, size=(10, 2)), rng.normal(loc=3.0, scale=0.5, size=(10, 2))])
    y_val = np.array([0] * 10 + [1] * 10)

    res = train_logistic_regression(X_train, y_train, X_val, y_val, seed=42)
    assert res["model_name"] == "logistic_regression"
    assert "validation_threshold" in res
    assert res["validation_metrics"]["accuracy"] >= 0.80


def test_multi_seed_baseline():
    rng = np.random.default_rng(42)
    X_train = rng.normal(size=(40, 2))
    y_train = np.array([0] * 20 + [1] * 20)
    X_val = rng.normal(size=(20, 2))
    y_val = np.array([0] * 10 + [1] * 10)

    res = multi_seed_baseline(train_logistic_regression, X_train, y_train, X_val, y_val, seeds=[1, 2])
    assert res["model_name"] == "logistic_regression"
    assert "aggregated_metrics" in res
    assert "accuracy" in res["aggregated_metrics"]
    assert "mean" in res["aggregated_metrics"]["accuracy"]

