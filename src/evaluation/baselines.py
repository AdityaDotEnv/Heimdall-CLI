"""src/evaluation/baselines.py — Classical ML and majority-class baselines.

Provides lightweight reference models evaluated on identical splits:
- Majority class classifier (zero-information baseline)
- Logistic Regression (linear baseline)
- HistGradientBoostingClassifier (tree-based tabular baseline)
- Random Forest (ensemble baseline)
"""

from __future__ import annotations

import time
from typing import Any, Callable

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression

from src.evaluation.metrics import compute_binary_metrics
from src.evaluation.thresholds import select_threshold


def majority_class_baseline(
    y_train: np.ndarray,
    y_test: np.ndarray,
) -> dict[str, Any]:
    """Metrics for trivial majority-class classifier predicting training mode."""
    y_train_arr = np.asarray(y_train).astype(int)
    y_test_arr = np.asarray(y_test).astype(int)

    n_pos = int(np.sum(y_train_arr == 1))
    majority = 1 if n_pos >= (len(y_train_arr) - n_pos) else 0

    y_pred = np.full(len(y_test_arr), majority, dtype=int)
    # Probability score is 1.0 if majority=1 else 0.0
    y_score = np.full(len(y_test_arr), float(majority), dtype=float)

    metrics = compute_binary_metrics(y_test_arr, y_score, y_pred)
    return {
        "model_name": "majority_class",
        "strategy": f"always predict class {majority}",
        "metrics": metrics,
        "train_time_seconds": 0.0,
    }


def train_logistic_regression(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int = 42,
    max_iter: int = 500,
) -> dict[str, Any]:
    """Train and calibrate Logistic Regression baseline."""
    t0 = time.time()
    clf = LogisticRegression(random_state=seed, max_iter=max_iter, class_weight="balanced")
    clf.fit(X_train, y_train)
    train_time = time.time() - t0

    val_scores = clf.predict_proba(X_val)[:, 1]
    # Calibrate threshold on validation
    thresh_info = select_threshold(y_val, val_scores, rule="max_recall_at_fpr_budget")

    return {
        "model_name": "logistic_regression",
        "model": clf,
        "validation_threshold": thresh_info["threshold"],
        "validation_metrics": thresh_info["achieved_metrics"],
        "train_time_seconds": train_time,
    }


def train_hist_gradient_boosting(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int = 42,
    max_iter: int = 100,
) -> dict[str, Any]:
    """Train and calibrate HistGradientBoostingClassifier baseline."""
    t0 = time.time()
    clf = HistGradientBoostingClassifier(
        random_state=seed, max_iter=max_iter, class_weight="balanced"
    )
    clf.fit(X_train, y_train)
    train_time = time.time() - t0

    val_scores = clf.predict_proba(X_val)[:, 1]
    thresh_info = select_threshold(y_val, val_scores, rule="max_recall_at_fpr_budget")

    return {
        "model_name": "hist_gradient_boosting",
        "model": clf,
        "validation_threshold": thresh_info["threshold"],
        "validation_metrics": thresh_info["achieved_metrics"],
        "train_time_seconds": train_time,
    }


def train_random_forest(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    *,
    seed: int = 42,
    n_estimators: int = 100,
) -> dict[str, Any]:
    """Train and calibrate RandomForestClassifier baseline."""
    t0 = time.time()
    clf = RandomForestClassifier(
        random_state=seed, n_estimators=n_estimators, class_weight="balanced", n_jobs=-1
    )
    clf.fit(X_train, y_train)
    train_time = time.time() - t0

    val_scores = clf.predict_proba(X_val)[:, 1]
    thresh_info = select_threshold(y_val, val_scores, rule="max_recall_at_fpr_budget")

    return {
        "model_name": "random_forest",
        "model": clf,
        "validation_threshold": thresh_info["threshold"],
        "validation_metrics": thresh_info["achieved_metrics"],
        "train_time_seconds": train_time,
    }


def multi_seed_baseline(
    train_fn: Callable[..., dict[str, Any]],
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    seeds: list[int],
) -> dict[str, Any]:
    """Run baseline across multiple seeds and compute mean and std of validation metrics."""
    results = [train_fn(X_train, y_train, X_val, y_val, seed=s) for s in seeds]
    metric_keys = ["accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "fnr"]

    aggregated: dict[str, dict[str, float]] = {}
    for k in metric_keys:
        vals = [r["validation_metrics"][k] for r in results if r["validation_metrics"].get(k) is not None]
        if vals:
            aggregated[k] = {"mean": float(np.mean(vals)), "std": float(np.std(vals))}

    return {
        "model_name": results[0]["model_name"],
        "seeds": seeds,
        "aggregated_metrics": aggregated,
        "runs": results,
    }

