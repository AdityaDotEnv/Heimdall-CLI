"""src/evaluation/metrics.py — Canonical evaluation metrics for Heimdall detectors.

Single source of truth for all metric computations across both the CNN and LSTM
detectors, baseline models, and Colab evaluation pipelines.
The positive class is strictly defined as positive_label = 1 (attack).
"""

from __future__ import annotations

from typing import Any, Callable

import numpy as np
from sklearn.metrics import (
    classification_report,
    confusion_matrix as sk_confusion_matrix,
    precision_recall_curve,
    auc,
    roc_auc_score,
)

METRIC_NAMES: list[str] = [
    "accuracy",
    "precision",
    "recall",
    "f1",
    "roc_auc",
    "pr_auc",
    "fpr",
    "fnr",
]


def is_degenerate_classifier(cm: dict[str, int]) -> bool:
    """Return True if the classifier is degenerate (all-positive or all-negative).

    Degenerate condition: True Negatives == 0 or True Positives == 0.
    """
    return int(cm.get("tn", 0)) == 0 or int(cm.get("tp", 0)) == 0


def compute_binary_metrics(
    y_true: np.ndarray,
    y_score: np.ndarray | None,
    y_pred: np.ndarray,
    *,
    positive_label: int = 1,
) -> dict[str, Any]:
    """Compute complete binary classification metrics.

    Args:
        y_true: Ground truth binary labels (0 or 1).
        y_score: Continuous probability scores / decision values for positive class (or None).
        y_pred: Predicted binary labels (0 or 1).
        positive_label: Label index denoting attack / positive class (default 1).

    Returns:
        dict containing confusion_matrix, accuracy, precision, recall, f1,
        roc_auc, pr_auc, fpr, fnr, support, and degenerate_classifier.
    """
    y_true_arr = np.asarray(y_true).astype(int)
    y_pred_arr = np.asarray(y_pred).astype(int)

    total_samples = len(y_true_arr)
    if total_samples == 0:
        return {
            "confusion_matrix": {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
            "accuracy": 0.0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "roc_auc": None,
            "pr_auc": None,
            "fpr": 0.0,
            "fnr": 0.0,
            "support": {"total": 0, "positive": 0, "negative": 0},
            "degenerate_classifier": True,
        }

    pos_mask = (y_true_arr == positive_label)
    n_pos = int(np.sum(pos_mask))
    n_neg = int(total_samples - n_pos)

    # Compute confusion matrix elements manually / with sklearn for consistency
    tp = int(np.sum((y_pred_arr == positive_label) & (y_true_arr == positive_label)))
    fp = int(np.sum((y_pred_arr == positive_label) & (y_true_arr != positive_label)))
    fn = int(np.sum((y_pred_arr != positive_label) & (y_true_arr == positive_label)))
    tn = int(np.sum((y_pred_arr != positive_label) & (y_true_arr != positive_label)))

    cm = {"tp": tp, "fp": fp, "tn": tn, "fn": fn}

    accuracy = float((tp + tn) / total_samples) if total_samples > 0 else 0.0
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    roc_auc: float | None = None
    pr_auc: float | None = None

    if y_score is not None:
        y_score_arr = np.asarray(y_score, dtype=float)
        # ROC-AUC and PR-AUC require at least 2 distinct classes in y_true
        unique_classes = np.unique(y_true_arr)
        if len(unique_classes) > 1 and len(y_score_arr) == total_samples:
            try:
                roc_auc = float(roc_auc_score(y_true_arr == positive_label, y_score_arr))
            except Exception:
                roc_auc = None

            try:
                precision_curve, recall_curve, _ = precision_recall_curve(
                    y_true_arr == positive_label, y_score_arr
                )
                pr_auc = float(auc(recall_curve, precision_curve))
            except Exception:
                pr_auc = None

    support = {"total": total_samples, "positive": n_pos, "negative": n_neg}
    degenerate = is_degenerate_classifier(cm)

    return {
        "confusion_matrix": cm,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "fpr": fpr,
        "fnr": fnr,
        "support": support,
        "degenerate_classifier": degenerate,
    }


def compute_per_class_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    *,
    class_names: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Compute precision, recall, f1, and support for each class."""
    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)

    unique_classes = sorted(list(set(y_true_arr).union(set(y_pred_arr))))
    if not unique_classes:
        return []

    report = classification_report(
        y_true_arr,
        y_pred_arr,
        labels=unique_classes,
        output_dict=True,
        zero_division=0,
    )

    results: list[dict[str, Any]] = []
    for idx, c in enumerate(unique_classes):
        key = str(c)
        stats = report.get(key, {})
        name = class_names[idx] if (class_names and idx < len(class_names)) else key
        results.append({
            "class_label": c,
            "class_name": name,
            "precision": float(stats.get("precision", 0.0)),
            "recall": float(stats.get("recall", 0.0)),
            "f1": float(stats.get("f1-score", 0.0)),
            "support": int(stats.get("support", 0)),
        })
    return results


def compute_per_category_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    categories: np.ndarray,
    *,
    category_names: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Compute detection metrics partitioned by granular attack category.

    For each category subset, evaluates binary prediction accuracy and detection rate (recall).
    """
    y_true_arr = np.asarray(y_true).astype(int)
    y_pred_arr = np.asarray(y_pred).astype(int)
    cat_arr = np.asarray(categories)

    unique_cats = sorted(list(set(cat_arr)))
    results: list[dict[str, Any]] = []

    for idx, cat in enumerate(unique_cats):
        mask = (cat_arr == cat)
        sub_true = y_true_arr[mask]
        sub_pred = y_pred_arr[mask]
        sub_total = int(len(sub_true))

        correct = int(np.sum(sub_true == sub_pred))
        accuracy = float(correct / sub_total) if sub_total > 0 else 0.0

        # Sub-metrics for detection in this category
        tp = int(np.sum((sub_pred == 1) & (sub_true == 1)))
        fp = int(np.sum((sub_pred == 1) & (sub_true == 0)))
        fn = int(np.sum((sub_pred == 0) & (sub_true == 1)))
        tn = int(np.sum((sub_pred == 0) & (sub_true == 0)))

        prec = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        rec = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1_score = float(2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

        name = category_names[idx] if (category_names and idx < len(category_names)) else str(cat)

        results.append({
            "category": name,
            "support": sub_total,
            "correct": correct,
            "accuracy": accuracy,
            "precision": prec,
            "recall": rec,
            "f1": f1_score,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
        })

    return results


def bootstrap_ci(
    y_true: np.ndarray,
    y_score: np.ndarray,
    metric_fn: Callable[[np.ndarray, np.ndarray], float],
    *,
    n_iterations: int = 1000,
    confidence: float = 0.95,
    seed: int = 42,
) -> dict[str, float]:
    """Compute empirical bootstrap confidence interval for a given metric function."""
    rng = np.random.default_rng(seed)
    y_true_arr = np.asarray(y_true)
    y_score_arr = np.asarray(y_score)
    n_samples = len(y_true_arr)

    if n_samples == 0:
        return {"mean": 0.0, "std": 0.0, "ci_lower": 0.0, "ci_upper": 0.0}

    scores: list[float] = []
    for _ in range(n_iterations):
        indices = rng.choice(n_samples, size=n_samples, replace=True)
        sample_true = y_true_arr[indices]
        sample_score = y_score_arr[indices]

        # Ensure bootstrap sample contains at least two classes if metric requires it
        if len(np.unique(sample_true)) < 2:
            continue

        try:
            val = float(metric_fn(sample_true, sample_score))
            if not np.isnan(val):
                scores.append(val)
        except Exception:
            continue

    if not scores:
        return {"mean": 0.0, "std": 0.0, "ci_lower": 0.0, "ci_upper": 0.0}

    scores_arr = np.array(scores)
    alpha = (1.0 - confidence) / 2.0
    lower_pct = alpha * 100
    upper_pct = (1.0 - alpha) * 100

    ci_lower = float(np.percentile(scores_arr, lower_pct))
    ci_upper = float(np.percentile(scores_arr, upper_pct))
    mean_val = float(np.mean(scores_arr))
    std_val = float(np.std(scores_arr))

    return {
        "mean": mean_val,
        "std": std_val,
        "ci_lower": ci_lower,
        "ci_upper": ci_upper,
    }

