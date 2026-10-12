"""src/evaluation/thresholds.py — Validation-only threshold selection and calibration.

Hard rules:
1. TEST-LABELLED INPUT IS STRICTLY FORBIDDEN: This module raises a ValueError
   if provided data labelled as 'test' or marked as held-out test data.
2. Threshold calibration is evaluated solely on validation split predictions.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve

from src.evaluation.metrics import compute_binary_metrics


def select_threshold(
    y_true: np.ndarray,
    y_score: np.ndarray,
    *,
    rule: str = "max_recall_at_fpr_budget",
    fpr_budget: float = 0.095,
    split_label: str = "validation",
) -> dict[str, Any]:
    """Select decision threshold strictly using validation data.

    Args:
        y_true: Ground truth binary labels (positive = 1 = attack).
        y_score: Predicted continuous probability scores in [0, 1].
        rule: Optimization criterion:
              - 'max_recall_at_fpr_budget': Maximize recall while validation FPR <= fpr_budget.
              - 'best_f1': Maximize F1 score on the validation PR curve.
              - 'youden_j': Maximize Youden's J statistic (Sensitivity + Specificity - 1).
        fpr_budget: Upper limit for false positive rate (default 0.095).
        split_label: Identifier of the split. Must NOT contain 'test'.

    Returns:
        dict containing chosen threshold, rule, validation metrics achieved, and split label.
    """
    if "test" in split_label.lower():
        raise ValueError(
            f"Violation of hard evaluation policy: select_threshold refused split '{split_label}'. "
            "Decision thresholds MUST be calibrated exclusively on validation partitions!"
        )

    y_true_arr = np.asarray(y_true).astype(int)
    y_score_arr = np.asarray(y_score, dtype=float)

    if len(y_true_arr) == 0:
        return {
            "threshold": 0.5,
            "rule": rule,
            "fpr_budget": fpr_budget,
            "achieved_metrics": {},
            "source_split": split_label,
        }

    fpr_vals, tpr_vals, roc_thresh = roc_curve(y_true_arr, y_score_arr, pos_label=1)
    prec_vals, rec_vals, pr_thresh = precision_recall_curve(y_true_arr, y_score_arr, pos_label=1)

    chosen_threshold: float = 0.5
    selected_metrics: dict[str, Any] = {}

    if rule == "max_recall_at_fpr_budget":
        # Filter operating points where FPR <= budget
        valid_indices = np.where(fpr_vals <= fpr_budget)[0]
        if len(valid_indices) > 0:
            # Pick the index maximizing TPR / recall within budget
            best_idx = valid_indices[np.argmax(tpr_vals[valid_indices])]
            chosen_threshold = float(roc_thresh[best_idx])
            # Handle roc_curve threshold edge cases (> 1.0)
            chosen_threshold = min(max(chosen_threshold, 0.0), 1.0)
        else:
            # If no point meets budget, select maximum threshold (conservative)
            chosen_threshold = float(np.max(y_score_arr))

    elif rule == "best_f1":
        # Calculate F1 across PR thresholds
        with np.errstate(divide="ignore", invalid="ignore"):
            f1_scores = 2 * (prec_vals * rec_vals) / (prec_vals + rec_vals)
            f1_scores = np.nan_to_num(f1_scores, nan=0.0)

        # precision_recall_curve thresholds has length (len(prec) - 1)
        if len(pr_thresh) > 0:
            best_idx = int(np.argmax(f1_scores[:-1]))
            chosen_threshold = float(pr_thresh[best_idx])
            chosen_threshold = min(max(chosen_threshold, 0.0), 1.0)
        else:
            chosen_threshold = 0.5

    elif rule == "youden_j":
        # J = TPR - FPR
        j_scores = tpr_vals - fpr_vals
        best_idx = int(np.argmax(j_scores))
        chosen_threshold = float(roc_thresh[best_idx])
        chosen_threshold = min(max(chosen_threshold, 0.0), 1.0)

    else:
        raise ValueError(f"Unknown threshold selection rule: {rule}")

    # Compute validation metrics achieved at the chosen threshold
    y_pred_val = (y_score_arr >= chosen_threshold).astype(int)
    achieved = compute_binary_metrics(y_true_arr, y_score_arr, y_pred_val)

    return {
        "threshold": float(chosen_threshold),
        "rule": rule,
        "fpr_budget": fpr_budget if rule == "max_recall_at_fpr_budget" else None,
        "achieved_metrics": achieved,
        "source_split": split_label,
    }


def write_threshold_artifact(
    threshold_result: dict[str, Any],
    *,
    checkpoint_sha256: str,
    split_manifest_hash: str,
    path: Path | str,
) -> Path:
    """Save calibrated threshold to JSON sidecar carrying full provenance."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    artifact = {
        "threshold": float(threshold_result["threshold"]),
        "rule": threshold_result["rule"],
        "fpr_budget": threshold_result.get("fpr_budget"),
        "source_split": threshold_result.get("source_split", "validation"),
        "checkpoint_sha256": checkpoint_sha256,
        "split_manifest_hash": split_manifest_hash,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_metrics": threshold_result.get("achieved_metrics", {}),
    }

    with open(target, "w", encoding="utf-8") as fh:
        json.dump(artifact, fh, indent=2)

    return target

