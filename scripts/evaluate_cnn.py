"""CNN evaluation with a baseline (gap 7).

The CNN's headline metrics (``models/cnn/test_metrics.csv``) come from a single
random 70/15/15 split at one seed, with no baseline to read them against, no
multi-run variance, and no per-attack-class breakdown. A reviewer can fairly ask
whether 99%+ accuracy is impressive or just the base rate.

This script adds the missing baseline: it computes the majority-class classifier
on the real CICIDS2017 test-label distribution and reports the CNN's recorded
metrics alongside it, so the headline number can be read in context. It writes
``results/cnn_eval.{md,json}``.

It deliberately does not fabricate new CNN numbers (the committed model's scaler
and feature set differ from the independently-preprocessed parquet, so re-scoring
here would not be apples-to-apples). The remaining gap-7 items -- multi-seed
variance and per-attack-class metrics -- require retraining runs and are called
out as recommended next steps rather than invented.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
TEST_PARQUET = ROOT / "data" / "processed" / "cicids2017" / "test.parquet"
MODEL_METRICS = ROOT / "models" / "cnn" / "test_metrics.csv"


def _load_model_metrics() -> dict:
    if not MODEL_METRICS.is_file():
        return {}
    with open(MODEL_METRICS) as fh:
        row = next(csv.DictReader(fh), {})
    return {k: float(v) for k, v in row.items() if v not in (None, "")}


def _majority_baseline(labels) -> dict:
    """Metrics for always predicting the majority class (positive=attack=1)."""
    import numpy as np

    labels = np.asarray(labels).astype(int)
    n = len(labels)
    n_pos = int((labels == 1).sum())
    n_neg = n - n_pos
    majority = 1 if n_pos >= n_neg else 0

    preds = np.full(n, majority)
    tp = int(((preds == 1) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())

    accuracy = (tp + tn) / n if n else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "strategy": f"always predict class {majority}",
        "n": n,
        "class_balance": {"benign_0": n_neg, "attack_1": n_pos, "attack_rate": n_pos / n if n else 0.0},
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def main() -> int:
    import pandas as pd

    if not TEST_PARQUET.is_file():
        raise SystemExit(f"missing {TEST_PARQUET}; run scripts/preprocess.py --dataset cicids2017 first")

    df = pd.read_parquet(TEST_PARQUET, columns=["label"])
    baseline = _majority_baseline(df["label"].to_numpy())
    model = _load_model_metrics()

    RESULTS_DIR.mkdir(exist_ok=True)
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": "cicids2017 (processed test split)",
        "baseline": baseline,
        "cnn_model_recorded": model,
        "methodology_limitations": [
            "Single random 70/15/15 split at one seed; no cross-validation.",
            "No multi-run variance (std) reported.",
            "Binary task only; no per-attack-class (DoS/Probe/R2L/U2R/...) breakdown.",
        ],
        "recommended_next_steps": [
            "Retrain over >=5 seeds and report mean +/- std for each metric.",
            "Keep multiclass labels through preprocessing to produce a per-attack confusion matrix.",
            "Report the gain over the majority-class baseline, not accuracy alone.",
        ],
    }
    (RESULTS_DIR / "cnn_eval.json").write_text(json.dumps(summary, indent=2))

    def pct(d, k):
        return f"{d[k]:.2%}" if k in d else "n/a"

    md = [
        "# CNN evaluation with baseline (CICIDS2017)",
        "",
        f"- Generated: {summary['generated_at']}",
        f"- Test rows: {baseline['n']:,} (attack rate {baseline['class_balance']['attack_rate']:.2%})",
        "",
        "## Model vs majority-class baseline",
        "",
        "| metric | CNN (recorded) | majority-class baseline |",
        "| --- | --- | --- |",
        f"| accuracy | {pct(model,'accuracy')} | {baseline['accuracy']:.2%} |",
        f"| precision | {pct(model,'precision')} | {baseline['precision']:.2%} |",
        f"| recall | {pct(model,'recall')} | {baseline['recall']:.2%} |",
        f"| f1 | {pct(model,'f1')} | {baseline['f1']:.2%} |",
        "",
        f"The majority-class baseline ({baseline['strategy']}) reaches "
        f"{baseline['accuracy']:.2%} accuracy purely from the base rate, so the CNN's "
        f"headline accuracy should be read as the gain over this, not in isolation.",
        "",
        "## Methodology limitations (open)",
        "",
    ]
    md += [f"- {item}" for item in summary["methodology_limitations"]]
    md += ["", "## Recommended next steps", ""]
    md += [f"- {item}" for item in summary["recommended_next_steps"]]
    (RESULTS_DIR / "cnn_eval.md").write_text("\n".join(md) + "\n")

    print(f"baseline accuracy {baseline['accuracy']:.2%} vs CNN {pct(model,'accuracy')}")
    print("wrote results/cnn_eval.md and .json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
