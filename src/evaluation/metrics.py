"""Classification and latency metrics for pipeline evaluation.

Everything here is computed from a confusion matrix rather than borrowed from
a library, so the definitions are visible at the point of use.  FPR and FNR in
particular are easy to quote the wrong way round, and a detector's value to a
SOC lives almost entirely in those two numbers.
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ConfusionMatrix:
    """Counts for a binary decision, with attack as the positive class."""

    true_positive: int
    true_negative: int
    false_positive: int
    false_negative: int

    @property
    def total(self) -> int:
        return self.true_positive + self.true_negative + self.false_positive + self.false_negative

    @property
    def actual_positive(self) -> int:
        return self.true_positive + self.false_negative

    @property
    def actual_negative(self) -> int:
        return self.true_negative + self.false_positive

    def as_dict(self) -> dict[str, int]:
        return {
            "true_positive": self.true_positive,
            "true_negative": self.true_negative,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
        }


@dataclass(frozen=True)
class ClassificationMetrics:
    """Derived rates. Every rate is 0.0 when its denominator is empty.

    A zero denominator means the question was never asked -- no benign traffic
    means no opportunity for a false positive -- so 0.0 is reported rather
    than a NaN that would propagate into the results table.
    """

    matrix: ConfusionMatrix
    dataset: str = ""
    model: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def accuracy(self) -> float:
        total = self.matrix.total
        return (self.matrix.true_positive + self.matrix.true_negative) / total if total else 0.0

    @property
    def false_positive_rate(self) -> float:
        """Benign traffic wrongly flagged. The number that drives analyst fatigue."""
        denominator = self.matrix.actual_negative
        return self.matrix.false_positive / denominator if denominator else 0.0

    @property
    def false_negative_rate(self) -> float:
        """Attacks missed. The number that drives risk."""
        denominator = self.matrix.actual_positive
        return self.matrix.false_negative / denominator if denominator else 0.0

    @property
    def precision(self) -> float:
        denominator = self.matrix.true_positive + self.matrix.false_positive
        return self.matrix.true_positive / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        """Also the detection rate; equal to 1 - false_negative_rate."""
        denominator = self.matrix.actual_positive
        return self.matrix.true_positive / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "dataset": self.dataset,
            "model": self.model,
            "accuracy": round(self.accuracy, 6),
            "false_positive_rate": round(self.false_positive_rate, 6),
            "false_negative_rate": round(self.false_negative_rate, 6),
            "precision": round(self.precision, 6),
            "recall": round(self.recall, 6),
            "f1": round(self.f1, 6),
            "confusion_matrix": self.matrix.as_dict(),
            "samples": self.matrix.total,
            "notes": list(self.notes),
        }


def confusion_matrix(y_true: Sequence[int], y_pred: Sequence[int]) -> ConfusionMatrix:
    """Build a confusion matrix from aligned label and prediction sequences."""
    if len(y_true) != len(y_pred):
        raise ValueError(f"length mismatch: {len(y_true)} labels vs {len(y_pred)} predictions")

    tp = tn = fp = fn = 0
    for truth, prediction in zip(y_true, y_pred):
        if prediction:
            if truth:
                tp += 1
            else:
                fp += 1
        elif truth:
            fn += 1
        else:
            tn += 1
    return ConfusionMatrix(true_positive=tp, true_negative=tn, false_positive=fp, false_negative=fn)


def evaluate(
    y_true: Sequence[int],
    y_pred: Sequence[int],
    *,
    dataset: str = "",
    model: str = "",
    notes: Sequence[str] = (),
) -> ClassificationMetrics:
    """Score a set of predictions against ground truth."""
    return ClassificationMetrics(
        matrix=confusion_matrix(y_true, y_pred),
        dataset=dataset,
        model=model,
        notes=list(notes),
    )


@dataclass(frozen=True)
class LatencyProfile:
    """Percentile latencies for one processing stage, in milliseconds.

    Percentiles rather than a mean: a mean hides the tail, and the tail is
    what an analyst waiting on a verdict actually experiences.
    """

    stage: str
    samples: int
    p50: float
    p95: float
    p99: float
    minimum: float
    maximum: float
    mean: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "samples": self.samples,
            "p50_ms": round(self.p50, 3),
            "p95_ms": round(self.p95, 3),
            "p99_ms": round(self.p99, 3),
            "min_ms": round(self.minimum, 3),
            "max_ms": round(self.maximum, 3),
            "mean_ms": round(self.mean, 3),
        }


def percentile(values: Sequence[float], fraction: float) -> float:
    """Linear-interpolated percentile.

    Written out rather than taken from numpy so the interpolation rule is
    explicit: with few samples, different conventions disagree materially,
    and a p99 computed from 20 samples should not look authoritative by
    accident.
    """
    if not values:
        return 0.0
    if not 0.0 <= fraction <= 1.0:
        raise ValueError(f"fraction must be in [0, 1], got {fraction}")

    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])

    position = fraction * (len(ordered) - 1)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return float(ordered[lower] * (1 - weight) + ordered[upper] * weight)


def latency_profile(stage: str, durations_ms: Sequence[float]) -> LatencyProfile:
    """Summarise a stage's durations at p50, p95 and p99."""
    values = [float(d) for d in durations_ms]
    if not values:
        return LatencyProfile(stage=stage, samples=0, p50=0.0, p95=0.0, p99=0.0, minimum=0.0, maximum=0.0, mean=0.0)
    return LatencyProfile(
        stage=stage,
        samples=len(values),
        p50=percentile(values, 0.50),
        p95=percentile(values, 0.95),
        p99=percentile(values, 0.99),
        minimum=min(values),
        maximum=max(values),
        mean=statistics.fmean(values),
    )
