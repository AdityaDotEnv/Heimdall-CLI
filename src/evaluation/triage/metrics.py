"""Metrics for triage benchmark v2 (issue #135).

Multi-class metrics use all cases and the four verdicts.

Binary metrics answer "should this alert be escalated to an analyst now?"
with this documented mapping:

* positive truth  = expected ``escalate``; negative truth = expected ``benign``;
* cases whose expected label is ``monitor`` or ``insufficient_data`` are
  **excluded** from the binary denominators (they are neither "act now" nor
  "safe to close");
* a prediction counts as positive only if it is ``escalate``; ``monitor``,
  ``insufficient_data`` and ``benign`` are negative predictions.

So FPR = benign cases predicted escalate / benign cases, and
FNR = escalate cases not predicted escalate / escalate cases.

Because the binary view hides the most dangerous error, the
**unsafe-benign rate** is reported separately: the fraction of cases whose
expected label is *not* benign that were predicted ``benign``.

Confidence intervals are percentile bootstraps that resample *scenario
variants* (both instances of a variant move together), since instances of
one variant are near-duplicates and resampling them independently would
understate uncertainty.
"""

from __future__ import annotations

import math
import random
from typing import Any, Callable, Sequence

from .playbook import LABELS

POSITIVE = "escalate"
NEGATIVE = "benign"


def confusion_matrix(y_true: Sequence[str], y_pred: Sequence[str], labels: Sequence[str] = LABELS) -> dict[str, dict[str, int]]:
    """``matrix[true][pred]`` counts over ``labels`` (unknown predictions -> their own column)."""
    cols = list(labels) + sorted({p for p in y_pred if p not in labels})
    matrix = {t: {p: 0 for p in cols} for t in labels}
    for t, p in zip(y_true, y_pred):
        matrix[t][p] += 1
    return matrix


def per_class(y_true: Sequence[str], y_pred: Sequence[str], labels: Sequence[str] = LABELS) -> dict[str, dict[str, float | int | None]]:
    out: dict[str, dict[str, float | int | None]] = {}
    for lab in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p == lab)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != lab and p == lab)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p != lab)
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        f1 = (2 * precision * recall / (precision + recall)) if precision and recall else (0.0 if precision is not None and recall is not None else None)
        out[lab] = {"precision": precision, "recall": recall, "f1": f1, "support": tp + fn, "predicted": tp + fp}
    return out


def accuracy(y_true: Sequence[str], y_pred: Sequence[str]) -> float | None:
    return sum(1 for t, p in zip(y_true, y_pred) if t == p) / len(y_true) if y_true else None


def macro_f1(y_true: Sequence[str], y_pred: Sequence[str]) -> float | None:
    scores = [v["f1"] for v in per_class(y_true, y_pred).values() if v["support"]]
    scores = [s if s is not None else 0.0 for s in scores]
    return sum(scores) / len(scores) if scores else None


def binary(y_true: Sequence[str], y_pred: Sequence[str]) -> dict[str, Any]:
    pairs = [(t, p) for t, p in zip(y_true, y_pred) if t in (POSITIVE, NEGATIVE)]
    tp = sum(1 for t, p in pairs if t == POSITIVE and p == POSITIVE)
    fn = sum(1 for t, p in pairs if t == POSITIVE and p != POSITIVE)
    fp = sum(1 for t, p in pairs if t == NEGATIVE and p == POSITIVE)
    tn = sum(1 for t, p in pairs if t == NEGATIVE and p != POSITIVE)
    pos, neg = tp + fn, fp + tn
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / pos if pos else None
    return {
        "mapping": "positive=escalate; negatives=benign; monitor/insufficient_data truths excluded; only 'escalate' predictions are positive",
        "denominator_cases": len(pairs),
        "excluded_cases": len(y_true) - len(pairs),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": (2 * precision * recall / (precision + recall)) if precision and recall else None,
        "fpr": fp / neg if neg else None,
        "fnr": fn / pos if pos else None,
    }


def unsafe_benign_rate(y_true: Sequence[str], y_pred: Sequence[str]) -> float | None:
    """Share of not-benign cases (escalate/monitor/insufficient_data) predicted benign."""
    pool = [(t, p) for t, p in zip(y_true, y_pred) if t != NEGATIVE]
    return sum(1 for _, p in pool if p == NEGATIVE) / len(pool) if pool else None


def percentile(values: Sequence[float], q: float) -> float | None:
    data = sorted(v for v in values if v is not None)
    if not data:
        return None
    k = (len(data) - 1) * q
    lo, hi = math.floor(k), math.ceil(k)
    return data[lo] if lo == hi else data[lo] + (data[hi] - data[lo]) * (k - lo)


def bootstrap_ci(
    records: Sequence[dict[str, Any]],
    statistic: Callable[[Sequence[dict[str, Any]]], float | None],
    *,
    cluster_key: Callable[[dict[str, Any]], Any] = lambda r: (r["family"], r["variant"]),
    n_resamples: int = 1000,
    alpha: float = 0.05,
    seed: int = 0,
) -> dict[str, Any]:
    """Percentile bootstrap CI resampling clusters (default: scenario variants)."""
    clusters: dict[Any, list[dict[str, Any]]] = {}
    for record in records:
        clusters.setdefault(cluster_key(record), []).append(record)
    keys = list(clusters)
    point = statistic(records)
    if len(keys) < 2:
        return {"point": point, "low": None, "high": None, "n_resamples": 0, "clusters": len(keys)}
    rng = random.Random(seed)
    stats = []
    for _ in range(n_resamples):
        sample = [r for k in (rng.choice(keys) for _ in keys) for r in clusters[k]]
        value = statistic(sample)
        if value is not None:
            stats.append(value)
    return {
        "point": point,
        "low": percentile(stats, alpha / 2),
        "high": percentile(stats, 1 - alpha / 2),
        "n_resamples": n_resamples,
        "clusters": len(keys),
        "alpha": alpha,
        "cluster_unit": "scenario variant",
    }


def summarize(records: Sequence[dict[str, Any]], *, seed: int = 0, n_resamples: int = 1000) -> dict[str, Any]:
    """All metrics for one system on one split.

    Each record needs ``expected_label``, ``predicted_label``, ``family``,
    ``variant``; optional ``schema_valid``, ``latency_s``, ``ioc_total``,
    ``ioc_supported``, ``ioc_unsupported``, ``ioc_inferred``.
    """
    y_true = [r["expected_label"] for r in records]
    y_pred = [r["predicted_label"] for r in records]

    schema = [r.get("schema_valid") for r in records if r.get("schema_valid") is not None]
    ioc_total = sum(r.get("ioc_total") or 0 for r in records)
    ioc_supported = sum(r.get("ioc_supported") or 0 for r in records)
    ioc_unsupported = sum(r.get("ioc_unsupported") or 0 for r in records)
    ioc_inferred = sum(r.get("ioc_inferred") or 0 for r in records)
    latencies = [r["latency_s"] for r in records if r.get("latency_s") is not None]

    def stat(fn: Callable[[Sequence[str], Sequence[str]], Any]) -> Callable[[Sequence[dict[str, Any]]], Any]:
        return lambda rs: fn([r["expected_label"] for r in rs], [r["predicted_label"] for r in rs])

    return {
        "cases": len(records),
        "accuracy": accuracy(y_true, y_pred),
        "macro_f1": macro_f1(y_true, y_pred),
        "per_class": per_class(y_true, y_pred),
        "confusion_matrix": confusion_matrix(y_true, y_pred),
        "binary": binary(y_true, y_pred),
        "unsafe_benign_rate": unsafe_benign_rate(y_true, y_pred),
        "schema_valid_rate": (sum(1 for v in schema if v) / len(schema)) if schema else None,
        "schema_valid_denominator": len(schema),
        "ioc_grounding": {
            "returned": ioc_total,
            "supported": ioc_supported,
            "unsupported": ioc_unsupported,
            "inferred": ioc_inferred,
            "grounding_rate": (ioc_supported / ioc_total) if ioc_total else None,
            "definition": "supported / all IOCs returned by the model (whole-token match against supplied evidence)",
        },
        "latency_s": {
            "p50": percentile(latencies, 0.50),
            "p95": percentile(latencies, 0.95),
            "n": len(latencies),
        },
        "confidence_intervals": {
            "accuracy": bootstrap_ci(records, stat(accuracy), seed=seed, n_resamples=n_resamples),
            "macro_f1": bootstrap_ci(records, stat(macro_f1), seed=seed, n_resamples=n_resamples),
            "escalate_recall": bootstrap_ci(records, stat(lambda t, p: binary(t, p)["recall"]), seed=seed, n_resamples=n_resamples),
            "unsafe_benign_rate": bootstrap_ci(records, stat(unsafe_benign_rate), seed=seed, n_resamples=n_resamples),
        },
    }
