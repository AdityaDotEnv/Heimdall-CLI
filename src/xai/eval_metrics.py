"""Stability and faithfulness metrics for SHAP explanations (issue #107).

Two properties are measured for the CNN's SHAP explanations:

**Stability** -- the pairwise Jaccard similarity of the top-N feature sets
across repeated explanations of the *same* flow under small perturbations. A
stable explainer keeps surfacing the same features; an unstable one reshuffles
its answer when nothing meaningful changed.

**Faithfulness** -- the drop in attack probability when the top-N features are
neutralised. If the features SHAP highlighted really drive the prediction,
removing them should move it. Features are replaced with the training-set mean
(the scaler's mean), not zero: zero is an extreme value in raw feature space
and would conflate "feature removed" with "feature set to something absurd".

Definitions match `scripts/run_release_validation.py`, so the standalone
evaluation and the release roll-up cannot drift apart.

**Scope.** `synthetic_flows` builds inputs by perturbing the model's own
training mean. They exercise the explainer deterministically; they are not
captured traffic. Results describe explainer behaviour on synthetic inputs and
are not a claim about explanation quality on deployment telemetry.
"""

from __future__ import annotations

import statistics
from datetime import datetime, timezone
from typing import Any

import numpy as np

DEFAULT_TOP_N = 10
DEFAULT_STABILITY_RUNS = 5
DEFAULT_FAITHFULNESS_TOP_N = 5
DEFAULT_PERTURBATION_STD = 0.01
MINIMUM_JACCARD_STABILITY = 0.70
MINIMUM_PROBABILITY_DROP = 0.10


def jaccard(left: set[str], right: set[str]) -> float:
    """Jaccard similarity. Two empty sets are identical, so 1.0."""
    union = left | right
    if not union:
        return 1.0
    return len(left & right) / len(union)


def stability_report(feature_sets: list[set[str]]) -> dict[str, Any]:
    """Pairwise Jaccard across repeated explanations of the same input."""
    if len(feature_sets) < 2:
        raise ValueError("At least two attribution runs are required for stability")
    scores = [
        jaccard(feature_sets[i], feature_sets[j])
        for i in range(len(feature_sets))
        for j in range(i + 1, len(feature_sets))
    ]
    return {
        "pairwise_jaccard": [float(score) for score in scores],
        "mean_jaccard": float(statistics.mean(scores)),
        "min_jaccard": float(min(scores)),
        "runs": len(feature_sets),
    }


def synthetic_flows(
    columns: list[str],
    n: int = 10,
    detector: Any | None = None,
    seed: int = 42,
) -> list[dict[str, float]]:
    """Deterministic synthetic flows in the detector's column order.

    Centred on the model's training mean when a detector is supplied, so the
    inputs sit in a region the model was actually fitted on. Without one, the
    flows are standard normal, which is still deterministic but less
    representative -- the caller should prefer passing the detector.
    """
    rng = np.random.default_rng(seed)
    count = len(columns)

    if detector is not None and getattr(detector, "_scaler_mean", None) is not None:
        centre = np.asarray(detector._scaler_mean, dtype=np.float64)
        spread = np.asarray(detector._scaler_scale, dtype=np.float64)
    else:
        centre = np.zeros(count, dtype=np.float64)
        spread = np.ones(count, dtype=np.float64)

    flows: list[dict[str, float]] = []
    for _ in range(n):
        values = centre + rng.normal(0.0, 1.0, count) * spread
        flows.append({name: float(values[index]) for index, name in enumerate(columns)})
    return flows


def _attack_probability(detector: Any, features: dict[str, float]) -> float:
    """Model score for a synthetic/perturbed vector.

    These vectors are research inputs, not telemetry, so they are scored with
    the evaluation-only ``predict_proba_raw`` instead of the mapping-gated
    ``predict_features`` (which rejects e.g. non-integer packet counts).
    """
    if hasattr(type(detector), "predict_proba_raw"):
        row = [float(features[col]) for col in detector._feature_columns]
        return float(detector.predict_proba_raw(row)[0])
    classification = detector.predict_features(features)
    return float(classification.class_probabilities["attack"])


def evaluate_flow(
    features: dict[str, float],
    detector: Any,
    explainer: Any,
    top_n: int = DEFAULT_TOP_N,
    stability_runs: int = DEFAULT_STABILITY_RUNS,
    faithfulness_top_n: int = DEFAULT_FAITHFULNESS_TOP_N,
    perturbation_std: float = DEFAULT_PERTURBATION_STD,
    seed: int = 42,
) -> dict[str, Any]:
    """Stability and faithfulness for a single flow."""
    columns = list(detector._feature_columns)
    mean = np.asarray(detector._scaler_mean, dtype=np.float64)
    scale = np.asarray(detector._scaler_scale, dtype=np.float64)
    rng = np.random.default_rng(seed)

    original_scaled = explainer._scale_batch([features])[0]

    feature_sets: list[set[str]] = []
    deltas: list[float] = []
    for _ in range(stability_runs):
        # Perturb in scaled space so every feature is nudged comparably,
        # regardless of its raw magnitude.
        perturbed_scaled = original_scaled + rng.normal(
            0.0, perturbation_std, original_scaled.shape
        ).astype(np.float32)
        perturbed = {
            name: float(perturbed_scaled[index] * scale[index] + mean[index])
            for index, name in enumerate(columns)
        }

        values = explainer.shap_values(perturbed)
        ranked = np.argsort(-np.abs(values))
        feature_sets.append({columns[int(i)] for i in ranked[:top_n]})

        base = _attack_probability(detector, perturbed)
        masked = dict(perturbed)
        for index in ranked[:faithfulness_top_n]:
            masked[columns[int(index)]] = float(mean[int(index)])
        deltas.append(base - _attack_probability(detector, masked))

    return {
        "stability": stability_report(feature_sets),
        "faithfulness": {
            "probability_drop": [float(delta) for delta in deltas],
            "mean_probability_drop": float(statistics.mean(deltas)),
            "ablated_features": faithfulness_top_n,
            "ablation_baseline": "training-set mean (scaler mean) in raw feature space",
        },
    }


def run_eval(
    flows: list[dict[str, float]],
    detector: Any,
    explainer: Any,
    top_n: int = DEFAULT_TOP_N,
    stability_runs: int = DEFAULT_STABILITY_RUNS,
    faithfulness_top_n: int = DEFAULT_FAITHFULNESS_TOP_N,
    perturbation_std: float = DEFAULT_PERTURBATION_STD,
    seed: int = 42,
    minimum_stability: float = MINIMUM_JACCARD_STABILITY,
    minimum_probability_drop: float = MINIMUM_PROBABILITY_DROP,
) -> dict[str, Any]:
    """Evaluate SHAP stability and faithfulness over several flows.

    `pass` reports whether both aggregate scores clear their documented
    thresholds. It is a readable summary of the measurement, not a gate that
    anything is tuned to satisfy -- the per-flow numbers are the evidence.
    """
    if not flows:
        raise ValueError("At least one flow is required")

    per_flow: list[dict[str, Any]] = []
    for index, features in enumerate(flows):
        result = evaluate_flow(
            features,
            detector,
            explainer,
            top_n=top_n,
            stability_runs=stability_runs,
            faithfulness_top_n=faithfulness_top_n,
            perturbation_std=perturbation_std,
            # Vary the seed per flow so runs are independent but reproducible.
            seed=seed + index,
        )
        result["flow_index"] = index
        per_flow.append(result)

    stabilities = [entry["stability"]["mean_jaccard"] for entry in per_flow]
    faithfulness = [entry["faithfulness"]["mean_probability_drop"] for entry in per_flow]
    mean_stability = float(statistics.mean(stabilities))
    mean_faithfulness = float(statistics.mean(faithfulness))

    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "explainer": "shap.GradientExplainer via CNNExplainer",
        "input_scope": (
            "deterministic synthetic flows centred on the model's training mean; "
            "not captured traffic and not deployment-representative"
        ),
        "claim_scope": "synthetic_input_smoke_evaluation",
        "configuration": {
            "flows": len(flows),
            "stability_top_n": top_n,
            "stability_runs_per_flow": stability_runs,
            "faithfulness_ablated_features": faithfulness_top_n,
            "perturbation_std_scaled": perturbation_std,
            "random_seed": seed,
            "feature_count": len(detector._feature_columns),
        },
        "thresholds": {
            "minimum_jaccard_stability": minimum_stability,
            "minimum_probability_drop": minimum_probability_drop,
        },
        "per_flow": per_flow,
        "mean_stability": mean_stability,
        "min_stability": float(min(stabilities)),
        "mean_faithfulness_delta": mean_faithfulness,
        "min_faithfulness_delta": float(min(faithfulness)),
        "stability_pass": mean_stability >= minimum_stability,
        "faithfulness_pass": mean_faithfulness >= minimum_probability_drop,
        "pass": bool(
            mean_stability >= minimum_stability and mean_faithfulness >= minimum_probability_drop
        ),
    }
