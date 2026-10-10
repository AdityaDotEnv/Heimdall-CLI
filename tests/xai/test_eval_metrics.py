"""Regression checks for the SHAP stability/faithfulness metrics (issue #107).

These verify the metric definitions themselves against hand-computable cases
and lightweight fakes, so they run without a checkpoint and without SHAP. The
real explainer is exercised by scripts/eval_xai.py and the release validation
runner; what matters here is that the arithmetic and the report schema are
correct, and that the evaluation is reproducible.
"""

from __future__ import annotations

import numpy as np
import pytest

from src.xai.eval_metrics import (
    evaluate_flow,
    jaccard,
    run_eval,
    stability_report,
    synthetic_flows,
)

COLUMNS = [f"f{i}" for i in range(12)]


class FakeDetector:
    """Minimal stand-in exposing the attributes the metrics read."""

    def __init__(self, columns: list[str], probability: float = 0.8) -> None:
        self._feature_columns = list(columns)
        self._scaler_mean = np.zeros(len(columns), dtype=np.float64)
        self._scaler_scale = np.ones(len(columns), dtype=np.float64)
        self._probability = probability

    def predict_features(self, features: dict[str, float]):
        # Score falls as features approach the mean, so ablating the largest
        # contributors produces a positive, checkable faithfulness delta.
        magnitude = sum(abs(features[name]) for name in self._feature_columns)
        attack = min(0.99, magnitude / (magnitude + 10.0))

        class _Result:
            class_probabilities = {"attack": attack, "benign": 1.0 - attack}

        return _Result()


class FakeExplainer:
    """Attributes features by magnitude — deterministic and inspectable."""

    def __init__(self, detector: FakeDetector) -> None:
        self.detector = detector

    def _scale_batch(self, feature_dicts: list[dict[str, float]]) -> np.ndarray:
        columns = self.detector._feature_columns
        return np.array(
            [[float(d[name]) for name in columns] for d in feature_dicts],
            dtype=np.float32,
        )

    def shap_values(self, features: dict[str, float]) -> np.ndarray:
        return np.array(
            [float(features[name]) for name in self.detector._feature_columns],
            dtype=np.float64,
        )


# --------------------------------------------------------------------------- #
# Jaccard                                                                      #
# --------------------------------------------------------------------------- #


def test_jaccard_identical_sets_is_one() -> None:
    assert jaccard({"a", "b"}, {"a", "b"}) == 1.0


def test_jaccard_disjoint_sets_is_zero() -> None:
    assert jaccard({"a"}, {"b"}) == 0.0


def test_jaccard_partial_overlap() -> None:
    # |intersection| = 1, |union| = 3
    assert jaccard({"a", "b"}, {"b", "c"}) == pytest.approx(1 / 3)


def test_jaccard_of_two_empty_sets_is_one() -> None:
    """Two explainers that both selected nothing agree completely."""
    assert jaccard(set(), set()) == 1.0


# --------------------------------------------------------------------------- #
# Stability                                                                    #
# --------------------------------------------------------------------------- #


def test_stability_requires_at_least_two_runs() -> None:
    with pytest.raises(ValueError, match="At least two"):
        stability_report([{"a"}])


def test_stability_of_identical_runs_is_one() -> None:
    report = stability_report([{"a", "b"}] * 4)
    assert report["mean_jaccard"] == 1.0
    assert report["min_jaccard"] == 1.0
    assert report["runs"] == 4
    assert len(report["pairwise_jaccard"]) == 6  # C(4, 2)


def test_stability_reports_every_pair() -> None:
    report = stability_report([{"a"}, {"b"}, {"a"}])
    assert len(report["pairwise_jaccard"]) == 3
    assert report["mean_jaccard"] == pytest.approx(1 / 3)
    assert report["min_jaccard"] == 0.0


# --------------------------------------------------------------------------- #
# Synthetic flows                                                              #
# --------------------------------------------------------------------------- #


def test_synthetic_flows_are_deterministic_for_a_seed() -> None:
    first = synthetic_flows(COLUMNS, n=5, seed=42)
    second = synthetic_flows(COLUMNS, n=5, seed=42)
    assert first == second


def test_synthetic_flows_differ_across_seeds() -> None:
    assert synthetic_flows(COLUMNS, n=3, seed=1) != synthetic_flows(COLUMNS, n=3, seed=2)


def test_synthetic_flows_cover_every_column() -> None:
    flows = synthetic_flows(COLUMNS, n=4)
    assert len(flows) == 4
    for flow in flows:
        assert set(flow) == set(COLUMNS)
        assert all(np.isfinite(value) for value in flow.values())


def test_synthetic_flows_centre_on_the_detector_mean() -> None:
    """With a detector, flows should sit near its training mean, not near zero."""
    detector = FakeDetector(COLUMNS)
    detector._scaler_mean = np.full(len(COLUMNS), 100.0)
    detector._scaler_scale = np.full(len(COLUMNS), 1.0)

    flows = synthetic_flows(COLUMNS, n=40, detector=detector, seed=7)
    observed = np.mean([[flow[name] for name in COLUMNS] for flow in flows])
    assert 95.0 < observed < 105.0


# --------------------------------------------------------------------------- #
# Flow and aggregate evaluation                                                #
# --------------------------------------------------------------------------- #


def test_evaluate_flow_reports_stability_and_faithfulness() -> None:
    detector = FakeDetector(COLUMNS)
    explainer = FakeExplainer(detector)
    flow = {name: float(index + 1) for index, name in enumerate(COLUMNS)}

    result = evaluate_flow(flow, detector, explainer, top_n=5, stability_runs=4)

    assert result["stability"]["runs"] == 4
    assert 0.0 <= result["stability"]["mean_jaccard"] <= 1.0
    assert len(result["faithfulness"]["probability_drop"]) == 4
    # This fake scores by magnitude, so zeroing the largest features must lower it.
    assert result["faithfulness"]["mean_probability_drop"] > 0.0


def test_evaluate_flow_is_stable_under_tiny_perturbations() -> None:
    """A magnitude-ranking explainer should barely reorder when nudged."""
    detector = FakeDetector(COLUMNS)
    explainer = FakeExplainer(detector)
    flow = {name: float((index + 1) * 10) for index, name in enumerate(COLUMNS)}

    result = evaluate_flow(
        flow, detector, explainer, top_n=5, stability_runs=5, perturbation_std=1e-6
    )
    assert result["stability"]["mean_jaccard"] == 1.0


def test_run_eval_requires_flows() -> None:
    detector = FakeDetector(COLUMNS)
    with pytest.raises(ValueError, match="At least one flow"):
        run_eval([], detector, FakeExplainer(detector))


def test_run_eval_report_schema_and_aggregates() -> None:
    detector = FakeDetector(COLUMNS)
    explainer = FakeExplainer(detector)
    flows = synthetic_flows(COLUMNS, n=3, detector=detector, seed=42)

    report = run_eval(flows, detector, explainer, top_n=5, stability_runs=3)

    for key in (
        "schema_version",
        "generated_at_utc",
        "claim_scope",
        "configuration",
        "thresholds",
        "per_flow",
        "mean_stability",
        "mean_faithfulness_delta",
        "stability_pass",
        "faithfulness_pass",
        "pass",
    ):
        assert key in report, f"missing {key}"

    assert len(report["per_flow"]) == 3
    assert [entry["flow_index"] for entry in report["per_flow"]] == [0, 1, 2]
    assert 0.0 <= report["mean_stability"] <= 1.0
    assert report["min_stability"] <= report["mean_stability"]
    assert report["configuration"]["flows"] == 3
    assert report["configuration"]["feature_count"] == len(COLUMNS)
    # `pass` must be the conjunction it claims to be, not an independent flag.
    assert report["pass"] == (report["stability_pass"] and report["faithfulness_pass"])


def test_run_eval_is_reproducible_for_a_seed() -> None:
    detector = FakeDetector(COLUMNS)
    explainer = FakeExplainer(detector)
    flows = synthetic_flows(COLUMNS, n=2, detector=detector, seed=42)

    first = run_eval(flows, detector, explainer, stability_runs=3, seed=11)
    second = run_eval(flows, detector, explainer, stability_runs=3, seed=11)

    assert first["mean_stability"] == second["mean_stability"]
    assert first["mean_faithfulness_delta"] == second["mean_faithfulness_delta"]


def test_run_eval_scope_is_labelled_synthetic() -> None:
    """The artifact must not read as a deployment-quality claim."""
    detector = FakeDetector(COLUMNS)
    explainer = FakeExplainer(detector)
    flows = synthetic_flows(COLUMNS, n=2, detector=detector)

    report = run_eval(flows, detector, explainer, stability_runs=2)
    assert report["claim_scope"] == "synthetic_input_smoke_evaluation"
    assert "not deployment-representative" in report["input_scope"]
