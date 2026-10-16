"""Tests for src.xai.shap_explainer.

Tests that require torch/shap are skipped automatically if either is not
installed, mirroring the pattern used in tests/detection/test_cnn_detector.py.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

torch = pytest.importorskip("torch")
shap = pytest.importorskip("shap")

from src.detection.cnn_detector import CNNDetector, build_cnn_model
from src.models import FeatureAttribution
from src.xai.shap_explainer import (
    BACKGROUND_CACHE_FILENAME,
    CNNExplainer,
    export_shap_summary_plot,
)

NUM_FEATURES = 16  # small + survives 3x MaxPool(2); kept tiny for fast SHAP tests


def _feature_columns() -> list[str]:
    return [f"feat_{i}" for i in range(NUM_FEATURES)]


def _make_detector(tmp_path: Path, seed: int = 0) -> CNNDetector:
    """Save a randomly-initialised (but deterministic) checkpoint and
    return a CNNDetector pointed at it."""
    cols = _feature_columns()
    torch.manual_seed(seed)
    model = build_cnn_model(len(cols))
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "scaler_mean": np.zeros(len(cols)),
            "scaler_scale": np.ones(len(cols)),
            "num_features": len(cols),
            "feature_columns": cols,
        },
        tmp_path / "cnn_cicids.pt",
    )
    return CNNDetector(model_dir=tmp_path)


def _sample_features(cols: list[str], seed: int = 1) -> dict[str, float]:
    rng = np.random.default_rng(seed)
    return {c: float(v) for c, v in zip(cols, rng.normal(size=len(cols)))}


# --------------------------------------------------------------------------- #
# Background dataset caching                                                   #
# --------------------------------------------------------------------------- #


class TestBackgroundCaching:
    def test_warm_up_writes_cache_file(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=20, cache_dir=tmp_path)
        explainer.warm_up()

        cache_path = tmp_path / BACKGROUND_CACHE_FILENAME
        assert cache_path.exists()

    def test_background_shape_matches_n_background(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=37, cache_dir=tmp_path)
        explainer.warm_up()

        assert explainer._background is not None
        assert explainer._background.shape == (37, NUM_FEATURES)

    def test_default_background_size_matches_acceptance_criteria(self, tmp_path: Path) -> None:
        """AC: cache a 200-sample background dataset."""
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, cache_dir=tmp_path)  # default n_background
        explainer.warm_up()

        assert explainer._background.shape[0] == 200

    def test_cached_background_is_reused_by_a_fresh_explainer(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        first = CNNExplainer(detector, n_background=20, cache_dir=tmp_path)
        first.warm_up()
        cached = np.load(tmp_path / BACKGROUND_CACHE_FILENAME)

        second_detector = _make_detector(tmp_path)  # fresh detector instance, same checkpoint
        second = CNNExplainer(second_detector, n_background=999, cache_dir=tmp_path)
        second._ensure_background()

        # n_background=999 is ignored because a cache already exists on disk.
        np.testing.assert_array_equal(second._background, cached)
        assert second._background.shape[0] == 20

    def test_explicit_background_overrides_synthesis(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        cols = _feature_columns()
        explicit = [_sample_features(cols, seed=i) for i in range(5)]

        explainer = CNNExplainer(detector, cache_dir=tmp_path)
        explainer._ensure_background(background=explicit)

        assert explainer._background.shape == (5, NUM_FEATURES)


# --------------------------------------------------------------------------- #
# explain_features                                                             #
# --------------------------------------------------------------------------- #


class TestExplainFeatures:
    def test_returns_feature_attributions(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)
        features = _sample_features(_feature_columns())

        result = explainer.explain_features(features, top_n=5)

        assert len(result) == 5
        assert all(isinstance(a, FeatureAttribution) for a in result)
        assert all(a.feature_name in _feature_columns() for a in result)

    def test_sorted_by_absolute_attribution_descending(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)
        features = _sample_features(_feature_columns())

        result = explainer.explain_features(features, top_n=NUM_FEATURES)

        magnitudes = [abs(a.attribution) for a in result]
        assert magnitudes == sorted(magnitudes, reverse=True)

    def test_top_n_capped_at_feature_count(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)
        features = _sample_features(_feature_columns())

        result = explainer.explain_features(features, top_n=NUM_FEATURES * 10)

        assert len(result) == NUM_FEATURES

    def test_value_matches_input_feature(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)
        features = _sample_features(_feature_columns())

        result = explainer.explain_features(features, top_n=NUM_FEATURES)

        for attribution in result:
            assert attribution.value == pytest.approx(features[attribution.feature_name])


# --------------------------------------------------------------------------- #
# Efficiency / additivity property                                            #
# --------------------------------------------------------------------------- #


class TestAdditivity:
    def test_shap_values_sum_to_output_minus_expected_value(self, tmp_path: Path) -> None:
        """Core SHAP guarantee: sum(shap_values) == f(x) - E[f(background)].

        GradientExplainer (expected-gradients) only converges to this
        property as its internal sample count grows, but with the default
        ``nsamples=200`` it already lands comfortably inside 1e-3 for a
        network this size — empirically under ~8e-4 across many random
        inputs. ``shap.DeepExplainer`` was tried too (per the issue's "or
        GradientExplainer" acceptance criteria) but its PyTorch backend
        doesn't support this Conv1d/BatchNorm1d/MaxPool1d stack cleanly in
        the currently pinned shap version, so GradientExplainer is used
        here instead.
        """
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, algorithm="gradient", n_background=20, cache_dir=tmp_path)
        features = _sample_features(_feature_columns())

        shap_values = explainer.shap_values(features)
        expected_value = explainer.expected_value()

        classification = detector.predict_features(features)
        model_output = classification.class_probabilities["attack"]

        assert float(np.sum(shap_values)) == pytest.approx(
            model_output - expected_value, abs=1e-3
        )


# --------------------------------------------------------------------------- #
# shap_summary_plot export                                                    #
# --------------------------------------------------------------------------- #


class TestExportSummaryPlot:
    def test_writes_png_file(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)
        cols = _feature_columns()
        samples = [_sample_features(cols, seed=i) for i in range(8)]

        output_path = tmp_path / "reports" / "shap_summary.png"
        result_path = export_shap_summary_plot(explainer, samples, output_path)

        assert result_path == output_path
        assert output_path.exists()
        assert output_path.stat().st_size > 0

    def test_requires_at_least_one_sample(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = CNNExplainer(detector, n_background=10, cache_dir=tmp_path)

        with pytest.raises(ValueError, match="at least one sample"):
            export_shap_summary_plot(explainer, [], tmp_path / "summary.png")


# --------------------------------------------------------------------------- #
# CNNDetector integration                                                      #
# --------------------------------------------------------------------------- #


class TestCNNDetectorIntegration:
    def test_predict_features_explain_populates_attributions(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        features = _sample_features(_feature_columns())

        result = detector.predict_features(features, flow_id="flow-1", explain=True, top_n=4)

        assert len(result.feature_attributions) == 4
        assert all(isinstance(a, FeatureAttribution) for a in result.feature_attributions)

    def test_predict_features_without_explain_leaves_attributions_empty(
        self, tmp_path: Path
    ) -> None:
        detector = _make_detector(tmp_path)
        features = _sample_features(_feature_columns())

        result = detector.predict_features(features, flow_id="flow-1")

        assert result.feature_attributions == []

    def test_explainer_is_lazily_built_once_and_reused(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        features = _sample_features(_feature_columns())

        assert detector._explainer is None
        detector.predict_features(features, explain=True, top_n=3)
        first_explainer = detector._explainer
        assert first_explainer is not None

        detector.predict_features(features, explain=True, top_n=3)
        assert detector._explainer is first_explainer

    def test_predict_flow_explain_passthrough(self, tmp_path: Path) -> None:
        from datetime import datetime, timezone

        from src.models import NetworkFlow

        cols = [
            " Destination Port",
            " Flow Duration",
            " Total Fwd Packets",
            " Total Backward Packets",
            "Total Length of Fwd Packets",
            " Total Length of Bwd Packets",
            " Flow Packets/s",
            " Flow Bytes/s",
            " SYN Flag Count",
            " ACK Flag Count",
            " FIN Flag Count",
            " RST Flag Count",
            " PSH Flag Count",
            " URG Flag Count",
            "extra_col_1",
            "extra_col_2",
        ]
        model = build_cnn_model(len(cols))
        torch.save(
            {
                "model_state_dict": model.state_dict(),
                "scaler_mean": np.zeros(len(cols)),
                "scaler_scale": np.ones(len(cols)),
                "num_features": len(cols),
                "feature_columns": cols,
            },
            tmp_path / "cnn_cicids.pt",
        )
        detector = CNNDetector(model_dir=tmp_path)

        flow = NetworkFlow(
            id="flow-42",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=51000,
            dst_port=443,
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            duration=1.5,
            fwd_packet_count=10,
            bwd_packet_count=8,
        )
        from src.detection.mapping import MappingPolicy

        # extra_col_1/2 are not obtainable from a flow (14/16 < 0.9), so the
        # test opts into a lower coverage minimum explicitly (issue #134).
        result = detector.predict_flow(flow, explain=True, top_n=6, policy=MappingPolicy(min_coverage=0.8))
        assert len(result.feature_attributions) == 6
        # SHAP sees the same (imputed, not zero-filled) vector the model scored.
        assert {"imputed:extra_col_1", "imputed:extra_col_2"} <= set(result.defaulted_features)
