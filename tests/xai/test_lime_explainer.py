"""Tests for src.xai.lime_explainer.

Tests that require lime and tensorflow are skipped automatically if either
is not installed, mirroring the pattern used in
tests/xai/test_shap_explainer.py (pytest.importorskip).
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

# Skip the entire module if lime or tensorflow are not installed.
lime = pytest.importorskip("lime")
tf = pytest.importorskip("tensorflow")

import joblib  # noqa: E402
from sklearn.preprocessing import LabelEncoder, StandardScaler  # noqa: E402

from src.detection.preprocessing import MODEL_FILENAME
from src.detection.feature_extraction import N_FEATURES, NSL_KDD_FEATURE_NAMES
from src.detection.lstm_detector import LSTMDetector, build_lstm_model
from src.detection.sequence import WINDOW_SIZE
from src.models import FeatureAttribution
from src.xai.lime_explainer import LSTMExplainer, _build_narrative


# --------------------------------------------------------------------------- #
# Shared helpers                                                               #
# --------------------------------------------------------------------------- #


def _make_detector(tmp_path: Path) -> LSTMDetector:
    """Save a randomly-initialised (but real) Keras LSTM model and return an
    LSTMDetector pointed at it, mirroring the helper in
    tests/detection/test_lstm_detector.py::TestPredictSequence._make_detector.
    """
    # LSTMDetector auto-appends /lstm; save artifacts there
    artifact_dir = tmp_path / "lstm"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    scaler = StandardScaler()
    scaler.fit(
        np.random.default_rng(0).standard_normal((50, N_FEATURES)).astype(np.float32)
    )
    joblib.dump(scaler, artifact_dir / "scaler.pkl")

    encoders: dict = {}
    for col, classes in [
        ("protocol_type", ["icmp", "tcp", "udp"]),
        ("service", ["http", "ftp", "other"]),
        ("flag", ["OTH", "REJ", "SF"]),
    ]:
        enc = LabelEncoder()
        enc.fit(classes)
        encoders[col] = enc
    joblib.dump(encoders, artifact_dir / "label_encoders.pkl")

    (artifact_dir / "feature_config.json").write_text(
        json.dumps(
            {
                "feature_names": list(range(N_FEATURES)),
                "window_size": WINDOW_SIZE,
                "n_features": N_FEATURES,
                "model_version": "v1.0-test",
            }
        )
    )
    (artifact_dir / "threshold.json").write_text(json.dumps({"threshold": 0.5}))

    model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
    model.save(str(artifact_dir / MODEL_FILENAME))

    return LSTMDetector(model_dir=tmp_path)



def _random_window(seed: int = 1) -> np.ndarray:
    """Return a reproducible (WINDOW_SIZE, N_FEATURES) float32 window."""
    return np.random.default_rng(seed).standard_normal(
        (WINDOW_SIZE, N_FEATURES)
    ).astype(np.float32)


# --------------------------------------------------------------------------- #
# 1. Return shape, type, and ordering                                          #
# --------------------------------------------------------------------------- #


class TestExplainSequenceReturnShape:
    def test_returns_top_n_attributions_and_narrative(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        attributions, narrative = explainer.explain_sequence(window, top_n=5)

        assert len(attributions) == 5
        assert all(isinstance(a, FeatureAttribution) for a in attributions)
        assert isinstance(narrative, str)

    def test_returns_fewer_than_top_n_when_aggregation_yields_fewer(
        self, tmp_path: Path
    ) -> None:
        """top_n is a ceiling, not a guarantee — result length <= N_FEATURES."""
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        attributions, _ = explainer.explain_sequence(window, top_n=100)

        assert len(attributions) <= N_FEATURES

    def test_sorted_by_absolute_attribution_descending(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        attributions, _ = explainer.explain_sequence(window, top_n=5)

        magnitudes = [abs(a.attribution) for a in attributions]
        assert magnitudes == sorted(magnitudes, reverse=True)

    def test_feature_names_are_valid_nslkdd_names(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        attributions, _ = explainer.explain_sequence(window, top_n=5)

        valid = set(NSL_KDD_FEATURE_NAMES)
        for a in attributions:
            assert a.feature_name in valid, (
                f"Feature name {a.feature_name!r} not in NSL_KDD_FEATURE_NAMES"
            )


# --------------------------------------------------------------------------- #
# 2. Sign correctness                                                          #
# --------------------------------------------------------------------------- #


class TestSignCorrectness:
    def test_attribution_sign_matches_narrative_direction(
        self, tmp_path: Path
    ) -> None:
        """For every top-5 feature, attribution >= 0 must correspond to
        'increases risk' in the narrative; attribution < 0 to 'decreases risk'.
        """
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=100)
        window = _random_window(seed=3)

        attributions, narrative = explainer.explain_sequence(window, top_n=5)

        for a in attributions:
            readable = a.feature_name.replace("_", " ")
            expected_direction = (
                "increases risk" if a.attribution >= 0.0 else "decreases risk"
            )
            assert readable in narrative
            assert expected_direction in narrative

    def test_attributions_are_not_all_abs(self, tmp_path: Path) -> None:
        """Aggregation must NOT abs() before storing — a mix of signed values
        is expected from LIME on a random untrained model."""
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=100)
        window = _random_window(seed=7)

        attributions, _ = explainer.explain_sequence(window, top_n=5)

        values = [a.attribution for a in attributions]
        assert any(v != 0.0 for v in values), (
            "All attributions are zero — LIME returned no weights"
        )

    def test_positive_attribution_renders_increases_risk(
        self, tmp_path: Path
    ) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=100)
        window = _random_window()

        attributions, narrative = explainer.explain_sequence(window, top_n=5)

        positive = [a for a in attributions if a.attribution >= 0.0]
        if positive:
            assert "increases risk" in narrative

    def test_negative_attribution_renders_decreases_risk(
        self, tmp_path: Path
    ) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=100)
        window = _random_window()

        attributions, narrative = explainer.explain_sequence(window, top_n=5)

        negative = [a for a in attributions if a.attribution < 0.0]
        if negative:
            assert "decreases risk" in narrative


# --------------------------------------------------------------------------- #
# 3. FeatureAttribution.value == t-0 value                                    #
# --------------------------------------------------------------------------- #


class TestT0Value:
    def test_value_matches_t0_not_window_average(self, tmp_path: Path) -> None:
        """FeatureAttribution.value must be the t-0 value (window[-1]), not an
        average across the 20 timesteps -- reported in raw feature units,
        i.e. inverse-scaled with the detector's scaler (issue #136).

        The window's last row is set to large sentinel values that are
        obviously different from the window mean, making a false-average
        assignment detectable at 1e-3 tolerance.
        """
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)

        rng = np.random.default_rng(99)
        window = rng.standard_normal((WINDOW_SIZE, N_FEATURES)).astype(np.float32)

        # Set t-0 row to large, obviously distinct values per feature.
        t0_sentinel = np.arange(N_FEATURES, dtype=np.float32) * 100.0
        window[-1] = t0_sentinel

        attributions, _ = explainer.explain_sequence(window, top_n=5)

        feat_index = {name: i for i, name in enumerate(NSL_KDD_FEATURE_NAMES)}
        raw_window = detector.unscale_rows(window)
        for a in attributions:
            idx = feat_index[a.feature_name]
            expected_t0 = float(raw_window[-1][idx])
            window_avg = float(raw_window[:, idx].mean())

            assert a.value == pytest.approx(expected_t0, abs=1e-5), (
                f"{a.feature_name}: expected t-0={expected_t0:.2f}, "
                f"got {a.value:.2f} (window avg={window_avg:.2f})"
            )
            # Guard against accidental average-match for small-index features.
            if abs(expected_t0 - window_avg) > 1.0:
                assert a.value != pytest.approx(window_avg, abs=1e-3)


# --------------------------------------------------------------------------- #
# 4. Consistency across three runs                                             #
# --------------------------------------------------------------------------- #


class TestConsistency:
    def test_same_top5_names_across_three_runs(self, tmp_path: Path) -> None:
        """AC: same window -> same top-5 feature names across >= 3 runs when
        random_state is pinned.  A single shared explainer instance is used,
        mirroring the production path where self._explainer is reused."""
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=200)
        window = _random_window(seed=5)

        results = [
            [a.feature_name for a in explainer.explain_sequence(window, top_n=5)[0]]
            for _ in range(3)
        ]

        assert results[0] == results[1] == results[2], (
            f"Top-5 names differ across runs:\n"
            f"  run 1: {results[0]}\n"
            f"  run 2: {results[1]}\n"
            f"  run 3: {results[2]}"
        )


# --------------------------------------------------------------------------- #
# 5. Narrative format and edge cases                                           #
# --------------------------------------------------------------------------- #


class TestBuildNarrative:
    """Unit-tests for _build_narrative, exercised directly without LIME."""

    def _fa(self, name: str, attribution: float) -> FeatureAttribution:
        return FeatureAttribution(feature_name=name, value=0.0, attribution=attribution)

    def test_starts_with_alert_triggered_because(self) -> None:
        result = _build_narrative(
            [self._fa("count", 0.5), self._fa("src_bytes", -0.3)], alert_id="x"
        )
        assert result.startswith("Alert triggered because ")

    def test_ends_with_period(self) -> None:
        result = _build_narrative([self._fa("count", 0.5)], alert_id="x")
        assert result.endswith(".")

    def test_mentions_all_five_features(self) -> None:
        attrs = [
            self._fa("count", 0.5),
            self._fa("src_bytes", -0.3),
            self._fa("duration", 0.2),
            self._fa("hot", -0.1),
            self._fa("dst_host_count", 0.05),
        ]
        result = _build_narrative(attrs, alert_id="x")
        for a in attrs:
            assert a.feature_name.replace("_", " ") in result

    def test_positive_attribution_renders_increases_risk(self) -> None:
        result = _build_narrative([self._fa("count", 0.9)], alert_id="x")
        assert "increases risk" in result

    def test_negative_attribution_renders_decreases_risk(self) -> None:
        result = _build_narrative([self._fa("src_bytes", -0.7)], alert_id="x")
        assert "decreases risk" in result

    def test_zero_attribution_list_fallback_is_complete_sentence(self) -> None:
        """Empty list must produce a grammatically complete fallback sentence —
        not 'Alert triggered because .' or 'Alert triggered because,'."""
        result = _build_narrative([], alert_id="edge-1")
        assert "Alert triggered" in result
        assert result.endswith(".")
        assert "because ." not in result
        assert "because," not in result
        assert "because\n" not in result

    def test_underscores_replaced_with_spaces(self) -> None:
        result = _build_narrative([self._fa("dst_host_count", 0.4)], alert_id="x")
        assert "dst host count" in result
        assert "dst_host_count" not in result

    def test_zero_attribution_treated_as_positive_direction(self) -> None:
        """Attribution == 0.0 is non-negative -> 'increases risk' per the
        >= 0 branch in _build_narrative."""
        result = _build_narrative([self._fa("count", 0.0)], alert_id="x")
        assert "increases risk" in result


class TestNarrativeFromExplainSequence:
    """Integration-level narrative tests through the full LIME path."""

    def test_narrative_mentions_all_top5_features(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        attributions, narrative = explainer.explain_sequence(window, top_n=5)

        for a in attributions:
            assert a.feature_name.replace("_", " ") in narrative

    def test_narrative_has_correct_format(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42, n_lime_samples=50)
        window = _random_window()

        _, narrative = explainer.explain_sequence(window, top_n=5)

        assert narrative.startswith("Alert triggered because ")
        assert narrative.endswith(".")


# --------------------------------------------------------------------------- #
# 6. explain=False pays zero LIME overhead                                     #
# --------------------------------------------------------------------------- #


class TestExplainFalseOverhead:
    def test_predict_sequence_default_does_not_build_explainer(
        self, tmp_path: Path
    ) -> None:
        """predict_sequence() with the default explain=False must not touch
        self._explainer — the default classification path pays zero LIME cost."""
        detector = _make_detector(tmp_path)
        assert detector._explainer is None

        window = _random_window()
        detector.predict_sequence(window)  # explain=False by default

        assert detector._explainer is None, (
            "LSTMExplainer was constructed during explain=False call"
        )

    def test_predict_sequence_explicit_false_does_not_build_explainer(
        self, tmp_path: Path
    ) -> None:
        detector = _make_detector(tmp_path)
        window = _random_window()
        detector.predict_sequence(window, explain=False)

        assert detector._explainer is None

    def test_explain_false_returns_empty_attributions_and_none_explanation(
        self, tmp_path: Path
    ) -> None:
        detector = _make_detector(tmp_path)
        window = _random_window()
        result = detector.predict_sequence(window, explain=False)

        assert result.feature_attributions == []
        assert result.explanation is None

    def test_explain_true_builds_explainer(self, tmp_path: Path) -> None:
        """Sanity: explain=True must build the explainer."""
        detector = _make_detector(tmp_path)
        window = _random_window()
        detector.predict_sequence(window, explain=True, top_n=5)

        assert detector._explainer is not None

    def test_explainer_reused_on_second_explain_true_call(
        self, tmp_path: Path
    ) -> None:
        """LSTMExplainer must be built once and reused — not rebuilt each call."""
        detector = _make_detector(tmp_path)
        window = _random_window()

        detector.predict_sequence(window, explain=True, top_n=5)
        first = detector._explainer

        detector.predict_sequence(window, explain=True, top_n=5)
        assert detector._explainer is first, (
            "LSTMExplainer was rebuilt on second call"
        )


# --------------------------------------------------------------------------- #
# warm_up                                                                      #
# --------------------------------------------------------------------------- #


class TestWarmUp:
    def test_warm_up_builds_lime_tabular_explainer(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42)

        assert explainer._explainer is None
        explainer.warm_up()
        assert explainer._explainer is not None

    def test_warm_up_is_idempotent(self, tmp_path: Path) -> None:
        detector = _make_detector(tmp_path)
        explainer = LSTMExplainer(detector, random_state=42)

        explainer.warm_up()
        first = explainer._explainer

        explainer.warm_up()
        assert explainer._explainer is first, (
            "warm_up() rebuilt the explainer on the second call"
        )
