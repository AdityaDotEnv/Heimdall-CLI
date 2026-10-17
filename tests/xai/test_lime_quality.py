"""Issue #136: LSTM/LIME consistency checks, flattened-index mapping,
real-background support and failed-explanation provenance."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

lime = pytest.importorskip("lime")
tf = pytest.importorskip("tensorflow")

from src.detection.feature_extraction import N_FEATURES, NSL_KDD_FEATURE_NAMES  # noqa: E402
from src.detection.sequence import WINDOW_SIZE  # noqa: E402
from src.models.threat_classification import ExplanationStatus  # noqa: E402
from src.xai.consistency import lstm_checks  # noqa: E402
from src.xai.lime_explainer import LSTMExplainer  # noqa: E402
from tests.xai.test_lime_explainer import _make_detector, _random_window  # noqa: E402


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    det = _make_detector(tmp_path_factory.mktemp("lstm"))
    det._ensure_loaded()
    return det


def _windows(n: int = 4) -> np.ndarray:
    return np.stack([_random_window(seed=s) for s in range(n)])


class TestIndexMapping:
    def test_flat_index_round_trip(self) -> None:
        for t in (0, 7, WINDOW_SIZE - 1):
            for f in (0, 13, N_FEATURES - 1):
                ts, name, offset = LSTMExplainer.unflatten_index(LSTMExplainer.flat_index(t, f))
                assert (ts, name) == (t, NSL_KDD_FEATURE_NAMES[f])
                assert offset == WINDOW_SIZE - 1 - t

    def test_flat_index_matches_numpy_row_major_flatten(self) -> None:
        window = _random_window()
        flat = window.reshape(-1)
        assert flat[LSTMExplainer.flat_index(5, 9)] == window[5, 9]


class TestLstmConsistency:
    def test_all_checks_pass(self, detector) -> None:
        explainer = LSTMExplainer(detector, random_state=1, n_lime_samples=30)
        checks = lstm_checks(detector, explainer, _windows())
        names = {c.name for c in checks}
        assert names >= {"feature_order", "window_shape", "prediction_consistency", "flattened_index_mapping",
                         "checkpoint_identity", "attribution_value_mapping"}
        # The test fixture's feature_config uses integer names, so feature_order
        # is expected to fail there; every model-behaviour check must pass.
        behavioural = [c for c in checks if c.name != "feature_order"]
        assert all(c.passed for c in behavioural), [c for c in behavioural if not c.passed]

    def test_cell_weights_cover_every_cell(self, detector) -> None:
        explainer = LSTMExplainer(detector, random_state=1, n_lime_samples=40)
        weights = explainer.explain_cells(_random_window())
        assert weights.shape == (WINDOW_SIZE * N_FEATURES,)

    def test_real_training_windows_used_as_background(self, detector) -> None:
        explainer = LSTMExplainer(detector, random_state=1, n_lime_samples=30, training_windows=_windows(6))
        attributions, _ = explainer.explain_sequence(_random_window(9), top_n=3)
        assert len(attributions) == 3
        assert explainer.config()["n_lime_samples"] == 30


class TestLimeFailureProvenance:
    def test_failed_lime_explanation_is_explicit(self, detector, monkeypatch) -> None:
        def boom(*a, **k):
            raise RuntimeError("lime exploded")

        monkeypatch.setattr(detector, "_explain", boom)
        result = detector.predict_sequence(_random_window(), explain=True)
        assert result.feature_attributions == []
        assert result.explanation is None
        assert result.explanation_provenance.status is ExplanationStatus.FAILED
        assert "lime exploded" in result.explanation_provenance.failure_reason
        assert not result.explanation_usable

    def test_successful_lime_explanation_has_provenance(self, detector) -> None:
        detector._explainer = LSTMExplainer(detector, random_state=1, n_lime_samples=30)
        result = detector.predict_sequence(_random_window(), explain=True)
        prov = result.explanation_provenance
        assert prov.usable and prov.explainer == "lime.LimeTabularExplainer"
        assert prov.checkpoint_sha256 == detector.checkpoint_sha256
        assert prov.feature_names == list(NSL_KDD_FEATURE_NAMES)
