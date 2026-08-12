"""Tests for src.detection.lstm_detector.

Tests that require tensorflow are skipped automatically if it is not
installed.  Tests that require a trained model file on disk are marked
with ``@pytest.mark.lstm_model`` and skipped unless the model exists.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from src.detection.feature_extraction import N_FEATURES
from src.detection.sequence import WINDOW_SIZE

# Skip the entire module if tensorflow is not installed.
tf = pytest.importorskip("tensorflow")


# --------------------------------------------------------------------------- #
# build_lstm_model                                                             #
# --------------------------------------------------------------------------- #

from src.detection.lstm_detector import build_lstm_model


class TestBuildLstmModel:
    def test_output_shape(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        dummy = np.random.randn(1, WINDOW_SIZE, N_FEATURES).astype(np.float32)
        output = model.predict(dummy, verbose=0)
        assert output.shape == (1, 1)

    def test_output_is_sigmoid(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        dummy = np.random.randn(2, WINDOW_SIZE, N_FEATURES).astype(np.float32)
        output = model.predict(dummy, verbose=0)
        assert np.all(output >= 0.0)
        assert np.all(output <= 1.0)

    def test_layer_count(self) -> None:
        """LSTM(64) → Dropout → LSTM(32) → Dense(16) → Dense(1) = 5 layers."""
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        # Keras Sequential layers (excluding InputLayer)
        non_input_layers = [
            l for l in model.layers if not isinstance(l, tf.keras.layers.InputLayer)
        ]
        assert len(non_input_layers) == 5

    def test_first_lstm_returns_sequences(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        lstm_layers = [l for l in model.layers if isinstance(l, tf.keras.layers.LSTM)]
        assert len(lstm_layers) == 2
        assert lstm_layers[0].return_sequences is True
        assert lstm_layers[1].return_sequences is False

    def test_lstm_units(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        lstm_layers = [l for l in model.layers if isinstance(l, tf.keras.layers.LSTM)]
        assert lstm_layers[0].units == 64
        assert lstm_layers[1].units == 32

    def test_dropout_rate(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        dropout_layers = [
            l for l in model.layers if isinstance(l, tf.keras.layers.Dropout)
        ]
        assert len(dropout_layers) == 1
        assert dropout_layers[0].rate == pytest.approx(0.2)

    def test_dense_layers(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        dense_layers = [
            l for l in model.layers if isinstance(l, tf.keras.layers.Dense)
        ]
        assert len(dense_layers) == 2
        assert dense_layers[0].units == 16
        assert dense_layers[1].units == 1

    def test_custom_features_and_window(self) -> None:
        model = build_lstm_model(n_features=10, window_size=5)
        dummy = np.random.randn(1, 5, 10).astype(np.float32)
        output = model.predict(dummy, verbose=0)
        assert output.shape == (1, 1)

    def test_batch_prediction(self) -> None:
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        dummy = np.random.randn(8, WINDOW_SIZE, N_FEATURES).astype(np.float32)
        output = model.predict(dummy, verbose=0)
        assert output.shape == (8, 1)


# --------------------------------------------------------------------------- #
# LSTMDetector.predict_sequence (with mocked model)                            #
# --------------------------------------------------------------------------- #

from src.detection.lstm_detector import LSTMDetector


class TestPredictSequence:
    """Tests that mock the Keras model to avoid requiring a trained .keras file."""

    def _make_detector(self, tmp_path: Path, threshold: float = 0.5) -> LSTMDetector:
        """Create an LSTMDetector with mocked model and real artifacts."""
        import joblib
        from sklearn.preprocessing import LabelEncoder, StandardScaler

        # Save preprocessing artifacts
        scaler = StandardScaler()
        scaler.fit(np.random.randn(50, N_FEATURES).astype(np.float32))
        joblib.dump(scaler, tmp_path / "scaler.pkl")

        encoders = {}
        for col, classes in [
            ("protocol_type", ["icmp", "tcp", "udp"]),
            ("service", ["http", "ftp", "other"]),
            ("flag", ["OTH", "REJ", "SF"]),
        ]:
            enc = LabelEncoder()
            enc.fit(classes)
            encoders[col] = enc
        joblib.dump(encoders, tmp_path / "label_encoders.pkl")

        (tmp_path / "feature_config.json").write_text(json.dumps({
            "feature_names": list(range(N_FEATURES)),
            "window_size": WINDOW_SIZE,
            "n_features": N_FEATURES,
            "model_version": "v1.0-test",
        }))
        (tmp_path / "threshold.json").write_text(json.dumps({
            "threshold": threshold,
        }))

        # Save a real (untrained) Keras model
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        model.save(str(tmp_path / "lstm_threat_model.keras"))

        detector = LSTMDetector(model_dir=tmp_path)
        return detector

    def test_returns_threat_classification(self, tmp_path: Path) -> None:
        from src.models import ThreatClassification

        detector = self._make_detector(tmp_path)
        window = np.random.randn(WINDOW_SIZE, N_FEATURES).astype(np.float32)
        result = detector.predict_sequence(window, alert_id="test-1")

        assert isinstance(result, ThreatClassification)
        assert result.alert_id == "test-1"
        assert result.model_family.value == "lstm_nslkdd"
        assert 0.0 <= result.confidence <= 1.0
        assert result.predicted_class in ("anomaly", "benign")

    def test_wrong_window_shape_raises(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path)
        bad_window = np.random.randn(10, N_FEATURES).astype(np.float32)  # too short
        with pytest.raises(ValueError, match="Expected window shape"):
            detector.predict_sequence(bad_window)

    def test_wrong_feature_count_raises(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path)
        bad_window = np.random.randn(WINDOW_SIZE, 10).astype(np.float32)
        with pytest.raises(ValueError, match="Expected window shape"):
            detector.predict_sequence(bad_window)

    def test_class_probabilities_sum_to_one(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path)
        window = np.random.randn(WINDOW_SIZE, N_FEATURES).astype(np.float32)
        result = detector.predict_sequence(window)
        total = sum(result.class_probabilities.values())
        assert total == pytest.approx(1.0, abs=1e-6)

    def test_threshold_affects_classification(self, tmp_path: Path) -> None:
        """With threshold=0.0, everything should be anomaly."""
        detector = self._make_detector(tmp_path, threshold=0.0)
        window = np.random.randn(WINDOW_SIZE, N_FEATURES).astype(np.float32)
        result = detector.predict_sequence(window)
        # Sigmoid output is always > 0, so with threshold 0.0, should be anomaly
        assert result.predicted_class == "anomaly"


# --------------------------------------------------------------------------- #
# LSTMDetector — missing model                                                 #
# --------------------------------------------------------------------------- #

class TestDetectorMissingArtifacts:
    def test_missing_model_file_raises(self, tmp_path: Path) -> None:
        detector = LSTMDetector(model_dir=tmp_path)
        window = np.random.randn(WINDOW_SIZE, N_FEATURES).astype(np.float32)
        with pytest.raises(FileNotFoundError, match="Trained LSTM model not found"):
            detector.predict_sequence(window)
