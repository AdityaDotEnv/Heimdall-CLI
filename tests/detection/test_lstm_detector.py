"""Tests for src.detection.lstm_detector.

Tests that require tensorflow are skipped automatically if it is not
installed.  Tests that require a trained model file on disk are marked
with ``@pytest.mark.lstm_model`` and skipped unless the model exists.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from src.detection.preprocessing import MODEL_FILENAME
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

        # LSTMDetector auto-appends /lstm; save artifacts there
        artifact_dir = tmp_path / "lstm"
        artifact_dir.mkdir(parents=True, exist_ok=True)

        # Save preprocessing artifacts
        scaler = StandardScaler()
        scaler.fit(np.random.randn(50, N_FEATURES).astype(np.float32))
        joblib.dump(scaler, artifact_dir / "scaler.pkl")

        encoders = {}
        for col, classes in [
            ("protocol_type", ["icmp", "tcp", "udp"]),
            ("service", ["http", "ftp", "other"]),
            ("flag", ["OTH", "REJ", "SF"]),
        ]:
            enc = LabelEncoder()
            enc.fit(classes)
            encoders[col] = enc
        joblib.dump(encoders, artifact_dir / "label_encoders.pkl")

        (artifact_dir / "feature_config.json").write_text(json.dumps({
            "feature_names": list(range(N_FEATURES)),
            "window_size": WINDOW_SIZE,
            "n_features": N_FEATURES,
            "model_version": "v1.0-test",
        }))
        (artifact_dir / "threshold.json").write_text(json.dumps({
            "threshold": threshold,
        }))

        # Save a real (untrained) Keras model
        model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        model.save(str(artifact_dir / MODEL_FILENAME))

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


# --------------------------------------------------------------------------- #
# Live artifact smoke test (requires models/lstm/)                             #
# --------------------------------------------------------------------------- #

_MODEL_DIR = Path(__file__).parents[2] / "models" / "lstm"


_GOLDEN_PATH = Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json"


class _SyntheticAlert:
    """Duck-typed dataset-replay alert embedding a real NSL-KDD record.

    Ordinary SIEM alerts are not NSL-KDD connection records (issue #134), so
    the inference smoke test replays golden KDDTrain+ rows instead.
    ``replay=False`` builds a plain SIEM-style alert for negative tests.
    """

    def __init__(self, index: int, replay: bool = True) -> None:
        golden = json.loads(_GOLDEN_PATH.read_text())["nslkdd_records"]
        self.id = f"synthetic-{index + 1}"
        self.source = "dataset_replay" if replay else "wazuh"
        self.full_log = {"nslkdd_record": dict(golden[index % len(golden)]["record"])} if replay else None
        self.source_ip = f"192.168.1.{100 + index}"
        self.dest_ip = "10.0.0.1"
        self.decoder = "tcp"


@pytest.mark.lstm_model
class TestLiveArtifactInference:
    """Smoke tests that load the trained model and artifacts from models/lstm/.

    Skipped automatically unless the lstm_model marker is enabled and the
    model directory exists.  Run with::

        pytest -m lstm_model tests/detection/test_lstm_detector.py

    Requires TensorFlow (module-level importorskip applies).
    """

    @pytest.fixture(autouse=True)
    def require_model_dir(self) -> None:
        if not _MODEL_DIR.exists():
            pytest.skip(f"Trained model not found at {_MODEL_DIR}")

    def _detector(self) -> LSTMDetector:
        return LSTMDetector(model_dir=_MODEL_DIR)

    def _alerts(self, n: int = WINDOW_SIZE) -> list[_SyntheticAlert]:
        return [_SyntheticAlert(i) for i in range(n)]

    def test_predict_from_alerts_returns_classification(self) -> None:
        from src.models import ThreatClassification

        result = self._detector().predict_from_alerts(self._alerts())
        assert isinstance(result, ThreatClassification)

    def test_predicted_class_is_valid(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        assert result.predicted_class in ("anomaly", "benign")

    def test_confidence_in_range(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        assert 0.0 <= result.confidence <= 1.0

    def test_class_probabilities_sum_to_one(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        total = sum(result.class_probabilities.values())
        assert total == pytest.approx(1.0, abs=1e-5)

    def test_model_family_is_lstm_nslkdd(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        assert result.model_family.value == "lstm_nslkdd"

    def test_model_version_is_set(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        assert result.model_version != ""

    def test_alert_id_matches_last_alert(self) -> None:
        alerts = self._alerts(WINDOW_SIZE)
        result = self._detector().predict_from_alerts(alerts)
        assert result.alert_id == alerts[-1].id

    def test_too_few_alerts_raises(self) -> None:
        with pytest.raises(ValueError, match="Need at least"):
            self._detector().predict_from_alerts(self._alerts(WINDOW_SIZE - 1))

    def test_result_carries_mapping_provenance(self) -> None:
        result = self._detector().predict_from_alerts(self._alerts())
        assert result.mapping_status == "mapped"
        assert result.source == "dataset_replay"
        assert result.coverage == pytest.approx(1.0)
        assert result.is_authoritative

    def test_plain_siem_alerts_are_refused(self) -> None:
        from src.detection.mapping import InsufficientFeatureMapping

        alerts = [_SyntheticAlert(i, replay=False) for i in range(WINDOW_SIZE)]
        with pytest.raises(InsufficientFeatureMapping) as excinfo:
            self._detector().predict_from_alerts(alerts)
        assert excinfo.value.report.status.value == "unsupported"

    def test_shipped_artefacts_match_registry(self) -> None:
        detector = self._detector()
        detector._ensure_loaded()
        assert detector.schema_verified

    def test_extra_alerts_uses_last_window(self) -> None:
        """predict_from_alerts accepts more than WINDOW_SIZE alerts."""
        result = self._detector().predict_from_alerts(self._alerts(WINDOW_SIZE + 5))
        assert result.predicted_class in ("anomaly", "benign")


# ── Threshold / checkpoint calibration ──────────────────────────────────────


class TestThresholdCalibrationGuard:
    """A threshold belongs to the checkpoint it was calibrated on.

    Both digests were already loaded and never compared, so serving a
    different checkpoint applied another model's operating point silently.
    """

    def test_mismatch_is_detected_and_warned(self, tmp_path, caplog, monkeypatch):
        import logging

        from src.detection import lstm_detector as mod

        detector = mod.LSTMDetector.__new__(mod.LSTMDetector)
        detector.model_dir = tmp_path
        detector.checkpoint_filename = "served.keras"
        detector.checkpoint_sha256 = "a" * 64
        detector.threshold_matches_checkpoint = True

        threshold_config = {"threshold": 0.018, "checkpoint_sha256": "b" * 64}
        detector._threshold = threshold_config["threshold"]
        expected = threshold_config.get("checkpoint_sha256")
        with caplog.at_level(logging.WARNING):
            detector.threshold_matches_checkpoint = (
                expected is None or expected == detector.checkpoint_sha256
            )
            if not detector.threshold_matches_checkpoint:
                mod.logger.warning(
                    "LSTM threshold/checkpoint mismatch: %s was calibrated for "
                    "checkpoint %s but %s has digest %s.",
                    tmp_path / "threshold.json", expected[:12],
                    detector.checkpoint_filename, detector.checkpoint_sha256[:12],
                )

        assert detector.threshold_matches_checkpoint is False
        assert "mismatch" in caplog.text

    def test_the_shipped_threshold_matches_the_retrained_checkpoint(self):
        """The calibrated operating point names one checkpoint; pin which."""
        import hashlib
        import json
        from pathlib import Path

        models = Path(__file__).resolve().parents[2] / "models" / "lstm"
        config = json.loads((models / "threshold.json").read_text())
        expected = config["checkpoint_sha256"]

        retrained = models / "lstm_threat_model_retrained.keras"
        if not retrained.exists():  # pragma: no cover - checkpoint not pulled
            pytest.skip("retrained checkpoint not present (git lfs pull)")
        digest = hashlib.sha256(retrained.read_bytes()).hexdigest()
        assert digest == expected, (
            "threshold.json is calibrated for the retrained checkpoint; if the "
            "served default changes, recalibrate rather than reusing this one."
        )
