"""Tests for src.detection.cnn_detector.

Tests that require torch are skipped automatically if it is not installed.
Tests that require a trained model file on disk are marked with
``@pytest.mark.cnn_model`` and skipped unless the checkpoint exists.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

torch = pytest.importorskip("torch")

from src.detection.cnn_detector import CNNDetector, build_cnn_model

NUM_FEATURES = 20  # kept small for fast tests; must survive 3x MaxPool(2)


# --------------------------------------------------------------------------- #
# build_cnn_model                                                              #
# --------------------------------------------------------------------------- #


class TestBuildCnnModel:
    def test_output_shape(self) -> None:
        model = build_cnn_model(NUM_FEATURES)
        model.eval()
        dummy = torch.zeros(2, 1, NUM_FEATURES)
        with torch.no_grad():
            output = model(dummy)
        assert output.shape == (2, 1)

    def test_output_is_sigmoid(self) -> None:
        model = build_cnn_model(NUM_FEATURES)
        model.eval()
        dummy = torch.randn(4, 1, NUM_FEATURES)
        with torch.no_grad():
            output = model(dummy)
        assert torch.all(output >= 0.0)
        assert torch.all(output <= 1.0)

    def test_conv_layer_channels(self) -> None:
        model = build_cnn_model(NUM_FEATURES)
        assert model.conv1.out_channels == 32
        assert model.conv2.out_channels == 64
        assert model.conv3.out_channels == 128

    def test_dense_layers(self) -> None:
        model = build_cnn_model(NUM_FEATURES)
        assert model.fc1.out_features == 128
        assert model.fc2.out_features == 1

    def test_dropout_rate(self) -> None:
        model = build_cnn_model(NUM_FEATURES)
        assert model.dropout.p == pytest.approx(0.3)


# --------------------------------------------------------------------------- #
# CNNDetector.predict_features (mocked checkpoint)                             #
# --------------------------------------------------------------------------- #


class TestPredictFeatures:
    def _feature_columns(self) -> list[str]:
        return [f"feat_{i}" for i in range(NUM_FEATURES)]

    def _make_detector(self, tmp_path: Path, threshold: float | None = None) -> CNNDetector:
        cols = self._feature_columns()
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
        if threshold is not None:
            (tmp_path / "threshold.json").write_text(json.dumps({"threshold": threshold}))
        return CNNDetector(model_dir=tmp_path)

    def test_returns_threat_classification(self, tmp_path: Path) -> None:
        from src.models import ThreatClassification

        detector = self._make_detector(tmp_path)
        features = {c: 0.0 for c in self._feature_columns()}
        result = detector.predict_features(features, flow_id="flow-1")

        assert isinstance(result, ThreatClassification)
        assert result.alert_id == "flow-1"
        assert result.model_family.value == "cnn_cicids2017"
        assert result.predicted_class in ("attack", "benign")
        assert 0.0 <= result.confidence <= 1.0

    def test_class_probabilities_sum_to_one(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path)
        features = {c: 1.0 for c in self._feature_columns()}
        result = detector.predict_features(features)
        total = sum(result.class_probabilities.values())
        assert total == pytest.approx(1.0, abs=1e-6)

    def test_missing_features_are_not_zero_filled(self, tmp_path: Path) -> None:
        """Issue #134: an empty/incomplete record must not be silently
        zero-filled into a prediction -- it raises with the mapping report."""
        from src.detection.mapping import InsufficientFeatureMapping

        detector = self._make_detector(tmp_path)
        with pytest.raises(InsufficientFeatureMapping) as excinfo:
            detector.predict_features({})  # nothing supplied
        assert excinfo.value.report.coverage == 0.0
        assert excinfo.value.report.status.value == "partial"

    def test_partial_record_runs_only_when_policy_allows(self, tmp_path: Path) -> None:
        from src.detection.mapping import InsufficientFeatureMapping, MappingPolicy

        detector = self._make_detector(tmp_path)
        cols = self._feature_columns()
        partial = {c: 1.0 for c in cols[: len(cols) // 2]}
        with pytest.raises(InsufficientFeatureMapping):
            detector.predict_features(partial)

        result = detector.predict_features(partial, policy=MappingPolicy(allow_partial_inference=True))
        assert result.mapping_status == "partial"
        assert result.is_authoritative is False
        assert all(name.startswith("imputed:") for name in result.defaulted_features)
        assert len(result.defaulted_features) == len(cols) - len(partial)

    def test_non_finite_values_are_never_fed_as_zero(self, tmp_path: Path) -> None:
        """NaN/inf are reported invalid. Within the coverage budget they are
        imputed with the training mean -- visibly -- never silently zeroed."""
        from src.detection.mapping import InsufficientFeatureMapping, MappingPolicy

        detector = self._make_detector(tmp_path)
        features = {c: 1.0 for c in self._feature_columns()}
        features["feat_0"] = float("nan")
        features["feat_1"] = float("inf")
        result = detector.predict_features(features)  # 18/20 = 0.90 coverage
        assert result.mapping_status == "mapped"
        assert set(result.defaulted_features) == {"imputed:feat_0", "imputed:feat_1"}
        assert "invalid" in (result.reason or "")

        with pytest.raises(InsufficientFeatureMapping) as excinfo:
            detector.predict_features(features, policy=MappingPolicy(min_coverage=0.95))
        assert set(excinfo.value.report.invalid_features) == {"feat_0", "feat_1"}
        assert "NaN" in excinfo.value.report.invalid_features["feat_0"]
        assert "infinite" in excinfo.value.report.invalid_features["feat_1"]

    def test_full_record_is_mapped_and_authoritative(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path)
        result = detector.predict_features({c: 1.0 for c in self._feature_columns()})
        assert result.mapping_status == "mapped"
        assert result.coverage == pytest.approx(1.0)
        assert result.source == "precomputed_features"
        assert result.is_authoritative

    def test_threshold_affects_classification(self, tmp_path: Path) -> None:
        detector = self._make_detector(tmp_path, threshold=0.0)
        features = {c: 1.0 for c in self._feature_columns()}
        result = detector.predict_features(features)
        # Sigmoid output is always > 0, so threshold=0.0 should always be "attack"
        assert result.predicted_class == "attack"

    def test_predict_flow_uses_networkflow_adapter(self, tmp_path: Path) -> None:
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
            protocol="tcp",
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            duration=1.5,
            fwd_packet_count=10,
            bwd_packet_count=8,
        )
        from src.detection.mapping import InsufficientFeatureMapping, MappingPolicy

        # extra_col_1/2 cannot come from a flow: 14/16 = 0.875 < 0.9 default.
        with pytest.raises(InsufficientFeatureMapping):
            detector.predict_flow(flow)

        result = detector.predict_flow(flow, policy=MappingPolicy(min_coverage=0.8))
        assert result.alert_id == "flow-42"
        assert result.model_family.value == "cnn_cicids2017"
        assert result.source == "tshark_flow"
        assert result.mapping_status == "mapped"
        # Leading-space CSV spellings in the checkpoint resolve to the same features.
        assert result.coverage == pytest.approx(14 / 16)


# --------------------------------------------------------------------------- #
# CNNDetector — missing model                                                  #
# --------------------------------------------------------------------------- #


class TestDetectorMissingArtifacts:
    def test_missing_model_file_raises(self, tmp_path: Path) -> None:
        detector = CNNDetector(model_dir=tmp_path)
        with pytest.raises(FileNotFoundError, match="Trained CNN model not found"):
            detector.predict_features({})


# --------------------------------------------------------------------------- #
# Live artifact smoke test (requires models/cnn/cnn_cicids.pt)                 #
# --------------------------------------------------------------------------- #

_MODEL_DIR = Path(__file__).parents[2] / "models" / "cnn"


@pytest.mark.cnn_model
class TestLiveArtifactInference:
    """Smoke test against a real trained checkpoint, if present.

    Skipped automatically unless models/cnn/cnn_cicids.pt exists. Run with::

        pytest -m cnn_model tests/detection/test_cnn_detector.py
    """

    @pytest.fixture(autouse=True)
    def require_model_dir(self) -> None:
        if not (_MODEL_DIR / "cnn_cicids.pt").exists():
            pytest.skip(f"Trained CNN checkpoint not found at {_MODEL_DIR}")

    def _flow(self):
        from datetime import datetime, timezone

        from src.models import NetworkFlow

        return NetworkFlow(
            id="live-flow-1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=51000,
            dst_port=443,
            protocol="tcp",
            start_time=datetime.now(timezone.utc),
            end_time=datetime.now(timezone.utc),
            duration=1.5,
            fwd_packet_count=10,
            bwd_packet_count=8,
        )

    def test_shipped_checkpoint_matches_registry(self) -> None:
        detector = CNNDetector(model_dir=_MODEL_DIR)
        detector._ensure_loaded()
        assert detector.schema_verified

    def test_tshark_flow_is_not_authoritative_by_default(self) -> None:
        """A FlowAssembler flow covers ~72% of CICIDS2017: no verdict by default."""
        from src.detection.mapping import InsufficientFeatureMapping

        detector = CNNDetector(model_dir=_MODEL_DIR)
        with pytest.raises(InsufficientFeatureMapping) as excinfo:
            detector.predict_flow(self._flow())
        assert excinfo.value.report.status.value == "partial"

    def test_predict_flow_partial_mode_is_flagged(self) -> None:
        from src.detection.mapping import MappingPolicy
        from src.models import ThreatClassification

        detector = CNNDetector(model_dir=_MODEL_DIR)
        result = detector.predict_flow(self._flow(), policy=MappingPolicy(allow_partial_inference=True))
        assert isinstance(result, ThreatClassification)
        assert result.predicted_class in ("attack", "benign")
        assert result.mapping_status == "partial"
        assert not result.is_authoritative
        assert any(f.startswith("imputed:") for f in result.defaulted_features)
