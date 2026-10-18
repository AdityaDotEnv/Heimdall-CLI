"""Golden-sample consistency tests on the committed checkpoints (issue #136).

They pin the checkpoint and input-schema hashes, the model output for fixed
inputs, and that each explainer sees exactly the detector's input. Skipped
when the checkpoints are Git LFS pointers rather than real files.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = json.loads((ROOT / "fixtures" / "golden" / "xai_golden_samples.json").read_text())
MODELS = ROOT / "models"


def _real_file(path: Path) -> bool:
    return path.exists() and path.stat().st_size > 1024 and not path.read_bytes()[:40].startswith(b"version https://git-lfs")


def _require(path: Path) -> None:
    if not _real_file(path):
        pytest.skip(f"{path} is not a real checkpoint (missing or Git LFS pointer)")


class TestCheckpointAndSchemaHashes:
    @pytest.mark.parametrize("rel", sorted(GOLDEN["checkpoints"]))
    def test_checkpoint_hash(self, rel: str) -> None:
        from src.xai.consistency import file_sha256

        _require(MODELS / rel)
        assert file_sha256(MODELS / rel) == GOLDEN["checkpoints"][rel]

    def test_lstm_schema_hash(self) -> None:
        from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES
        from src.xai.consistency import schema_hash

        assert schema_hash(NSL_KDD_FEATURE_NAMES) == GOLDEN["input_schemas"]["lstm"]["schema_sha256"]


class TestCnnGolden:
    @pytest.fixture(scope="class")
    def detector(self):
        pytest.importorskip("torch")
        _require(MODELS / "cnn" / "cnn_cicids.pt")
        from src.detection.cnn_detector import CNNDetector

        det = CNNDetector(model_dir=MODELS / "cnn")
        det._ensure_loaded()
        return det

    def test_schema(self, detector) -> None:
        from src.xai.consistency import schema_hash

        assert schema_hash(detector._feature_columns) == GOLDEN["input_schemas"]["cnn_runtime"]["schema_sha256"]

    @pytest.mark.parametrize("i", range(3))
    def test_inference_reproduces_golden_output(self, detector, i: int) -> None:
        from src.models.threat_classification import hash_model_input

        sample = GOLDEN["cnn_runtime_samples"][i]
        scaled = detector.scale_batch(detector.raw_matrix([sample["features"]]))
        assert hash_model_input(scaled[0]) == sample["expected_input_hash"]
        assert detector.logits_scaled(scaled)[0] == pytest.approx(sample["expected_logit"], abs=GOLDEN["tolerance"]["logit_abs"])
        api = detector.predict_features(sample["features"]).class_probabilities["attack"]
        assert api == pytest.approx(sample["expected_attack_probability"], abs=GOLDEN["tolerance"]["probability_abs"])

    def test_shap_explainer_consistent_on_golden_inputs(self, detector, tmp_path: Path) -> None:
        pytest.importorskip("shap")
        from src.xai.consistency import cnn_checks
        from src.xai.shap_explainer import CNNExplainer

        exp = CNNExplainer(detector, n_background=20, cache_dir=tmp_path, nsamples=20)
        exp.warm_up()
        rows = detector.raw_matrix([s["features"] for s in GOLDEN["cnn_runtime_samples"]])
        checks = cnn_checks(detector, exp, rows, expected_columns=detector._feature_columns,
                            expected_checkpoint_sha256=GOLDEN["checkpoints"]["cnn/cnn_cicids.pt"])
        assert all(c.passed for c in checks), [c for c in checks if not c.passed]


class TestLstmGolden:
    @pytest.fixture(scope="class", params=sorted(GOLDEN["lstm_expected_anomaly_probability"]))
    def detector(self, request):
        pytest.importorskip("tensorflow")
        _require(MODELS / "lstm" / request.param)
        from src.detection.lstm_detector import LSTMDetector

        det = LSTMDetector(model_dir=MODELS / "lstm", checkpoint_filename=request.param)
        det._ensure_loaded()
        return det

    def test_inference_reproduces_golden_output(self, detector) -> None:
        windows = np.asarray(GOLDEN["lstm_windows_scaled"], dtype=np.float32)
        expected = GOLDEN["lstm_expected_anomaly_probability"][detector.checkpoint_filename]
        got = detector.predict_proba_windows(windows)
        assert np.allclose(got, expected, atol=GOLDEN["tolerance"]["probability_abs"])
        api = detector.predict_sequence(windows[0]).class_probabilities["anomaly"]
        assert api == pytest.approx(expected[0], abs=GOLDEN["tolerance"]["probability_abs"])

    def test_lime_explainer_consistent_on_golden_windows(self, detector) -> None:
        pytest.importorskip("lime")
        from src.xai.consistency import lstm_checks
        from src.xai.lime_explainer import LSTMExplainer

        checks = lstm_checks(detector, LSTMExplainer(detector, random_state=0, n_lime_samples=20),
                             np.asarray(GOLDEN["lstm_windows_scaled"], dtype=np.float32))
        assert all(c.passed for c in checks), [c for c in checks if not c.passed]
