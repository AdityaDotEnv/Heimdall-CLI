"""tests/evaluation/test_cnn_evaluation.py — Validation tests for CNN evaluation pipeline.

Covers:
1. configs/cnn_eval.yaml schema and split strategies
2. build_cnn_model structural validation
3. CNNDetector initialization and interface compatibility
"""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_cnn_eval_config_exists_and_valid():
    cfg_path = ROOT / "configs" / "cnn_eval.yaml"
    assert cfg_path.is_file(), "configs/cnn_eval.yaml must exist"

    with open(cfg_path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)

    assert data["schema_version"] == 1
    assert "dataset" in data
    assert data["dataset"]["name"] == "CIC-IDS2017"
    assert "splits" in data
    assert "strategies" in data["splits"]

    strat_names = [s["name"] for s in data["splits"]["strategies"]]
    assert "random_stratified" in strat_names
    assert "cross_day_grouped" in strat_names


def test_cnn_detector_model_construction():
    torch = pytest.importorskip("torch")
    from src.detection.cnn_detector import build_cnn_model

    model = build_cnn_model(num_features=78)
    assert model is not None

    # Dummy tensor shape: (batch_size=2, channels=1, features=78)
    x = torch.zeros((2, 1, 78), dtype=torch.float32)
    model.eval()
    with torch.no_grad():
        out = model(x)

    assert out.shape == (2, 1)
    # Output should be probabilities in [0, 1]
    assert (out >= 0.0).all() and (out <= 1.0).all()


def test_cnn_detector_class_instantiation(tmp_path: Path):
    torch = pytest.importorskip("torch")
    from src.detection.cnn_detector import CNNDetector

    detector = CNNDetector(model_dir=tmp_path)
    assert detector._loaded is False
    assert detector._threshold == 0.5

