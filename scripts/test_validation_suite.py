"""Regression tests for unified release-validation artifacts and split safety."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.run_release_validation import (  # noqa: E402
    _ensure_nonempty_arrays,
    split_local_windows,
    temporal_split_bounds,
)


def test_configured_evaluation_schemas_exist() -> None:
    config_path = ROOT / "configs/release_validation.yaml"
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert config["dataset"]["random_seed"] >= 0
    for source in config["dataset"]["provenance"].values():
        assert (ROOT / source).is_file(), f"Configured dataset schema source missing: {source}"
    assert (ROOT / "models/lstm/lstm_threat_model.keras").is_file()
    assert (ROOT / "models/cnn/cnn_cicids.pt").is_file()


def test_report_exists_and_has_finite_populated_structure() -> None:
    path = ROOT / "results/system_authoritative_report.json"
    assert path.is_file(), "Run scripts/run_release_validation.py first"
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["report_schema_version"] == 1
    assert report["overall_claim_status"]
    assert {"lstm", "triage", "xai", "end_to_end", "analyst_workflow"}.issubset(report["modules"])
    _ensure_nonempty_arrays(report)


def test_confusion_matrix_counts_equal_lstm_sequence_count_when_available() -> None:
    report = json.loads((ROOT / "results/system_authoritative_report.json").read_text(encoding="utf-8"))
    metrics = report["modules"]["lstm"].get("metrics")
    if metrics is None:
        pytest.skip("LSTM model/data unavailable in this environment")
    matrix = metrics["confusion_matrix"]
    assert sum(matrix[key] for key in ("TP", "TN", "FP", "FN")) == metrics["evaluation_sequence_count"]
    for metric in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"):
        assert math.isfinite(float(metrics[metric]))


def test_temporal_windows_never_cross_train_validation_test_boundaries() -> None:
    rows = list(range(24))
    bounds = temporal_split_bounds(len(rows), 0.5, 0.25, 0.25)
    windows = split_local_windows(rows, window_size=4, stride=1, bounds=bounds)
    for name, (start, end) in bounds.items():
        assert windows[name], f"No windows produced for {name} test partition"
        for window in windows[name]:
            assert all(start <= row < end for row in window), (name, window, (start, end))


def test_report_has_no_empty_arrays_or_nonfinite_numbers() -> None:
    report = json.loads((ROOT / "results/system_authoritative_report.json").read_text(encoding="utf-8"))
    _ensure_nonempty_arrays(report)
    serialized = json.dumps(report, allow_nan=False)
    assert "NaN" not in serialized
    assert "Infinity" not in serialized
