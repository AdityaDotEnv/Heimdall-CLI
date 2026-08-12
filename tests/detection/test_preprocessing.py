"""Tests for src.detection.preprocessing."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from src.detection.feature_extraction import (
    CATEGORICAL_DEFAULTS,
    CATEGORICAL_FEATURES,
    NSL_KDD_FEATURE_NAMES,
    N_FEATURES,
)
from src.detection.preprocessing import (
    ENCODERS_FILENAME,
    FEATURE_CONFIG_FILENAME,
    SCALER_FILENAME,
    THRESHOLD_FILENAME,
    load_artifacts,
    preprocess_event,
    safe_encode,
    save_artifacts,
)


# --------------------------------------------------------------------------- #
# Helpers — tiny sklearn stand-ins for fast, self-contained tests              #
# --------------------------------------------------------------------------- #


def _make_encoder(classes: list[str]) -> object:
    """Build a real sklearn LabelEncoder fitted on *classes*."""
    from sklearn.preprocessing import LabelEncoder

    enc = LabelEncoder()
    enc.fit(classes)
    return enc


def _make_scaler(n_features: int = N_FEATURES) -> object:
    """Build a real sklearn StandardScaler fitted on random data."""
    from sklearn.preprocessing import StandardScaler

    rng = np.random.default_rng(42)
    data = rng.standard_normal((50, n_features)).astype(np.float32)
    scaler = StandardScaler()
    scaler.fit(data)
    return scaler


def _make_encoders() -> dict[str, object]:
    return {
        "protocol_type": _make_encoder(["icmp", "tcp", "udp"]),
        "service": _make_encoder(["http", "ftp", "other", "smtp", "ssh"]),
        "flag": _make_encoder(["OTH", "REJ", "RSTO", "S0", "SF"]),
    }


def _make_feature_dict(**overrides: object) -> dict:
    """Feature dict with all numeric=0 and categorical defaults."""
    d: dict = {name: 0.0 for name in NSL_KDD_FEATURE_NAMES if name not in CATEGORICAL_FEATURES}
    d.update(CATEGORICAL_DEFAULTS)
    d.update(overrides)
    return d


# --------------------------------------------------------------------------- #
# safe_encode                                                                  #
# --------------------------------------------------------------------------- #

class TestSafeEncode:
    def test_known_value(self) -> None:
        enc = _make_encoder(["tcp", "udp", "icmp"])
        assert safe_encode("tcp", enc, "tcp") == enc.transform(["tcp"])[0]

    def test_unknown_value_falls_back(self) -> None:
        enc = _make_encoder(["tcp", "udp", "icmp"])
        result = safe_encode("sctp", enc, "tcp")
        assert result == enc.transform(["tcp"])[0]

    def test_default_must_be_known(self) -> None:
        enc = _make_encoder(["tcp", "udp", "icmp"])
        with pytest.raises(ValueError):
            safe_encode("sctp", enc, "nonexistent_default")


# --------------------------------------------------------------------------- #
# preprocess_event                                                             #
# --------------------------------------------------------------------------- #

class TestPreprocessEvent:
    def test_output_shape(self) -> None:
        encoders = _make_encoders()
        scaler = _make_scaler()
        feats = _make_feature_dict()
        result = preprocess_event(feats, encoders, scaler)
        assert result.shape == (N_FEATURES,)
        assert result.dtype == np.float32

    def test_categoricals_are_encoded(self) -> None:
        encoders = _make_encoders()
        scaler = _make_scaler()
        feats = _make_feature_dict(protocol_type="udp", service="http", flag="SF")
        result = preprocess_event(feats, encoders, scaler)
        # The result is scaled, so we can't check the raw encoded values,
        # but the function should not raise.
        assert result.shape == (N_FEATURES,)

    def test_unknown_categorical_does_not_crash(self) -> None:
        encoders = _make_encoders()
        scaler = _make_scaler()
        feats = _make_feature_dict(service="telnet_unknown_service")
        # Should fall back to "other" without raising.
        result = preprocess_event(feats, encoders, scaler)
        assert result.shape == (N_FEATURES,)

    def test_does_not_mutate_input(self) -> None:
        encoders = _make_encoders()
        scaler = _make_scaler()
        feats = _make_feature_dict(service="http")
        original_service = feats["service"]
        preprocess_event(feats, encoders, scaler)
        assert feats["service"] == original_service


# --------------------------------------------------------------------------- #
# save / load round-trip                                                       #
# --------------------------------------------------------------------------- #

class TestArtifactPersistence:
    def test_save_and_load_round_trip(self, tmp_path: Path) -> None:
        scaler = _make_scaler()
        encoders = _make_encoders()
        feature_config = {
            "feature_names": NSL_KDD_FEATURE_NAMES,
            "window_size": 20,
            "n_features": N_FEATURES,
            "model_version": "v1.0-test",
        }
        threshold_config = {"threshold": 0.42}

        save_artifacts(tmp_path, scaler, encoders, feature_config, threshold_config)

        # Check files exist
        assert (tmp_path / SCALER_FILENAME).exists()
        assert (tmp_path / ENCODERS_FILENAME).exists()
        assert (tmp_path / FEATURE_CONFIG_FILENAME).exists()
        assert (tmp_path / THRESHOLD_FILENAME).exists()

        # Round-trip
        s2, e2, fc2, tc2 = load_artifacts(tmp_path)

        assert tc2["threshold"] == pytest.approx(0.42)
        assert fc2["window_size"] == 20
        assert fc2["model_version"] == "v1.0-test"

        # Scaler should produce same output
        test_arr = np.ones((1, N_FEATURES), dtype=np.float32)
        np.testing.assert_array_almost_equal(
            scaler.transform(test_arr), s2.transform(test_arr)
        )

    def test_load_missing_artifacts_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="Missing preprocessing artifacts"):
            load_artifacts(tmp_path)

    def test_load_partial_artifacts_raises(self, tmp_path: Path) -> None:
        # Create only the scaler file — others missing
        import joblib

        joblib.dump(_make_scaler(), tmp_path / SCALER_FILENAME)
        with pytest.raises(FileNotFoundError, match="Missing preprocessing artifacts"):
            load_artifacts(tmp_path)
