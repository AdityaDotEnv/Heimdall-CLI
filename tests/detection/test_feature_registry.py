"""Tests for src.detection.feature_registry -- the single schema authority (issue #134).

The registry must agree with every trained artefact that encodes a feature
order, so a retrained model with a different column order fails here instead
of silently mis-aligning live inputs.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pytest

from src.detection import feature_extraction
from src.detection.feature_registry import (
    CICIDS2017_SCHEMA,
    NSLKDD_SCHEMA,
    DefaultPolicy,
    FeatureSpec,
    FeatureType,
    canonical_feature_name,
    check_feature_order,
    get_schema,
)

ROOT = Path(__file__).parents[2]
LSTM_DIR = ROOT / "models" / "lstm"
CNN_CHECKPOINT = ROOT / "models" / "cnn" / "cnn_cicids.pt"


class TestSchemaShape:
    def test_nslkdd_has_41_ordered_features(self) -> None:
        assert NSLKDD_SCHEMA.n_features == 41
        assert [s.index for s in NSLKDD_SCHEMA.features] == list(range(41))

    def test_cicids_has_78_ordered_features(self) -> None:
        assert CICIDS2017_SCHEMA.n_features == 78
        assert [s.index for s in CICIDS2017_SCHEMA.features] == list(range(78))

    def test_names_are_unique_and_canonical(self) -> None:
        for schema in (NSLKDD_SCHEMA, CICIDS2017_SCHEMA):
            names = schema.feature_names
            assert len(names) == len(set(names))
            assert all(n == canonical_feature_name(n) for n in names)

    def test_every_spec_declares_type_and_provenance(self) -> None:
        for schema in (NSLKDD_SCHEMA, CICIDS2017_SCHEMA):
            for spec in schema.features:
                assert isinstance(spec.dtype, FeatureType)
                assert spec.provenance
                assert spec.preprocessing
                assert spec.nullable is False

    def test_categoricals_have_vocabularies(self) -> None:
        for name in NSLKDD_SCHEMA.categorical_features:
            assert NSLKDD_SCHEMA.spec(name).categories

    def test_required_features_declared(self) -> None:
        assert {"duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes"} <= set(
            NSLKDD_SCHEMA.required_features
        )
        assert "Destination Port" in CICIDS2017_SCHEMA.required_features
        # Content features cannot come from network telemetry and are not required.
        assert "hot" not in NSLKDD_SCHEMA.required_features

    def test_get_schema(self) -> None:
        assert get_schema("nslkdd_41") is NSLKDD_SCHEMA
        with pytest.raises(KeyError):
            get_schema("nope")

    def test_lookup_accepts_csv_spelling(self) -> None:
        assert CICIDS2017_SCHEMA.spec(" Destination Port").name == "Destination Port"
        assert CICIDS2017_SCHEMA.has(" Flow Duration")


class TestSingleSourceOfTruth:
    def test_feature_extraction_reads_from_registry(self) -> None:
        assert feature_extraction.NSL_KDD_FEATURE_NAMES == NSLKDD_SCHEMA.feature_names
        assert feature_extraction.CATEGORICAL_FEATURES == NSLKDD_SCHEMA.categorical_features
        assert feature_extraction.N_FEATURES == 41

    def test_lstm_feature_config_matches_registry(self) -> None:
        config = json.loads((LSTM_DIR / "feature_config.json").read_text())
        assert check_feature_order(NSLKDD_SCHEMA, config["feature_names"]) == []
        assert config["categorical_features"] == NSLKDD_SCHEMA.categorical_features
        assert config["n_features"] == NSLKDD_SCHEMA.n_features

    def test_lstm_scaler_matches_registry(self) -> None:
        joblib = pytest.importorskip("joblib")
        scaler = joblib.load(LSTM_DIR / "scaler.pkl")
        assert check_feature_order(NSLKDD_SCHEMA, list(scaler.feature_names_in_)) == []

    def test_lstm_encoders_match_registry_vocabularies(self) -> None:
        joblib = pytest.importorskip("joblib")
        encoders = joblib.load(LSTM_DIR / "label_encoders.pkl")
        for name in NSLKDD_SCHEMA.categorical_features:
            assert tuple(encoders[name].classes_) == NSLKDD_SCHEMA.spec(name).categories

    def test_nslkdd_training_constants_are_constant_in_training(self) -> None:
        joblib = pytest.importorskip("joblib")
        scaler = joblib.load(LSTM_DIR / "scaler.pkl")
        for spec in NSLKDD_SCHEMA.features:
            idx = spec.index
            if spec.default_policy is DefaultPolicy.TRAINING_CONSTANT:
                assert scaler.var_[idx] == 0.0
                assert scaler.mean_[idx] == pytest.approx(spec.default_value)

    @pytest.mark.cnn_model
    def test_cnn_checkpoint_matches_registry(self) -> None:
        torch = pytest.importorskip("torch")
        if not CNN_CHECKPOINT.exists():
            pytest.skip("CNN checkpoint not present")
        checkpoint = torch.load(str(CNN_CHECKPOINT), map_location="cpu", weights_only=False)
        assert check_feature_order(CICIDS2017_SCHEMA, checkpoint["feature_columns"]) == []
        mean = np.asarray(checkpoint["scaler_mean"])
        scale = np.asarray(checkpoint["scaler_scale"])
        for spec in CICIDS2017_SCHEMA.features:
            constant = mean[spec.index] == 0.0 and scale[spec.index] == 1.0
            assert constant == (spec.default_policy is DefaultPolicy.TRAINING_CONSTANT), spec.name

    def test_check_feature_order_reports_swaps(self) -> None:
        names = NSLKDD_SCHEMA.feature_names
        swapped = [names[1], names[0]] + names[2:]
        problems = check_feature_order(NSLKDD_SCHEMA, swapped)
        assert len(problems) == 2 and "position 0" in problems[0]
        assert check_feature_order(NSLKDD_SCHEMA, names[:-1])[0].startswith("expected 41")

    def test_consistency_script_uses_registry(self) -> None:
        from scripts import check_consistency

        assert check_consistency.NSL_KDD_FEATURE_NAMES == NSLKDD_SCHEMA.feature_names
        assert check_consistency.CICIDS2017_FEATURE_NAMES == CICIDS2017_SCHEMA.feature_names


class TestSpecValidation:
    def _spec(self, **kw) -> FeatureSpec:
        base = dict(name="x", index=0, dtype=FeatureType.CONTINUOUS)
        base.update(kw)
        return FeatureSpec(**base)

    @pytest.mark.parametrize("value", [float("nan"), float("inf"), -math.inf])
    def test_non_finite_rejected(self, value: float) -> None:
        ok, _, problem = self._spec().validate(value)
        assert not ok and ("NaN" in problem or "infinite" in problem)

    def test_null_rejected(self) -> None:
        assert self._spec().validate(None)[0] is False

    def test_numeric_string_accepted_and_garbage_rejected(self) -> None:
        assert self._spec().validate("3.5") == (True, 3.5, "")
        assert self._spec().validate("three")[0] is False
        assert self._spec().validate([1])[0] is False

    def test_range_enforced(self) -> None:
        spec = self._spec(dtype=FeatureType.RATE, min_value=0.0, max_value=1.0)
        assert spec.validate(1.0)[0]
        assert not spec.validate(1.5)[0]
        assert not spec.validate(-0.1)[0]

    def test_count_must_be_integral(self) -> None:
        spec = self._spec(dtype=FeatureType.COUNT, min_value=0.0)
        assert spec.validate(3)[0]
        assert spec.validate(3.0)[0]
        assert not spec.validate(3.5)[0]
        assert not spec.validate(-1)[0]

    def test_binary(self) -> None:
        spec = self._spec(dtype=FeatureType.BINARY)
        assert spec.validate(1)[0] and spec.validate(0)[0]
        assert not spec.validate(2)[0]

    def test_categorical_vocabulary(self) -> None:
        spec = self._spec(dtype=FeatureType.CATEGORICAL, categories=("tcp", "udp"))
        assert spec.validate("tcp")[0]
        ok, _, problem = spec.validate("sctp")
        assert not ok and "unknown category" in problem
        assert not spec.validate(6)[0]

    def test_to_dict_is_json_serialisable(self) -> None:
        payload = json.dumps(NSLKDD_SCHEMA.to_dict())
        assert '"protocol_type"' in payload
