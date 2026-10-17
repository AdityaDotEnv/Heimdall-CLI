"""Negative and behavioural tests for src.detection.mapping (issue #134).

Covers missing required fields, wrong types/units/ranges, NaN/inf, unknown
categories, unsupported sources, Wazuh -> NSL-KDD, coverage policy,
window-feature derivation and feature-order/preprocessing consistency.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest

from src.detection.feature_registry import CICIDS2017_SCHEMA, NSLKDD_SCHEMA
from src.detection.mapping import (
    ADAPTERS,
    FlowHistory,
    InsufficientFeatureMapping,
    MappingPolicy,
    MappingStatus,
    ProvenanceClass,
    SourceType,
    ValueState,
    aggregate_reports,
    detect_alert_source,
    map_alert_to_cicids,
    map_alert_to_nslkdd,
    map_cicids_record,
    map_flow_to_cicids,
    map_flow_to_nslkdd,
    map_log_event,
    map_nslkdd_record,
    nslkdd_flag_for,
    nslkdd_service_for,
    raw_vector,
)
from src.models.alert import Alert, Severity
from src.models.network_flow import NetworkFlow

GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)
NORMAL = GOLDEN["nslkdd_records"][0]["record"]
CIC = GOLDEN["cicids2017_record"]


def _record(**overrides):
    row = dict(NORMAL)
    row.update(overrides)
    return row


def _flow(**overrides) -> NetworkFlow:
    payload = dict(GOLDEN["tshark_flow"])
    payload.update(overrides)
    return NetworkFlow.model_validate(payload)


def _alert(**overrides) -> Alert:
    payload = dict(GOLDEN["wazuh_alert"])
    payload.update(overrides)
    return Alert.model_validate(payload)


# --------------------------------------------------------------------------- #
# Missing / invalid values                                                     #
# --------------------------------------------------------------------------- #


class TestMissingRequired:
    def test_missing_required_feature_is_unsupported(self) -> None:
        row = _record()
        del row["src_bytes"]
        report = map_nslkdd_record(row)
        assert report.status is MappingStatus.UNSUPPORTED
        assert report.required_failures == ["src_bytes"]
        assert "src_bytes" in report.reason

    def test_required_failure_blocks_even_with_high_coverage(self) -> None:
        row = _record()
        del row["service"]
        report = map_nslkdd_record(row, policy=MappingPolicy(min_coverage=0.5, allow_partial_inference=True))
        assert report.coverage == pytest.approx(40 / 41)
        assert report.status is MappingStatus.UNSUPPORTED
        assert not MappingPolicy(allow_partial_inference=True).permits(report)

    def test_missing_optional_feature_reduces_coverage(self) -> None:
        row = _record()
        for name in ("hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell"):
            del row[name]
        report = map_nslkdd_record(row)
        assert report.status is MappingStatus.PARTIAL
        assert report.coverage == pytest.approx(36 / 41)
        assert set(report.missing_features) == {"hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell"}
        assert report.provenance["hot"].state is ValueState.MISSING

    def test_coverage_threshold_is_configurable(self) -> None:
        row = _record()
        del row["hot"]
        assert map_nslkdd_record(row).status is MappingStatus.MAPPED  # 40/41 >= 0.9
        assert map_nslkdd_record(row, policy=MappingPolicy(min_coverage=1.0)).status is MappingStatus.PARTIAL


class TestInvalidValues:
    @pytest.mark.parametrize(
        ("feature", "value", "fragment"),
        [
            ("duration", "ten", "non-numeric"),
            ("src_bytes", -5, "below the valid minimum"),
            ("src_bytes", 12.5, "integer"),
            ("serror_rate", 1.5, "above the valid maximum"),  # percent, not fraction
            ("logged_in", 2, "binary"),
            ("count", 600, "above the valid maximum"),
            ("duration", float("nan"), "NaN"),
            ("dst_bytes", float("inf"), "infinite"),
            ("duration", [1], "expected a number"),
        ],
    )
    def test_invalid_numeric_values_are_reported(self, feature, value, fragment) -> None:
        report = map_nslkdd_record(_record(**{feature: value}))
        assert feature in report.invalid_features
        assert fragment in report.invalid_features[feature]
        assert report.values[feature] is None  # never coerced to 0
        assert report.provenance[feature].state is ValueState.INVALID

    def test_unknown_categorical_is_invalid_not_substituted(self) -> None:
        report = map_nslkdd_record(_record(service="minecraft", flag="XX"))
        assert "unknown category" in report.invalid_features["service"]
        assert report.values["service"] is None
        assert report.status is MappingStatus.UNSUPPORTED  # service/flag are required

    def test_numeric_category_is_invalid(self) -> None:
        report = map_nslkdd_record(_record(protocol_type=6))
        assert "protocol_type" in report.invalid_features

    def test_cicids_units_and_ranges(self) -> None:
        row = dict(CIC)
        row[" Destination Port"] = 70000
        row[" Flow Duration"] = -1.0  # known CICIDS2017 negative-duration artefact
        row["Flow Bytes/s"] = float("inf")  # stored as Infinity in the raw CSV
        report = map_cicids_record(row)
        assert {"Destination Port", "Flow Duration", "Flow Bytes/s"} <= set(report.invalid_features)
        assert report.status is MappingStatus.UNSUPPORTED

    def test_nan_in_cicids_record_never_reaches_model_as_zero(self) -> None:
        row = dict(CIC)
        row[" Flow IAT Std"] = float("nan")
        report = map_cicids_record(row)
        assert report.status is MappingStatus.MAPPED  # 77/78 >= 0.9
        means = {n: 123.0 for n in CICIDS2017_SCHEMA.feature_names}
        vector = raw_vector(report, CICIDS2017_SCHEMA.feature_names, means)
        assert vector[CICIDS2017_SCHEMA.spec("Flow IAT Std").index] == 123.0
        assert report.imputed_features == ["Flow IAT Std"]


# --------------------------------------------------------------------------- #
# Unsupported sources                                                          #
# --------------------------------------------------------------------------- #


class TestUnsupportedSources:
    def test_wazuh_alert_to_nslkdd_is_unsupported(self) -> None:
        report = map_alert_to_nslkdd(_alert())
        assert report.status is MappingStatus.UNSUPPORTED
        assert report.source is SourceType.WAZUH_ALERT
        assert "not NSL-KDD connection records" in report.reason
        # The semantically invalid legacy mappings are gone:
        assert report.values["hot"] is None  # was rule.level
        assert report.values["count"] is None  # was source_ip presence
        assert report.values["dst_host_count"] is None  # was dest_ip presence
        assert report.values["protocol_type"] is None  # was decoder-name heuristic
        assert report.coverage == pytest.approx(1 / 41)  # only the training constant

    def test_wazuh_alert_to_cicids_is_unsupported(self) -> None:
        report = map_alert_to_cicids(_alert())
        assert report.status is MappingStatus.UNSUPPORTED
        assert report.coverage == pytest.approx(8 / 78)  # training constants only

    def test_unsupported_alert_stays_unsupported_under_lenient_policy(self) -> None:
        lenient = MappingPolicy(min_coverage=0.0, allow_partial_inference=True)
        report = map_alert_to_nslkdd(_alert(), policy=lenient)
        assert report.status is MappingStatus.UNSUPPORTED
        assert not lenient.permits(report)
        with pytest.raises(InsufficientFeatureMapping):
            raw_vector(report, NSLKDD_SCHEMA.feature_names, {n: 0.0 for n in NSLKDD_SCHEMA.feature_names}, policy=lenient)

    def test_unknown_alert_source(self) -> None:
        alert = _alert(source="suricata", full_log=None)
        assert detect_alert_source(alert) is SourceType.UNKNOWN
        report = map_alert_to_nslkdd(alert)
        assert report.source is SourceType.UNKNOWN
        assert report.status is MappingStatus.UNSUPPORTED

    def test_journalctl_event_is_unsupported(self) -> None:
        from collectors.models import LogEvent

        event = LogEvent.model_validate(GOLDEN["journalctl_event"])
        for schema_id in ("nslkdd_41", "cicids2017_78"):
            report = map_log_event(event, schema_id)
            assert report.status is MappingStatus.UNSUPPORTED
            assert report.source is SourceType.JOURNALCTL

    def test_replay_log_event_with_embedded_record_maps(self) -> None:
        from collectors.models import LogEvent

        event = LogEvent(
            source="replay", host="h", timestamp=datetime.now(timezone.utc), event_type="nslkdd",
            message="replayed record", raw={"nslkdd_record": NORMAL},
        )
        assert map_log_event(event, "nslkdd_41").status is MappingStatus.MAPPED
        assert map_log_event(event, "cicids2017_78").status is MappingStatus.UNSUPPORTED

    def test_icmp_flow_service_is_unavailable(self) -> None:
        report = map_flow_to_nslkdd(_flow(protocol="icmp"), history=[])
        assert report.values["service"] is None
        assert report.status is MappingStatus.UNSUPPORTED

    def test_other_protocol_flow_is_unsupported(self) -> None:
        report = map_flow_to_nslkdd(_flow(protocol="other"), history=[])
        assert report.values["protocol_type"] is None
        assert report.status is MappingStatus.UNSUPPORTED


# --------------------------------------------------------------------------- #
# tshark flows                                                                 #
# --------------------------------------------------------------------------- #


class TestFlowMapping:
    def test_flow_without_history_cannot_supply_window_features(self) -> None:
        report = map_flow_to_nslkdd(_flow())
        assert report.status is MappingStatus.UNSUPPORTED
        assert "count" in report.required_failures

    def test_zero_duration_rates_are_missing_not_zero(self) -> None:
        report = map_flow_to_cicids(_flow(duration=0.0))
        for name in ("Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"):
            assert report.values[name] is None
            assert name in report.missing_features

    def test_init_window_uses_cicflowmeter_sentinel(self) -> None:
        report = map_flow_to_cicids(_flow(protocol="udp", init_win_bytes_fwd=0, init_win_bytes_bwd=0))
        assert report.values["Init_Win_bytes_forward"] == -1.0
        assert report.values["Init_Win_bytes_backward"] == -1.0

    def test_flow_bulk_placeholders_are_not_trusted(self) -> None:
        # FlowAssembler hard-codes 0 for bulk fields; they are training constants,
        # recorded as defaulted rather than reported as observed values.
        report = map_flow_to_cicids(_flow())
        assert "Fwd Avg Bytes/Bulk" in report.defaulted_features
        assert report.provenance["Fwd Avg Bytes/Bulk"].capability is ProvenanceClass.UNAVAILABLE

    def test_service_and_flag_heuristics(self) -> None:
        assert nslkdd_service_for("tcp", 22) == "ssh"
        assert nslkdd_service_for("tcp", 6005) == "X11"
        assert nslkdd_service_for("udp", 53) == "domain_u"
        assert nslkdd_service_for("tcp", 31337) == "other"
        assert nslkdd_service_for("icmp", 0) is None
        assert nslkdd_flag_for(_flow(syn_count=1, bwd_packet_count=0, rst_count=0, fin_count=0)) == "S0"
        assert nslkdd_flag_for(_flow(syn_count=1, rst_count=1, subflow_fwd_bytes=0, subflow_bwd_bytes=0)) == "REJ"
        assert nslkdd_flag_for(_flow(syn_count=0)) == "OTH"
        assert nslkdd_flag_for(_flow(protocol="udp")) == "SF"

    def test_window_features_for_syn_flood(self) -> None:
        """Ten half-open connections to one host within 2 s: KDD-style neptune signature."""
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        flows = [
            _flow(
                id=f"f{i}", src_port=40000 + i, dst_port=80, start_time=start + timedelta(milliseconds=100 * i),
                end_time=start + timedelta(milliseconds=100 * i), duration=0.0, fwd_packet_count=1,
                bwd_packet_count=0, syn_count=1, fin_count=0, ack_count=0, subflow_fwd_bytes=0,
                subflow_bwd_bytes=0,
            )
            for i in range(10)
        ]
        history = FlowHistory()
        history.extend(flows[:-1])
        report = map_flow_to_nslkdd(flows[-1], history)
        values = report.values
        assert values["flag"] == "S0"
        assert values["count"] == 10.0
        assert values["srv_count"] == 10.0
        assert values["serror_rate"] == pytest.approx(1.0)
        assert values["same_srv_rate"] == pytest.approx(1.0)
        assert values["dst_host_count"] == 10.0
        assert values["dst_host_serror_rate"] == pytest.approx(1.0)
        assert values["dst_host_same_src_port_rate"] == pytest.approx(0.1)
        assert report.status is MappingStatus.PARTIAL  # content features unavailable
        assert report.provenance["serror_rate"].capability is ProvenanceClass.APPROXIMATED

    def test_two_second_window_excludes_old_connections(self) -> None:
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        old = _flow(id="old", start_time=start, end_time=start)
        new = _flow(id="new", start_time=start + timedelta(seconds=5), end_time=start + timedelta(seconds=5))
        report = map_flow_to_nslkdd(new, [old])
        assert report.values["count"] == 1.0  # only the current connection
        assert report.values["dst_host_count"] == 2.0  # host window is count-based (100)


# --------------------------------------------------------------------------- #
# Policy, aggregation, preprocessing consistency                               #
# --------------------------------------------------------------------------- #


class TestPolicyAndAggregation:
    def test_policy_from_settings(self) -> None:
        class _S:
            detection_min_feature_coverage = 0.75
            detection_allow_partial_inference = True

        policy = MappingPolicy.from_settings(_S())
        assert policy.min_coverage == 0.75 and policy.allow_partial_inference
        assert MappingPolicy.from_settings(None) == MappingPolicy()

    def test_aggregate_reports_takes_worst(self) -> None:
        good = map_nslkdd_record(NORMAL)
        row = _record()
        del row["hot"]
        weaker = map_nslkdd_record(row, policy=MappingPolicy(min_coverage=1.0))
        agg = aggregate_reports([good, weaker])
        assert agg["mapping_status"] == "partial"
        assert agg["coverage"] == pytest.approx(40 / 41)
        assert agg["source"] == "dataset_replay"
        assert aggregate_reports([]) == {}

    def test_every_adapter_targets_a_registered_schema(self) -> None:
        for (source, schema_id), spec in ADAPTERS.items():
            assert spec.source is source
            schema = {"nslkdd_41": NSLKDD_SCHEMA, "cicids2017_78": CICIDS2017_SCHEMA}[schema_id]
            assert set(spec.derivations) <= set(schema.feature_names), (source, schema_id)


class TestPreprocessingConsistency:
    @pytest.fixture
    def artefacts(self):
        joblib = pytest.importorskip("joblib")
        model_dir = Path(__file__).parents[2] / "models" / "lstm"
        return joblib.load(model_dir / "label_encoders.pkl"), joblib.load(model_dir / "scaler.pkl")

    def test_mapping_path_equals_legacy_path_for_complete_records(self, artefacts) -> None:
        from src.detection.feature_extraction import nslkdd_to_features
        from src.detection.preprocessing import preprocess_event, preprocess_mapping

        encoders, scaler = artefacts
        for entry in GOLDEN["nslkdd_records"]:
            via_mapping = preprocess_mapping(map_nslkdd_record(entry["record"]), encoders, scaler)
            via_legacy = preprocess_event(nslkdd_to_features(entry["record"]), encoders, scaler)
            np.testing.assert_allclose(via_mapping, via_legacy, rtol=0, atol=1e-6)

    def test_feature_order_matches_scaler(self, artefacts) -> None:
        """Perturbing one named feature moves exactly that slot of the vector."""
        from src.detection.preprocessing import preprocess_mapping

        encoders, scaler = artefacts
        base = preprocess_mapping(map_nslkdd_record(NORMAL), encoders, scaler)
        bumped = preprocess_mapping(map_nslkdd_record(_record(src_bytes=NORMAL["src_bytes"] + 10_000)), encoders, scaler)
        changed = np.flatnonzero(~np.isclose(base, bumped))
        assert changed.tolist() == [NSLKDD_SCHEMA.spec("src_bytes").index]
        assert list(scaler.feature_names_in_)[changed[0]] == "src_bytes"

    def test_partial_imputation_scales_to_zero(self, artefacts) -> None:
        from src.detection.preprocessing import preprocess_mapping

        encoders, scaler = artefacts
        row = _record()
        del row["hot"]
        policy = MappingPolicy(min_coverage=1.0, allow_partial_inference=True)
        report = map_nslkdd_record(row, policy=policy)
        vector = preprocess_mapping(report, encoders, scaler, policy=policy)
        assert vector[NSLKDD_SCHEMA.spec("hot").index] == pytest.approx(0.0, abs=1e-6)
        assert report.imputed_features == ["hot"]

    def test_partial_mapping_refused_by_default(self, artefacts) -> None:
        from src.detection.preprocessing import preprocess_mapping

        encoders, scaler = artefacts
        row = _record()
        del row["hot"]
        report = map_nslkdd_record(row, policy=MappingPolicy(min_coverage=1.0))
        with pytest.raises(InsufficientFeatureMapping):
            preprocess_mapping(report, encoders, scaler, policy=MappingPolicy(min_coverage=1.0))

    def test_encoder_vocabulary_mismatch_raises(self, artefacts) -> None:
        from sklearn.preprocessing import LabelEncoder

        from src.detection.preprocessing import preprocess_mapping

        encoders, scaler = artefacts
        narrow = dict(encoders)
        narrow["service"] = LabelEncoder().fit(["http", "other"])
        with pytest.raises(InsufficientFeatureMapping):
            preprocess_mapping(map_nslkdd_record(NORMAL), narrow, scaler)  # ftp_data unknown to encoder

    def test_cnn_training_constants_fill_exactly(self) -> None:
        report = map_flow_to_cicids(_flow())
        for name in report.defaulted_features:
            assert report.values[name] == 0.0
            assert CICIDS2017_SCHEMA.spec(name).default_value == 0.0
        assert not math.isnan(report.coverage)
