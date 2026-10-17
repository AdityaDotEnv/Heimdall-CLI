"""Golden-sample tests: known source records -> expected feature mappings (issue #134).

Samples live in fixtures/golden/feature_mapping_samples.json.  Expected values
below are computed by hand from the documented formulas in
docs/input_schemas.md -- not by calling the adapters -- so a change to an
adapter that alters a mapping must also change this file deliberately.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.detection.feature_registry import CICIDS2017_SCHEMA, NSLKDD_SCHEMA
from src.detection.mapping import (
    MappingStatus,
    ProvenanceClass,
    SourceType,
    ValueState,
    map_alert_to_cicids,
    map_alert_to_nslkdd,
    map_cicids_record,
    map_flow_to_cicids,
    map_flow_to_nslkdd,
    map_log_event,
    map_nslkdd_record,
)
from src.models.alert import Alert
from src.models.network_flow import NetworkFlow

GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)


# --------------------------------------------------------------------------- #
# Dataset replay                                                               #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("entry", GOLDEN["nslkdd_records"], ids=lambda e: e["label"])
def test_nslkdd_replay_record_maps_natively(entry) -> None:
    report = map_nslkdd_record(entry["record"])
    assert report.status is MappingStatus.MAPPED
    assert report.coverage == 1.0
    assert report.source is SourceType.DATASET_REPLAY
    assert report.missing_features == [] and report.defaulted_features == []
    for spec in NSLKDD_SCHEMA.features:
        expected = entry["record"][spec.name]
        assert report.values[spec.name] == (expected if isinstance(expected, str) else float(expected))
        assert report.provenance[spec.name].capability is ProvenanceClass.NATIVE


def test_neptune_record_values() -> None:
    neptune = next(e for e in GOLDEN["nslkdd_records"] if e["label"] == "neptune")
    values = map_nslkdd_record(neptune["record"]).values
    assert values["service"] == "private"
    assert values["flag"] == "S0"
    assert values["count"] == 123.0
    assert values["serror_rate"] == 1.0
    assert values["dst_host_count"] == 255.0


def test_cicids_replay_record_with_csv_header_spellings() -> None:
    record = GOLDEN["cicids2017_record"]
    assert any(key.startswith(" ") for key in record)  # raw CSV spellings
    report = map_cicids_record(record)
    assert report.status is MappingStatus.MAPPED
    assert report.coverage == 1.0
    assert report.values["Destination Port"] == 53.0
    assert report.values["Flow Duration"] == 30785.0
    assert report.values["Init_Win_bytes_forward"] == -1.0
    assert list(report.values) == CICIDS2017_SCHEMA.feature_names


# --------------------------------------------------------------------------- #
# tshark flow                                                                  #
# --------------------------------------------------------------------------- #


def _flow() -> NetworkFlow:
    return NetworkFlow.model_validate(GOLDEN["tshark_flow"])


# Hand-computed from the golden flow: duration 2.5 s, 8 fwd / 6 bwd packets,
# 620 / 4500 payload bytes, fwd IAT mean 357142.857 us, bwd IAT mean 500000 us.
EXPECTED_CICIDS = {
    "Destination Port": 443.0,
    "Flow Duration": 2_500_000.0,
    "Total Fwd Packets": 8.0,
    "Total Backward Packets": 6.0,
    "Total Length of Fwd Packets": 620.0,  # payload sum, not frame bytes (1420)
    "Total Length of Bwd Packets": 4500.0,
    "Fwd Packet Length Mean": 77.5,
    "Bwd Packet Length Mean": 750.0,
    "Flow Bytes/s": 2048.0,  # 5120 / 2.5
    "Flow Packets/s": 5.6,  # 14 / 2.5
    "Flow IAT Mean": 2_500_000.0 / 13,
    "Fwd IAT Total": 357142.857 * 7,
    "Bwd IAT Total": 500000.0 * 5,
    "Fwd Packets/s": 3.2,
    "Bwd Packets/s": 2.4,
    "Packet Length Mean": 5120 / 14,
    "Down/Up Ratio": 0.0,  # floor(6 / 8)
    "Average Packet Size": 5120 / 14,
    "Avg Fwd Segment Size": 77.5,
    "Avg Bwd Segment Size": 750.0,
    "Init_Win_bytes_forward": 64240.0,
    "Init_Win_bytes_backward": 65160.0,
    "SYN Flag Count": 2.0,
    "FIN Flag Count": 2.0,
    "Subflow Fwd Bytes": 620.0,
}
EXPECTED_CICIDS_UNAVAILABLE = {
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Std",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd PSH Flags", "Fwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Min Packet Length", "Max Packet Length",
    "Packet Length Std", "Packet Length Variance", "CWE Flag Count", "ECE Flag Count",
    "Fwd Header Length.1", "act_data_pkt_fwd", "min_seg_size_forward",
}


def test_tshark_flow_to_cicids_golden() -> None:
    report = map_flow_to_cicids(_flow())
    for name, expected in EXPECTED_CICIDS.items():
        assert report.values[name] == pytest.approx(expected, rel=1e-9), name
    assert set(report.missing_features) == EXPECTED_CICIDS_UNAVAILABLE
    assert len(report.defaulted_features) == 8  # training-constant bulk/PSH/URG fields
    assert report.coverage == pytest.approx(56 / 78)
    assert report.status is MappingStatus.PARTIAL
    assert report.provenance["Destination Port"].capability is ProvenanceClass.NATIVE
    assert report.provenance["Flow Duration"].capability is ProvenanceClass.DERIVABLE
    assert report.provenance["Active Mean"].capability is ProvenanceClass.APPROXIMATED
    assert report.provenance["Flow Bytes/s"].formula == "payload_bytes / duration_seconds"


def test_tshark_flow_to_nslkdd_golden() -> None:
    report = map_flow_to_nslkdd(_flow(), history=[])
    expected = {
        "duration": 2.5,
        "protocol_type": "tcp",
        "service": "http_443",
        "flag": "SF",  # SYN seen, response seen, FIN seen, no RST
        "src_bytes": 620.0,
        "dst_bytes": 4500.0,
        "land": 0.0,
        "urgent": 0.0,
        "count": 1.0,  # only itself in the 2 s window
        "srv_count": 1.0,
        "serror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "dst_host_count": 1.0,
        "dst_host_same_srv_rate": 1.0,
        "num_outbound_cmds": 0.0,  # training constant
    }
    for name, value in expected.items():
        assert report.values[name] == pytest.approx(value) if not isinstance(value, str) else report.values[name] == value
    content = [s.name for s in NSLKDD_SCHEMA.features if s.group == "content" and s.name != "num_outbound_cmds"]
    assert set(report.missing_features) == set(content) | {"wrong_fragment"}
    assert report.coverage == pytest.approx(28 / 41)
    assert report.status is MappingStatus.PARTIAL
    assert report.provenance["service"].capability is ProvenanceClass.APPROXIMATED


# --------------------------------------------------------------------------- #
# SIEM and host telemetry                                                      #
# --------------------------------------------------------------------------- #


def test_wazuh_alert_golden() -> None:
    alert = Alert.model_validate(GOLDEN["wazuh_alert"])
    nsl = map_alert_to_nslkdd(alert)
    cic = map_alert_to_cicids(alert)
    assert nsl.status is MappingStatus.UNSUPPORTED and cic.status is MappingStatus.UNSUPPORTED
    assert nsl.source is SourceType.WAZUH_ALERT
    assert {k for k, v in nsl.values.items() if v is not None} == {"num_outbound_cmds"}
    assert all(v is None or k in cic.defaulted_features for k, v in cic.values.items())


def test_enterprise_generator_alert_golden() -> None:
    alert = Alert.model_validate(GOLDEN["enterprise_alert"])
    nsl = map_alert_to_nslkdd(alert)
    cic = map_alert_to_cicids(alert)
    assert nsl.source is SourceType.ENTERPRISE_GENERATOR
    assert nsl.values["protocol_type"] == "tcp"  # from data.protocol "TCP"
    assert nsl.values["service"] == "other"  # 3306 is not a KDD service port
    assert nsl.provenance["service"].capability is ProvenanceClass.APPROXIMATED
    assert cic.values["Destination Port"] == 3306.0
    assert nsl.status is MappingStatus.UNSUPPORTED and cic.status is MappingStatus.UNSUPPORTED


def test_journalctl_event_golden() -> None:
    from collectors.models import LogEvent

    report = map_log_event(LogEvent.model_validate(GOLDEN["journalctl_event"]), "nslkdd_41")
    assert report.status is MappingStatus.UNSUPPORTED
    assert report.coverage == pytest.approx(1 / 41)
    assert report.provenance["num_failed_logins"].state is ValueState.MISSING  # "Failed password" is not mapped


def test_osquery_socket_event_golden() -> None:
    from collectors.models import LogEvent

    event = LogEvent.model_validate(GOLDEN["osquery_event"])
    nsl = map_log_event(event, "nslkdd_41")
    cic = map_log_event(event, "cicids2017_78")
    assert nsl.values["protocol_type"] == "tcp"
    assert nsl.values["service"] == "http_443"
    assert cic.values["Destination Port"] == 443.0
    assert nsl.status is MappingStatus.UNSUPPORTED and cic.status is MappingStatus.UNSUPPORTED
