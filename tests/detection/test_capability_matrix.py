"""The feature capability matrix is complete and matches the running adapters (issue #134)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.detection import capability_matrix as cm
from src.detection.feature_registry import CICIDS2017_SCHEMA, NSLKDD_SCHEMA
from src.detection.mapping import (
    MATRIX_SOURCES,
    ProvenanceClass,
    SourceType,
    ValueState,
    map_alert_to_cicids,
    map_alert_to_nslkdd,
    map_flow_to_cicids,
    map_flow_to_nslkdd,
)
from src.models.alert import Alert
from src.models.network_flow import NetworkFlow

ROOT = Path(__file__).parents[2]
GOLDEN = json.loads((ROOT / "fixtures" / "golden" / "feature_mapping_samples.json").read_text())


@pytest.mark.parametrize("schema", [NSLKDD_SCHEMA, CICIDS2017_SCHEMA], ids=lambda s: s.schema_id)
def test_matrix_covers_every_feature_and_source(schema) -> None:
    matrix = cm.matrix(schema.schema_id)
    assert list(matrix) == schema.feature_names  # all 41 / all 78, in order
    expected_sources = {
        SourceType.WAZUH_ALERT, SourceType.JOURNALCTL, SourceType.OSQUERY,
        SourceType.TSHARK_FLOW, SourceType.ENTERPRISE_GENERATOR, SourceType.DATASET_REPLAY,
    }
    assert set(MATRIX_SOURCES) == expected_sources
    for feature, row in matrix.items():
        assert set(row) == expected_sources, feature
        assert all(isinstance(cap.capability, ProvenanceClass) for cap in row.values())


@pytest.mark.parametrize("schema_id", ["nslkdd_41", "cicids2017_78"])
def test_every_obtainable_feature_documents_inputs_and_formula(schema_id) -> None:
    for feature, row in cm.matrix(schema_id).items():
        for source, cap in row.items():
            if cap.capability is ProvenanceClass.UNAVAILABLE:
                assert cap.limitation, (feature, source)  # why it is unavailable
            else:
                assert cap.inputs and cap.formula, (feature, source)
            if cap.capability is ProvenanceClass.APPROXIMATED:
                assert cap.limitation, (feature, source)  # approximations state their limits


def test_dataset_replay_is_fully_native() -> None:
    for schema_id in ("nslkdd_41", "cicids2017_78"):
        counts = cm.summary(schema_id)[SourceType.DATASET_REPLAY]
        assert counts[ProvenanceClass.NATIVE] == {"nslkdd_41": 41, "cicids2017_78": 78}[schema_id]


def test_siem_sources_cannot_supply_required_features() -> None:
    """Wazuh alerts must not be presented as NSL-KDD connection records."""
    for schema in (NSLKDD_SCHEMA, CICIDS2017_SCHEMA):
        for source in (SourceType.WAZUH_ALERT, SourceType.ENTERPRISE_GENERATOR, SourceType.JOURNALCTL, SourceType.OSQUERY):
            obtainable = {
                f for f, row in cm.matrix(schema.schema_id).items()
                if row[source].capability is not ProvenanceClass.UNAVAILABLE
            }
            assert not set(schema.required_features) <= obtainable, (schema.schema_id, source)


def _observed_capabilities(report):
    return {
        name: prov.capability
        for name, prov in report.provenance.items()
        if prov.state is ValueState.OBSERVED
    }


def test_adapter_outputs_agree_with_matrix() -> None:
    flow = NetworkFlow.model_validate(GOLDEN["tshark_flow"])
    alert = Alert.model_validate(GOLDEN["enterprise_alert"])
    cases = [
        ("cicids2017_78", SourceType.TSHARK_FLOW, map_flow_to_cicids(flow)),
        ("nslkdd_41", SourceType.TSHARK_FLOW, map_flow_to_nslkdd(flow, history=[])),
        ("nslkdd_41", SourceType.ENTERPRISE_GENERATOR, map_alert_to_nslkdd(alert)),
        ("cicids2017_78", SourceType.ENTERPRISE_GENERATOR, map_alert_to_cicids(alert)),
    ]
    for schema_id, source, report in cases:
        for name, capability in _observed_capabilities(report).items():
            assert cm.capability(schema_id, name, source).capability is capability, (schema_id, source, name)
        for name in report.missing_features:
            documented = cm.capability(schema_id, name, source).capability
            # Missing means either documented-unavailable, or obtainable but
            # undefined for this particular record (e.g. rates of a 0 s flow).
            assert documented is ProvenanceClass.UNAVAILABLE or report.values[name] is None


def test_input_schemas_doc_is_current() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_input_schemas_doc.py"), "--check"],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_doc_lists_every_feature() -> None:
    text = (ROOT / "docs" / "input_schemas.md").read_text()
    for name in NSLKDD_SCHEMA.feature_names + CICIDS2017_SCHEMA.feature_names:
        assert f"`{name}`" in text, name
    assert "Remaining unsupported input paths" in text
    assert "Benchmark performance vs live telemetry capability" in text
