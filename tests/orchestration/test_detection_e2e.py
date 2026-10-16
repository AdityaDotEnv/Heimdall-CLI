"""E2E detection test — runs through the full LangGraph investigation
graph with mocked detectors, demonstrating that:

1. DetectionService buffers LSTM events correctly
2. CNN fires on every alert
3. The graph produces 'detection' and 'classification' state keys
4. No manual inference shim is needed
5. Warming-up state is handled gracefully
6. Plain SIEM alerts (not mappable onto either detector schema) reach the
   graph as an explicit insufficient_data state and are routed conservatively
   (issue #134)
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# langgraph is a required runtime dependency (requirements.txt) that may be
# absent in partial installs.  numpy is also required and IS expected to be
# installed; it is imported directly below.  importorskip is not appropriate
# for standard required deps — it silently skips instead of failing loudly
# when the dep is genuinely missing.
pytest.importorskip(
    "langgraph",
    reason="langgraph not installed: pip install langgraph langgraph-checkpoint-sqlite",
)

import numpy as np  # noqa: E402

from src.detection.sequence import WINDOW_SIZE
from src.detection.service import DetectionService
from src.models.alert import Alert, Severity
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.orchestration.graph import build_graph
from src.orchestration.nodes import InvestigationNodes
from src.orchestration.state import InvestigationState


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)


def _make_alert(source_ip: str = "10.0.0.1", replay: bool = True) -> Alert:
    """Dataset-replay alert embedding complete NSL-KDD + CICIDS2017 records
    (``replay=True``), or an ordinary Wazuh alert (``replay=False``)."""
    full_log = None
    source = "wazuh"
    if replay:
        full_log = {
            "nslkdd_record": dict(_GOLDEN["nslkdd_records"][0]["record"]),
            "cicids2017_record": dict(_GOLDEN["cicids2017_record"]),
        }
        source = "dataset_replay"
    return Alert(
        id=str(uuid.uuid4()),
        ts=datetime.now(timezone.utc),
        severity=Severity.HIGH,
        source_ip=source_ip,
        rule_id="5000",
        rule_description="E2E test alert",
        full_log=full_log,
        source=source,
    )


def _mock_lstm():
    detector = MagicMock()
    detector._loaded = True
    detector._feature_config = {"window_size": WINDOW_SIZE, "n_features": 41}
    detector._encoders = {}
    detector._scaler = MagicMock()
    detector._ensure_loaded = MagicMock()

    def predict_sequence(window, alert_id="unknown", explain=False, top_n=5, **_):
        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=alert_id,
            model_family=ModelFamily.LSTM_NSLKDD,
            model_version="v1.0",
            predicted_class="anomaly",
            confidence=0.95,
            class_probabilities={"anomaly": 0.95, "benign": 0.05},
        )

    detector.predict_sequence = predict_sequence
    return detector


def _mock_cnn():
    detector = MagicMock()

    def predict_mapping(report, flow_id="unknown", explain=False, top_n=10, policy=None):
        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=flow_id,
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="v1.0",
            predicted_class="attack",
            confidence=0.88,
            class_probabilities={"attack": 0.88, "benign": 0.12},
        )

    detector.predict_mapping = predict_mapping
    return detector


def _run_graph(nodes: InvestigationNodes, alert: Alert) -> InvestigationState:
    """Compile and run the graph without checkpointing."""
    graph = build_graph(nodes, checkpointer=None)
    state: InvestigationState = {
        "alert": alert.model_dump(mode="json"),
        "investigation_id": f"test-{uuid.uuid4().hex[:8]}",
        "timings": [],
        "errors": [],
        "skipped": [],
    }
    config = {"configurable": {"thread_id": state["investigation_id"]}}
    return graph.invoke(state, config)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@patch("src.detection.preprocessing.preprocess_mapping")
class TestE2EDetection:
    """Run the full graph with mocked detectors."""

    def test_single_alert_warming_up(self, mock_pe):
        """One alert → LSTM warming up, CNN fires, graph completes."""
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        svc = DetectionService(
            lstm_detector=_mock_lstm(),
            cnn_detector=_mock_cnn(),
        )
        nodes = InvestigationNodes(detection_service=svc)
        alert = _make_alert()

        state = _run_graph(nodes, alert)

        # Detection ran
        detection = state.get("detection")
        assert detection is not None
        assert detection["status"] == "ready"  # CNN made it ready
        assert detection["cnn"] is not None
        assert detection["lstm"] is None  # only 1 event
        assert detection["buffer_depth"] == 1

        # Backward-compat classification populated from CNN
        assert state.get("classification") is not None
        assert state["classification"]["model_family"] == "cnn_cicids2017"

        # No errors
        assert not state.get("errors", [])

    def test_full_buffer_both_fire(self, mock_pe):
        """Feed 20 alerts through separate graph runs sharing a DetectionService."""
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        svc = DetectionService(
            lstm_detector=_mock_lstm(),
            cnn_detector=_mock_cnn(),
        )

        # Run 19 alerts — LSTM warming up
        for i in range(WINDOW_SIZE - 1):
            nodes = InvestigationNodes(detection_service=svc)
            state = _run_graph(nodes, _make_alert())
            detection = state.get("detection", {})
            assert detection.get("lstm") is None

        # 20th alert — LSTM fires
        nodes = InvestigationNodes(detection_service=svc)
        state = _run_graph(nodes, _make_alert())
        detection = state.get("detection", {})
        assert detection.get("lstm") is not None
        assert detection.get("cnn") is not None
        assert detection["status"] == "ready"

        # classification = primary = LSTM (preferred over CNN)
        cls = state.get("classification")
        assert cls is not None
        assert cls["model_family"] == "lstm_nslkdd"

    def test_cnn_only_no_lstm(self, mock_pe):
        """CNN-only service: no LSTM warming up."""
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        svc = DetectionService(cnn_detector=_mock_cnn())
        nodes = InvestigationNodes(detection_service=svc)
        state = _run_graph(nodes, _make_alert())

        detection = state.get("detection", {})
        assert detection["status"] == "ready"
        assert detection["cnn"] is not None
        assert detection["lstm"] is None

    def test_lstm_only_warming_up(self, mock_pe):
        """LSTM-only: first alert is warming_up."""
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        svc = DetectionService(lstm_detector=_mock_lstm())
        nodes = InvestigationNodes(detection_service=svc)
        state = _run_graph(nodes, _make_alert())

        detection = state.get("detection", {})
        assert detection["status"] == "warming_up"
        assert detection["lstm"] is None
        assert detection["cnn"] is None

    def test_no_detectors_skips(self, mock_pe):
        """No detectors configured → detect node is skipped."""
        nodes = InvestigationNodes()
        state = _run_graph(nodes, _make_alert())

        skipped = state.get("skipped", [])
        assert any("detect" in s for s in skipped)

    def test_plain_wazuh_alert_is_insufficient_data(self, mock_pe):
        """A SIEM alert maps onto neither schema: explicit state, no verdict."""
        svc = DetectionService(lstm_detector=_mock_lstm(), cnn_detector=_mock_cnn())
        nodes = InvestigationNodes(detection_service=svc)
        state = _run_graph(nodes, _make_alert(replay=False))

        detection = state["detection"]
        assert detection["status"] == "insufficient_data"
        assert detection["lstm"] is None and detection["cnn"] is None
        assert detection["authoritative"] is False
        assert detection["lstm_mapping"]["mapping_status"] == "unsupported"
        assert detection["cnn_mapping"]["mapping_status"] == "unsupported"
        assert state.get("classification") is None
        timing = next(t for t in state["timings"] if t["node"] == "detect")
        assert "insufficient_data" in timing["detail"]
        mock_pe.assert_not_called()
        assert not state.get("errors", [])
