"""Tests for DetectionService — buffered LSTM + stateless CNN inference.

Covers:
- Single-event ingestion (warming up)
- Buffer filling → LSTM fires
- CNN-only path (no LSTM)
- LSTM-only path (no CNN)
- Combined CNN+LSTM
- Buffer keying by source_ip
- Pre-seeding from AlertStore
- Graceful error handling
- Schema-safe mapping gate (issue #134): plain SIEM alerts never reach a
  model and produce status="insufficient_data"
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pytest

from src.detection.sequence import WINDOW_SIZE
from src.detection.service import DetectionResult, DetectionService, default_sequence_key
from src.models.alert import Alert, Severity


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)
_NSL_RECORD = _GOLDEN["nslkdd_records"][0]["record"]
_CIC_RECORD = _GOLDEN["cicids2017_record"]


def _make_alert(
    source_ip: str = "10.0.0.1",
    severity: Severity = Severity.HIGH,
    agent_name: str = "host-a",
    replay: bool = True,
) -> Alert:
    """An alert the detectors can consume.

    ``replay=True`` (default) builds a dataset-replay alert that embeds a
    complete NSL-KDD connection record and CICIDS2017 flow record -- the only
    alert shape that maps onto the detector schemas.  ``replay=False`` builds
    an ordinary Wazuh alert, which maps onto neither.
    """
    full_log = None
    source = "wazuh"
    if replay:
        full_log = {"nslkdd_record": dict(_NSL_RECORD), "cicids2017_record": dict(_CIC_RECORD)}
        source = "dataset_replay"
    return Alert(
        id=str(uuid.uuid4()),
        ts=datetime.now(timezone.utc),
        severity=severity,
        source_ip=source_ip,
        agent_name=agent_name,
        rule_id="1000",
        rule_description="test",
        full_log=full_log,
        source=source,
    )


def _mock_lstm_detector(window_size: int = WINDOW_SIZE, n_features: int = 41):
    """Build a mock LSTMDetector whose predict_sequence returns a dummy ThreatClassification."""
    from src.models.threat_classification import ModelFamily, ThreatClassification

    detector = MagicMock()
    detector._loaded = True
    detector._feature_config = {"window_size": window_size, "n_features": n_features}
    detector._encoders = {}
    detector._scaler = MagicMock()
    detector._ensure_loaded = MagicMock()

    def fake_predict_sequence(window, alert_id="unknown", explain=False, top_n=5, **_):
        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=alert_id,
            model_family=ModelFamily.LSTM_NSLKDD,
            model_version="v1.0",
            predicted_class="anomaly",
            confidence=0.92,
            class_probabilities={"anomaly": 0.92, "benign": 0.08},
        )

    detector.predict_sequence = fake_predict_sequence
    return detector


def _mock_cnn_detector():
    """Build a mock CNNDetector whose predict_features returns a dummy ThreatClassification."""
    from src.models.threat_classification import ModelFamily, ThreatClassification

    detector = MagicMock()

    def fake_predict_mapping(report, flow_id="unknown", explain=False, top_n=10, policy=None):
        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=flow_id,
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="v1.0",
            predicted_class="attack",
            confidence=0.87,
            class_probabilities={"attack": 0.87, "benign": 0.13},
            source=report.source.value,
            adapter_version=report.adapter_version,
            mapping_status=report.status.value,
            coverage=report.coverage,
        )

    detector.predict_mapping = fake_predict_mapping
    return detector


# ---------------------------------------------------------------------------
# Tests: default_sequence_key
# ---------------------------------------------------------------------------

class TestDefaultSequenceKey:
    def test_uses_source_ip(self):
        alert = _make_alert(source_ip="1.2.3.4")
        assert default_sequence_key(alert) == "1.2.3.4"

    def test_falls_back_to_agent_name(self):
        alert = _make_alert(source_ip=None, agent_name="web-01")
        assert default_sequence_key(alert) == "web-01"

    def test_falls_back_to_global(self):
        a = Alert(
            id="x",
            ts=datetime.now(timezone.utc),
            severity=Severity.LOW,
        )
        assert default_sequence_key(a) == "__global__"


# ---------------------------------------------------------------------------
# Tests: DetectionResult
# ---------------------------------------------------------------------------

class TestDetectionResult:
    def test_has_result_empty(self):
        r = DetectionResult()
        assert not r.has_result()
        assert r.status == "warming_up"

    def test_has_result_with_cnn(self):
        r = DetectionResult(cnn="something")
        assert r.has_result()

    def test_primary_prefers_lstm(self):
        r = DetectionResult(lstm="L", cnn="C")
        assert r.primary() == "L"

    def test_primary_falls_back_to_cnn(self):
        r = DetectionResult(lstm=None, cnn="C")
        assert r.primary() == "C"

    def test_to_dict(self):
        r = DetectionResult(status="ready", buffer_depth=20, sequence_key="10.0.0.1")
        d = r.to_dict()
        assert d["status"] == "ready"
        assert d["buffer_depth"] == 20
        assert d["lstm"] is None
        assert d["cnn"] is None


# ---------------------------------------------------------------------------
# Tests: DetectionService
# ---------------------------------------------------------------------------

class TestDetectionServiceNoDetectors:
    def test_not_available(self):
        svc = DetectionService()
        assert not svc.available

    def test_ingest_returns_warming_up(self):
        svc = DetectionService()
        # No detectors → available is False, but ingest_alert still works
        alert = _make_alert()
        result = svc.ingest_alert(alert)
        assert result.status == "warming_up"
        assert not result.has_result()


class TestDetectionServiceCNNOnly:
    def test_cnn_fires_immediately(self):
        cnn = _mock_cnn_detector()
        svc = DetectionService(cnn_detector=cnn)
        assert svc.available
        assert svc.cnn_available
        assert not svc.lstm_available

        alert = _make_alert()
        result = svc.ingest_alert(alert)
        assert result.status == "ready"
        assert result.cnn is not None
        assert result.lstm is None
        assert result.cnn.predicted_class == "attack"

    def test_cnn_error_returns_none(self):
        cnn = MagicMock()
        cnn.predict_mapping = MagicMock(side_effect=RuntimeError("boom"))
        svc = DetectionService(cnn_detector=cnn)
        alert = _make_alert()
        result = svc.ingest_alert(alert)
        assert result.cnn is None
        # The record mapped fine; the model failed. That is not "insufficient
        # data" (a mapping verdict) -- the CNN mapping is reported as permitted.
        assert result.cnn_mapping["permitted"] is True
        assert result.status == "warming_up"


class TestDetectionServiceLSTMOnly:
    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_warming_up_until_buffer_full(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        svc = DetectionService(lstm_detector=lstm)

        # First 19 alerts: warming up
        for i in range(WINDOW_SIZE - 1):
            result = svc.ingest_alert(_make_alert())
            assert result.status == "warming_up"
            assert result.lstm is None
            assert result.buffer_depth == i + 1

        # 20th alert: LSTM fires
        result = svc.ingest_alert(_make_alert())
        assert result.status == "ready"
        assert result.lstm is not None
        assert result.lstm.predicted_class == "anomaly"
        assert result.buffer_depth == WINDOW_SIZE

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_continues_after_full(self, mock_pe):
        """After buffer fills, every subsequent alert also produces LSTM output."""
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        svc = DetectionService(lstm_detector=lstm)

        # Fill buffer
        for _ in range(WINDOW_SIZE):
            svc.ingest_alert(_make_alert())

        # 21st alert still produces output
        result = svc.ingest_alert(_make_alert())
        assert result.lstm is not None
        assert result.buffer_depth == WINDOW_SIZE  # deque stays at max


class TestDetectionServiceCombined:
    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_both_fire_after_buffer_full(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        cnn = _mock_cnn_detector()
        svc = DetectionService(lstm_detector=lstm, cnn_detector=cnn)

        # CNN fires from alert 1, LSTM fires from alert 20
        for i in range(WINDOW_SIZE - 1):
            result = svc.ingest_alert(_make_alert())
            assert result.cnn is not None  # CNN always fires
            assert result.lstm is None     # LSTM warming up
            assert result.status == "ready"  # CNN made it ready

        result = svc.ingest_alert(_make_alert())
        assert result.cnn is not None
        assert result.lstm is not None
        assert result.status == "ready"


class TestDetectionServiceBufferKeying:
    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_separate_buffers_per_key(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        svc = DetectionService(lstm_detector=lstm)

        # Fill buffer for host A
        for _ in range(WINDOW_SIZE):
            svc.ingest_alert(_make_alert(source_ip="10.0.0.1"))

        # Host B starts fresh → warming up
        result = svc.ingest_alert(_make_alert(source_ip="10.0.0.2"))
        assert result.status == "warming_up"
        assert result.buffer_depth == 1

        # Host A still has full buffer
        result = svc.ingest_alert(_make_alert(source_ip="10.0.0.1"))
        assert result.status == "ready"
        assert result.lstm is not None


class TestDetectionServiceReset:
    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_reset_clears_buffer(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        svc = DetectionService(lstm_detector=lstm)

        for _ in range(WINDOW_SIZE):
            svc.ingest_alert(_make_alert())

        assert svc.buffer_depth("10.0.0.1") == WINDOW_SIZE

        svc.reset("10.0.0.1")
        assert svc.buffer_depth("10.0.0.1") == 0

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_reset_all(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)

        lstm = _mock_lstm_detector()
        svc = DetectionService(lstm_detector=lstm)

        for _ in range(5):
            svc.ingest_alert(_make_alert(source_ip="10.0.0.1"))
            svc.ingest_alert(_make_alert(source_ip="10.0.0.2"))

        svc.reset()
        assert svc.buffer_depth("10.0.0.1") == 0
        assert svc.buffer_depth("10.0.0.2") == 0


# ---------------------------------------------------------------------------
# Tests: schema-safe mapping gate (issue #134)
# ---------------------------------------------------------------------------

class TestMappingGate:
    def test_plain_wazuh_alert_is_insufficient_data_for_cnn(self):
        svc = DetectionService(cnn_detector=_mock_cnn_detector())
        result = svc.ingest_alert(_make_alert(replay=False))
        assert result.cnn is None
        assert result.status == "insufficient_data"
        assert result.cnn_mapping["mapping_status"] == "unsupported"
        assert result.cnn_mapping["source"] == "wazuh_alert"
        assert "flow statistics" in result.cnn_mapping["reason"]
        assert not result.authoritative

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_plain_wazuh_alerts_never_enter_the_lstm_buffer(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)
        svc = DetectionService(lstm_detector=_mock_lstm_detector())
        for _ in range(WINDOW_SIZE + 3):
            result = svc.ingest_alert(_make_alert(replay=False))
            assert result.status == "insufficient_data"
            assert result.lstm is None
            assert result.buffer_depth == 0
        assert result.lstm_mapping["mapping_status"] == "unsupported"
        assert result.lstm_mapping["permitted"] is False
        mock_pe.assert_not_called()

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_unsupported_alerts_do_not_reset_valid_buffer(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)
        svc = DetectionService(lstm_detector=_mock_lstm_detector())
        for _ in range(5):
            svc.ingest_alert(_make_alert())
        svc.ingest_alert(_make_alert(replay=False))
        assert svc.buffer_depth("10.0.0.1") == 5

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_replay_alert_results_carry_provenance(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)
        svc = DetectionService(lstm_detector=_mock_lstm_detector(), cnn_detector=_mock_cnn_detector())
        for _ in range(WINDOW_SIZE):
            result = svc.ingest_alert(_make_alert())
        assert result.status == "ready"
        assert result.authoritative
        assert result.lstm.mapping_status == "mapped"
        assert result.lstm.source == "dataset_replay"
        assert result.lstm.coverage == pytest.approx(1.0)
        assert result.lstm.adapter_version
        assert result.cnn.mapping_status == "mapped"
        payload = result.to_dict()
        assert payload["authoritative"] is True
        assert payload["lstm_mapping"]["mapping_status"] == "mapped"
        assert payload["cnn_mapping"]["source"] == "dataset_replay"

    def test_partial_mapping_runs_only_when_policy_allows(self):
        from src.detection.mapping import MappingPolicy

        alert = _make_alert(replay=False)
        alert.full_log = {"cicids2017_record": {k: v for i, (k, v) in enumerate(_CIC_RECORD.items()) if i < 60}}
        alert.source = "dataset_replay"

        strict = DetectionService(cnn_detector=_mock_cnn_detector())
        result = strict.ingest_alert(alert)
        assert result.status == "insufficient_data"
        assert result.cnn_mapping["mapping_status"] == "partial"

        lenient = DetectionService(
            cnn_detector=_mock_cnn_detector(),
            mapping_policy=MappingPolicy(allow_partial_inference=True),
        )
        result = lenient.ingest_alert(alert)
        assert result.status == "ready"
        assert result.cnn.mapping_status == "partial"
        assert not result.authoritative  # advisory only

    def test_primary_prefers_authoritative_result(self):
        from src.models.threat_classification import ModelFamily, ThreatClassification

        def tc(family, status):
            return ThreatClassification(
                id="x", alert_id="a", model_family=family, model_version="v1",
                predicted_class="benign", confidence=0.9, mapping_status=status,
            )

        result = DetectionResult(
            lstm=tc(ModelFamily.LSTM_NSLKDD, "partial"),
            cnn=tc(ModelFamily.CNN_CICIDS2017, "mapped"),
            status="ready",
        )
        assert result.primary().model_family is ModelFamily.CNN_CICIDS2017
        assert result.authoritative


class TestIngestFlow:
    def _flow(self, **overrides):
        from src.models.network_flow import NetworkFlow

        payload = dict(_GOLDEN["tshark_flow"])
        payload.update(overrides)
        return NetworkFlow.model_validate(payload)

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_tshark_flow_is_partial_and_not_classified_by_default(self, mock_pe):
        mock_pe.return_value = np.zeros(41, dtype=np.float32)
        svc = DetectionService(lstm_detector=_mock_lstm_detector(), cnn_detector=_mock_cnn_detector())
        result = svc.ingest_flow(self._flow())
        assert result.status == "insufficient_data"
        assert result.cnn_mapping["mapping_status"] == "partial"
        assert result.cnn_mapping["coverage"] == pytest.approx(56 / 78, abs=1e-4)
        assert result.lstm_mapping["mapping_status"] == "partial"
        assert result.lstm_mapping["coverage"] == pytest.approx(28 / 41, abs=1e-4)
        mock_pe.assert_not_called()

    @patch("src.detection.preprocessing.preprocess_mapping")
    def test_flow_history_feeds_window_features(self, mock_pe):
        from src.detection.mapping import MappingPolicy

        mock_pe.return_value = np.zeros(41, dtype=np.float32)
        svc = DetectionService(
            cnn_detector=_mock_cnn_detector(),
            mapping_policy=MappingPolicy(allow_partial_inference=True),
        )
        svc.ingest_flow(self._flow(id="f1"))
        result = svc.ingest_flow(self._flow(id="f2"))
        assert result.cnn is not None
        assert result.cnn.mapping_status == "partial"
        assert len(svc._flow_histories["__flows__"]) == 2
