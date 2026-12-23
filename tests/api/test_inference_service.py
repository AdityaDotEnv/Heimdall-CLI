"""Tests for src.api.inference_service.

Builds lightweight, untrained CNN + LSTM artifacts in a tmp_path
MODELS_DIR (same pattern as tests/detection/test_lstm_detector.py and
tests/detection/test_cnn_detector.py) so the service can be exercised
end-to-end without requiring real trained weights.

Both torch and tensorflow are required for these tests; the whole module
is skipped if either is missing.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest

torch = pytest.importorskip("torch")
tf = pytest.importorskip("tensorflow")

from sklearn.preprocessing import LabelEncoder, StandardScaler

from src.detection.preprocessing import MODEL_FILENAME
from src.detection.cnn_detector import build_cnn_model
from src.detection.feature_extraction import N_FEATURES
from src.detection.lstm_detector import build_lstm_model
from src.detection.sequence import WINDOW_SIZE

from src.detection.feature_registry import CICIDS2017_SCHEMA, NSLKDD_SCHEMA

# Registry-consistent artefacts (issue #134): an untrained model, but with the
# exact registered feature schemas so inputs are validated end to end.
CNN_FEATURE_COLUMNS = CICIDS2017_SCHEMA.feature_names
_GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)


def _lstm_encoders() -> dict:
    encoders = {}
    for col in NSLKDD_SCHEMA.categorical_features:
        enc = LabelEncoder()
        enc.fit(list(NSLKDD_SCHEMA.spec(col).categories))
        encoders[col] = enc
    return encoders


def _build_artifacts(models_dir: Path) -> None:
    import joblib

    cnn_dir = models_dir / "cnn"
    cnn_dir.mkdir(parents=True)
    model = build_cnn_model(len(CNN_FEATURE_COLUMNS))
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "scaler_mean": np.zeros(len(CNN_FEATURE_COLUMNS)),
            "scaler_scale": np.ones(len(CNN_FEATURE_COLUMNS)),
            "num_features": len(CNN_FEATURE_COLUMNS),
            "feature_columns": CNN_FEATURE_COLUMNS,
        },
        cnn_dir / "cnn_cicids.pt",
    )

    lstm_dir = models_dir / "lstm"
    lstm_dir.mkdir(parents=True)
    scaler = StandardScaler()
    scaler.fit(np.random.randn(50, N_FEATURES))
    joblib.dump(scaler, lstm_dir / "scaler.pkl")

    joblib.dump(_lstm_encoders(), lstm_dir / "label_encoders.pkl")

    (lstm_dir / "feature_config.json").write_text(
        json.dumps(
            {
                "feature_names": NSLKDD_SCHEMA.feature_names,
                "window_size": WINDOW_SIZE,
                "n_features": N_FEATURES,
                "model_version": "test",
            }
        )
    )
    (lstm_dir / "threshold.json").write_text(json.dumps({"threshold": 0.5}))

    lstm_model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
    lstm_model.save(str(lstm_dir / MODEL_FILENAME))


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A TestClient backed by fresh, isolated tmp_path model artifacts.

    Reloads src.api.inference_service so module-level ModelState is rebuilt
    per test (it would otherwise persist detectors/buffers across tests).
    """
    import importlib

    _build_artifacts(tmp_path)
    monkeypatch.setenv("MODELS_DIR", str(tmp_path))

    from fastapi.testclient import TestClient

    import src.api.inference_service as svc

    importlib.reload(svc)

    with TestClient(svc.app) as c:
        yield c


def _flow_payload(flow_id: str = "flow-1") -> dict:
    return {
        "id": flow_id,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 51000,
        "dst_port": 443,
        "protocol": "tcp",
        "start_time": datetime.now(timezone.utc).isoformat(),
        "end_time": datetime.now(timezone.utc).isoformat(),
        "duration": 1.5,
        "fwd_packet_count": 10,
        "bwd_packet_count": 8,
    }


def _alert_payload(alert_id: str, agent_id: str = "agent-1", replay: bool = True) -> dict:
    """Dataset-replay alert carrying a complete NSL-KDD record (``replay=True``),
    or a plain SIEM alert that maps onto no detector schema."""
    payload = {
        "id": alert_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "severity": "medium",
        "source_ip": "10.0.0.5",
        "agent_id": agent_id,
        "decoder": "tcp",
    }
    if replay:
        payload["source"] = "dataset_replay"
        payload["full_log"] = {"nslkdd_record": _GOLDEN["nslkdd_records"][0]["record"]}
    return payload


def _service_state():
    import sys

    return sys.modules["src.api.inference_service"].state


class TestHealthz:
    def test_reports_both_models_loaded(self, client) -> None:
        r = client.get("/healthz")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["models"]["cnn"]["loaded"] is True
        assert body["models"]["lstm"]["loaded"] is True


class TestClassifyNetworkFlow:
    def test_flow_below_coverage_is_insufficient_data(self, client) -> None:
        """A FlowAssembler-shaped flow covers ~72% of CICIDS2017: by default the
        service reports insufficient_data with the mapping, not a prediction."""
        r = client.post("/classify", json={"kind": "network_flow", "payload": _flow_payload()})
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "insufficient_data"
        assert body["classification"] is None
        assert body["mapping"]["mapping_status"] == "partial"
        assert body["mapping"]["source"] == "tshark_flow"
        assert "Fwd Packet Length Max" in body["mapping"]["missing_features"]

    def test_classifies_immediately_when_partial_inference_enabled(self, client) -> None:
        from src.detection.mapping import MappingPolicy

        _service_state().cnn.mapping_policy = MappingPolicy(allow_partial_inference=True)
        r = client.post("/classify", json={"kind": "network_flow", "payload": _flow_payload()})
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "classified"
        assert body["classification"]["model_family"] == "cnn_cicids2017"
        assert body["classification"]["predicted_class"] in ("attack", "benign")
        assert body["classification"]["mapping_status"] == "partial"
        assert body["mapping"]["mapping_status"] == "partial"
        assert body["latency_ms"] >= 0

    def test_invalid_payload_returns_422(self, client) -> None:
        r = client.post("/classify", json={"kind": "network_flow", "payload": {"src_ip": "1.1.1.1"}})
        assert r.status_code == 422


class TestClassifyAlert:
    def test_buffers_until_window_full(self, client) -> None:
        for i in range(WINDOW_SIZE - 1):
            r = client.post(
                "/classify", json={"kind": "alert", "payload": _alert_payload(f"a{i}")}
            )
            assert r.status_code == 200
            assert r.json()["status"] == "buffering"
            assert r.json()["buffer_count"] == i + 1
            assert r.json()["buffer_required"] == WINDOW_SIZE

        # WINDOW_SIZE-th alert completes the window
        r = client.post(
            "/classify",
            json={"kind": "alert", "payload": _alert_payload(f"a{WINDOW_SIZE - 1}")},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "classified"
        assert body["classification"]["model_family"] == "lstm_nslkdd"

    def test_separate_sequence_keys_have_independent_buffers(self, client) -> None:
        r1 = client.post(
            "/classify",
            json={"kind": "alert", "payload": _alert_payload("x1", agent_id="agent-A")},
        )
        r2 = client.post(
            "/classify",
            json={"kind": "alert", "payload": _alert_payload("y1", agent_id="agent-B")},
        )
        assert r1.json()["buffer_count"] == 1
        assert r2.json()["buffer_count"] == 1

    def test_invalid_payload_returns_422(self, client) -> None:
        r = client.post("/classify", json={"kind": "alert", "payload": {"id": "a1"}})
        assert r.status_code == 422

    def test_plain_siem_alert_is_insufficient_data_and_not_buffered(self, client) -> None:
        r = client.post(
            "/classify",
            json={"kind": "alert", "payload": _alert_payload("w1", agent_id="agent-W", replay=False)},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "insufficient_data"
        assert body["mapping"]["mapping_status"] == "unsupported"
        assert body["mapping"]["source"] == "wazuh_alert"
        # The next valid record starts the buffer at 1: the SIEM alert was not buffered.
        r = client.post("/classify", json={"kind": "alert", "payload": _alert_payload("x1", agent_id="agent-W")})
        assert r.json()["buffer_count"] == 1


class TestMetrics:
    def test_tracks_inference_count_and_latency(self, client) -> None:
        client.post("/classify", json={"kind": "network_flow", "payload": _flow_payload()})
        client.post("/classify", json={"kind": "network_flow", "payload": _flow_payload("flow-2")})

        r = client.get("/metrics")
        assert r.status_code == 200
        body = r.json()
        assert body["inference_count"] == 2
        assert body["avg_latency_ms"] >= 0
        assert body["p99_latency_ms"] >= body["p50_latency_ms"]


class TestMissingModel:
    def test_classify_returns_503_when_model_absent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import importlib

        # Only build LSTM artifacts — CNN checkpoint stays absent.
        lstm_dir = tmp_path / "lstm"
        lstm_dir.mkdir(parents=True)
        import joblib

        scaler = StandardScaler()
        scaler.fit(np.random.randn(50, N_FEATURES))
        joblib.dump(scaler, lstm_dir / "scaler.pkl")
        joblib.dump(_lstm_encoders(), lstm_dir / "label_encoders.pkl")
        (lstm_dir / "feature_config.json").write_text(
            json.dumps(
                {
                    "feature_names": NSLKDD_SCHEMA.feature_names,
                    "window_size": WINDOW_SIZE,
                    "n_features": N_FEATURES,
                    "model_version": "test",
                }
            )
        )
        (lstm_dir / "threshold.json").write_text(json.dumps({"threshold": 0.5}))
        lstm_model = build_lstm_model(n_features=N_FEATURES, window_size=WINDOW_SIZE)
        lstm_model.save(str(lstm_dir / MODEL_FILENAME))

        monkeypatch.setenv("MODELS_DIR", str(tmp_path))

        from fastapi.testclient import TestClient

        import src.api.inference_service as svc

        importlib.reload(svc)

        with TestClient(svc.app) as c:
            health = c.get("/healthz").json()
            assert health["status"] == "degraded"
            assert health["models"]["cnn"]["loaded"] is False

            r = c.post("/classify", json={"kind": "network_flow", "payload": _flow_payload()})
            assert r.status_code == 503


# Skip the LIME-specific assertions if lime is not installed — the rest of the
# inference service tests do not require it.
lime = pytest.importorskip("lime", reason="lime not installed")  # type: ignore[assignment]


class TestClassifyAlertExplanation:
    """Assert that a full-window LSTM classification response carries a
    non-empty explanation string and exactly 5 feature attributions when
    LIME is available and the window buffer has been filled.
    """

    def _fill_window(self, client, agent_id: str = "agent-explain") -> None:
        """Push WINDOW_SIZE - 1 alerts so the next one completes the window."""
        for i in range(WINDOW_SIZE - 1):
            client.post(
                "/classify",
                json={"kind": "alert", "payload": _alert_payload(f"pre-{i}", agent_id=agent_id)},
            )

    def test_explanation_is_non_empty_string(self, client) -> None:
        self._fill_window(client)
        r = client.post(
            "/classify",
            json={
                "kind": "alert",
                "payload": _alert_payload(f"final-{WINDOW_SIZE}", agent_id="agent-explain"),
            },
        )
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "classified"

        explanation = body["classification"].get("explanation")
        assert isinstance(explanation, str), (
            f"Expected explanation to be a str, got {type(explanation)}: {explanation!r}"
        )
        assert len(explanation) > 0, "explanation string is empty"
        assert explanation.startswith("Alert triggered"), (
            f"Unexpected explanation prefix: {explanation!r}"
        )

    def test_feature_attributions_has_five_entries(self, client) -> None:
        self._fill_window(client, agent_id="agent-5feat")
        r = client.post(
            "/classify",
            json={
                "kind": "alert",
                "payload": _alert_payload("final-5", agent_id="agent-5feat"),
            },
        )
        assert r.status_code == 200
        attributions = r.json()["classification"]["feature_attributions"]
        assert len(attributions) == 5, (
            f"Expected 5 feature attributions, got {len(attributions)}: {attributions}"
        )

    def test_feature_attributions_have_required_fields(self, client) -> None:
        self._fill_window(client, agent_id="agent-fields")
        r = client.post(
            "/classify",
            json={
                "kind": "alert",
                "payload": _alert_payload("final-fields", agent_id="agent-fields"),
            },
        )
        assert r.status_code == 200
        attributions = r.json()["classification"]["feature_attributions"]
        for fa in attributions:
            assert "feature_name" in fa
            assert "value" in fa
            assert "attribution" in fa
            assert isinstance(fa["feature_name"], str)
            assert isinstance(fa["attribution"], float)
