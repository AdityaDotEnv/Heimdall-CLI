"""Mapping failures reach the correct orchestration path (issue #134).

* insufficient_data / non-authoritative detection never cheap-paths a benign
  LLM verdict past forensics;
* advisory (partial-mapping) results are not promoted to 'classification',
  their attributions are withheld from the LLM, and the hallucination guard is
  not asked to compare against them.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("langgraph", reason="langgraph not installed")

from src.detection.mapping import MappingPolicy
from src.detection.service import DetectionService
from src.models.alert import Alert, Severity
from src.models.threat_classification import FeatureAttribution, ModelFamily, ThreatClassification
from src.models.triage_result import TriageResult, TriageVerdict
from src.orchestration import InvestigationNodes, build_graph, route_after_reason
from src.orchestration.graph import detection_is_insufficient

GOLDEN = json.loads(
    (Path(__file__).parents[2] / "fixtures" / "golden" / "feature_mapping_samples.json").read_text()
)


def _benign(confidence: float = 0.99) -> TriageResult:
    return TriageResult(
        verdict=TriageVerdict.BENIGN,
        confidence=confidence,
        reasoning_steps=["looks routine"],
        recommended_actions=["close"],
    )


class _Triager:
    def __init__(self) -> None:
        self.explanations: list = []

    def triage(self, alert, context=None, explanation=None):
        self.explanations.append(explanation)
        return _benign()


class _Guard:
    def __init__(self) -> None:
        self.calls = 0

    def check(self, **kwargs):
        self.calls += 1
        return None


class _CNN:
    """Mock CNN that echoes the mapping provenance and returns attributions."""

    def predict_mapping(self, report, flow_id="unknown", explain=False, top_n=10, policy=None):
        return ThreatClassification(
            id=str(uuid.uuid4()),
            alert_id=flow_id,
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="test",
            predicted_class="benign",
            confidence=0.97,
            class_probabilities={"attack": 0.03, "benign": 0.97},
            feature_attributions=[FeatureAttribution(feature_name="Flow Duration", value=1.0, attribution=0.5)],
            source=report.source.value,
            adapter_version=report.adapter_version,
            mapping_status=report.status.value,
            coverage=report.coverage,
        )


def _alert(partial: bool = False, replay: bool = True) -> Alert:
    full_log = None
    source = "wazuh"
    if replay:
        record = dict(GOLDEN["cicids2017_record"])
        if partial:
            record = {k: v for i, (k, v) in enumerate(record.items()) if i < 60}
        full_log = {"cicids2017_record": record}
        source = "dataset_replay"
    return Alert(
        id=str(uuid.uuid4()),
        ts=datetime.now(timezone.utc),
        severity=Severity.HIGH,
        source_ip="10.0.0.1",
        rule_id="1",
        rule_description="test",
        full_log=full_log,
        source=source,
    )


def _run(nodes: InvestigationNodes, alert: Alert):
    graph = build_graph(nodes, checkpointer=None)
    state = {
        "alert": alert.model_dump(mode="json"),
        "investigation_id": f"t-{uuid.uuid4().hex[:8]}",
        "timings": [],
        "errors": [],
        "skipped": [],
    }
    return graph.invoke(state, {"configurable": {"thread_id": state["investigation_id"]}})


class _Explainer:
    """Marker so the explain node runs."""


# --------------------------------------------------------------------------- #
# route_after_reason                                                           #
# --------------------------------------------------------------------------- #


class TestRouting:
    BENIGN = {"verdict": "benign", "confidence": 0.99}

    def test_no_detection_layer_keeps_existing_behaviour(self) -> None:
        assert route_after_reason({"triage": self.BENIGN}) == "report"

    def test_insufficient_data_blocks_benign_skip(self) -> None:
        state = {"triage": self.BENIGN, "detection": {"status": "insufficient_data", "authoritative": False}}
        assert detection_is_insufficient(state)
        assert route_after_reason(state) == "forensics"

    def test_advisory_result_blocks_benign_skip(self) -> None:
        state = {"triage": self.BENIGN, "detection": {"status": "ready", "authoritative": False}}
        assert route_after_reason(state) == "forensics"

    def test_authoritative_result_allows_benign_skip(self) -> None:
        state = {"triage": self.BENIGN, "detection": {"status": "ready", "authoritative": True}}
        assert route_after_reason(state) == "report"

    def test_warming_up_does_not_block(self) -> None:
        state = {"triage": self.BENIGN, "detection": {"status": "warming_up", "authoritative": False}}
        assert route_after_reason(state) == "report"


# --------------------------------------------------------------------------- #
# Full graph                                                                   #
# --------------------------------------------------------------------------- #


class TestGraphPaths:
    def test_wazuh_alert_goes_to_forensics_despite_benign_llm(self) -> None:
        svc = DetectionService(cnn_detector=_CNN())
        triager, guard = _Triager(), _Guard()
        nodes = InvestigationNodes(detection_service=svc, triager=triager, hallucination_guard=guard)
        state = _run(nodes, _alert(replay=False))

        assert state["detection"]["status"] == "insufficient_data"
        assert state["triage"]["verdict"] == "benign"
        visited = [t["node"] for t in state["timings"]]
        assert "forensics" in visited  # not cheap-pathed
        assert guard.calls == 0  # nothing authoritative to compare with

    def test_partial_mapping_result_is_advisory(self) -> None:
        svc = DetectionService(cnn_detector=_CNN(), mapping_policy=MappingPolicy(allow_partial_inference=True))
        triager, guard = _Triager(), _Guard()
        nodes = InvestigationNodes(
            detection_service=svc, explainer=_Explainer(), triager=triager, hallucination_guard=guard
        )
        state = _run(nodes, _alert(partial=True))

        detection = state["detection"]
        assert detection["status"] == "ready"
        assert detection["cnn"]["mapping_status"] == "partial"
        assert detection["authoritative"] is False
        assert state.get("classification") is None  # not promoted
        assert state.get("explanation") is None  # attributions withheld
        assert triager.explanations == [None]
        assert guard.calls == 0
        assert "forensics" in [t["node"] for t in state["timings"]]
        detect = next(t for t in state["timings"] if t["node"] == "detect")
        assert "advisory" in detect["detail"]

    def test_fully_mapped_result_is_authoritative(self) -> None:
        svc = DetectionService(cnn_detector=_CNN())
        triager, guard = _Triager(), _Guard()
        nodes = InvestigationNodes(
            detection_service=svc, explainer=_Explainer(), triager=triager, hallucination_guard=guard
        )
        state = _run(nodes, _alert())

        assert state["detection"]["authoritative"] is True
        assert state["classification"]["mapping_status"] == "mapped"
        assert state["explanation"]["feature_attributions"]
        assert guard.calls == 1
        # Authoritative ML benign + confident LLM benign -> forensics may be skipped.
        assert "forensics" not in [t["node"] for t in state["timings"]]
