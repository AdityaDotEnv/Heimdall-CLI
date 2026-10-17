"""Fail-safe routing of triage failures and conflicts through the graph (issue #135)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

pytest.importorskip("langgraph", reason="langgraph not installed")

from src.models.alert import Alert, Severity
from src.models.triage_result import TriageResult
from src.orchestration import InvestigationNodes, InvestigationRunner, build_graph, route_after_reason
from src.reasoning.llm_client import LLMTimeoutError
from src.reasoning.triage import TriageError


def _alert() -> Alert:
    return Alert(
        id="alert-9", ts=datetime(2026, 7, 1, tzinfo=timezone.utc), severity=Severity.HIGH,
        rule_id="5712", source_ip="10.0.0.50", raw_log="Failed password from 10.0.0.50",
    )


def _benign() -> TriageResult:
    return TriageResult(verdict="benign", confidence=0.99, reasoning_steps=["s"], recommended_actions=["a"])


class _Triager:
    def __init__(self, result=None, exc: Exception | None = None) -> None:
        self.result, self.exc = result, exc

    def triage(self, alert, context=None, explanation=None):
        if self.exc is not None:
            raise self.exc
        return self.result


class _Detector:
    def __init__(self, predicted: str) -> None:
        self.predicted = predicted

    def predict_from_alerts(self, alerts, explain=False, top_n=5):
        return {
            "id": "tc", "alert_id": "alert-9", "model_family": "cnn_cicids2017", "model_version": "v",
            "predicted_class": self.predicted, "confidence": 0.95,
        }


class _Disk:
    def __init__(self) -> None:
        self.calls = 0

    def analyze(self, path):
        self.calls += 1
        from src.models.disk_forensics import DiskForensicResult

        return DiskForensicResult(image_path=path)


def _run(**nodes):
    disk = _Disk()
    runner = InvestigationRunner(build_graph(InvestigationNodes(disk_client=disk, **nodes)))
    return runner.run(_alert(), disk_image_path="/evidence/x.E01"), disk


def test_invalid_output_yields_insufficient_data_and_forensics() -> None:
    state, disk = _run(triager=_Triager(exc=TriageError("not JSON")))
    decision = state["triage_decision"]
    assert decision["final_verdict"] == "insufficient_data"
    assert decision["failure"] == "llm_invalid_output"
    assert decision["needs_review"] is True
    assert any(e.startswith("reason:") for e in state["errors"])
    assert {t["node"]: t["status"] for t in state["timings"]}["reason"] == "error"
    assert disk.calls == 1


def test_timeout_is_a_skip_with_fail_safe_decision() -> None:
    state, disk = _run(triager=_Triager(exc=LLMTimeoutError("read timed out")))
    assert state["triage_decision"]["failure"] == "llm_timeout"
    assert state["triage_decision"]["final_verdict"] == "insufficient_data"
    assert any("triage unavailable" in s for s in state["skipped"])
    assert disk.calls == 1


def test_confident_benign_without_ml_still_skips_forensics() -> None:
    state, disk = _run(triager=_Triager(result=_benign()))
    assert state["triage_decision"]["final_verdict"] == "benign"
    assert disk.calls == 0  # unchanged behaviour when nothing contradicts the LLM


def test_benign_llm_vs_malicious_ml_never_skips_forensics() -> None:
    from src.reasoning.hallucination_guard import HallucinationGuard
    from src.reasoning.llm_client import LLMClient

    guard = HallucinationGuard(LLMClient(host="http://localhost:1"), "v", secondary_validation_enabled=False)
    state, disk = _run(triager=_Triager(result=_benign()), detector=_Detector("attack"), hallucination_guard=guard)
    assert state["conflict"]["status"] == "conflict"
    assert state["triage_decision"]["final_verdict"] == "escalate"
    assert disk.calls == 1


def test_guard_crash_does_not_lose_the_verdict() -> None:
    class _Broken:
        def check(self, **_):
            raise RuntimeError("guard exploded")

    state, disk = _run(triager=_Triager(result=_benign()), detector=_Detector("benign"), hallucination_guard=_Broken())
    assert state["triage"]["verdict"] == "benign"
    assert state["triage_decision"]["needs_review"] is True
    assert any("guard exploded" in e for e in state["errors"])
    assert disk.calls == 1


def test_route_respects_decision() -> None:
    triage = {"verdict": "benign", "confidence": 0.99}
    assert route_after_reason({"triage": triage}) == "report"
    assert route_after_reason({"triage": triage, "triage_decision": {"final_verdict": "benign", "needs_review": True}}) == "forensics"
    assert route_after_reason({"triage": triage, "triage_decision": {"final_verdict": "monitor", "needs_review": False}}) == "forensics"
    assert route_after_reason({"triage": triage, "triage_decision": {"final_verdict": "benign", "needs_review": False}}) == "report"
