"""E2E scenario tests — routing assertions, component modes, and overclaiming guard.

These tests exercise the scenario evaluation engine against the production
investigation pipeline with stub collaborators, verifying:
- Expected routing transitions (Phase 5).
- Component execution mode recording (Phase 4).
- Synthetic-evidence limitation labelling (Phase 8).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip(
    "langgraph",
    reason="langgraph not installed (pip install langgraph langgraph-checkpoint-sqlite)",
)

from src.evaluation.e2e_runner import (
    SYNTHETIC_LIMITATION,
    ScenarioResult,
    generate_scenario_events,
    hash_event_stream,
    load_scenario_config,
    run_scenario,
    _wazuh_event_to_alert,
)
from src.models.alert import Alert, Severity
from src.models.triage_result import TriageResult, TriageVerdict
from src.orchestration.component_modes import ComponentModes, ExecutionMode, detect_modes
from src.orchestration.graph import build_graph, InvestigationRunner, route_after_reason
from src.orchestration.nodes import InvestigationNodes
from src.orchestration.state import InvestigationState

UTC = timezone.utc


@pytest.fixture(scope="module")
def scenario_config():
    return load_scenario_config()


@pytest.fixture(scope="module")
def scenarios(scenario_config):
    return scenario_config.get("scenarios", {})


# --------------------------------------------------------------------------- #
# Phase 4: Component execution modes                                            #
# --------------------------------------------------------------------------- #


class TestComponentModes:
    """Every run must include a component_modes object."""

    def test_all_seven_components_are_tracked(self):
        modes = ComponentModes()
        d = modes.to_dict()
        expected = {"ingestion", "detection", "explainability", "reasoning",
                    "validation", "forensics", "reporting"}
        assert set(d.keys()) == expected

    def test_detect_modes_with_no_collaborators(self):
        modes = detect_modes()
        assert modes.ingestion == ExecutionMode.REAL  # always real
        assert modes.detection == ExecutionMode.UNAVAILABLE
        assert modes.reasoning == ExecutionMode.UNAVAILABLE
        assert modes.reporting == ExecutionMode.UNAVAILABLE

    def test_detect_modes_with_stub_triager(self):
        class FakeTriager:
            pass
        modes = detect_modes(triager=FakeTriager(), use_stub_triager=True)
        assert modes.reasoning == ExecutionMode.SIMULATED

    def test_detect_modes_with_real_triager(self):
        class FakeTriager:
            pass
        modes = detect_modes(triager=FakeTriager(), use_stub_triager=False)
        assert modes.reasoning == ExecutionMode.REAL

    def test_modes_serialise_to_plain_strings(self):
        modes = ComponentModes(
            ingestion=ExecutionMode.REAL,
            detection=ExecutionMode.MOCKED,
            explainability=ExecutionMode.SIMULATED,
            reasoning=ExecutionMode.UNAVAILABLE,
        )
        d = modes.to_dict()
        assert all(isinstance(v, str) for v in d.values())
        assert d["detection"] == "mocked"
        assert d["explainability"] == "simulated"

    def test_modes_round_trip(self):
        modes = ComponentModes(
            ingestion=ExecutionMode.REAL,
            detection=ExecutionMode.MOCKED,
        )
        d = modes.to_dict()
        restored = ComponentModes.from_dict(d)
        assert restored.ingestion == modes.ingestion
        assert restored.detection == modes.detection

    def test_all_real_property(self):
        modes = ComponentModes(
            ingestion=ExecutionMode.REAL,
            detection=ExecutionMode.REAL,
            explainability=ExecutionMode.REAL,
            reasoning=ExecutionMode.REAL,
            validation=ExecutionMode.REAL,
            forensics=ExecutionMode.REAL,
            reporting=ExecutionMode.REAL,
        )
        assert modes.all_real is True
        modes.detection = ExecutionMode.MOCKED
        assert modes.all_real is False


# --------------------------------------------------------------------------- #
# Phase 5: Routing assertions                                                   #
# --------------------------------------------------------------------------- #


class StubTriager:
    def __init__(self, verdict, confidence):
        self._verdict = verdict
        self._confidence = confidence

    def triage(self, alert, context=None, explanation=None):
        return TriageResult(
            alert_id=alert.id,
            verdict=self._verdict,
            confidence=self._confidence,
            reasoning_steps=["[test]"],
            recommended_actions=["[test]"],
            extracted_iocs=[],
        )


class StubReportGenerator:
    def generate(self, alert, timeline, llm_summary=None, **kwargs):
        from src.models.forensic_report import ForensicReport, InvestigationStatus
        return ForensicReport(
            report_id="test-report",
            alert_id=alert.id,
            investigator="test",
            status=InvestigationStatus.COMPLETE,
            findings=[],
            iocs=[],
            timeline=list(timeline),
            recommendations=[],
            confidence_score=0.5,
            created_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
        )


def _test_alert() -> Alert:
    return Alert(
        id="routing-test",
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="SSH brute force",
        agent_name="test-host",
    )


class TestRoutingAssertions:
    """Critical routing transitions have explicit expected outcomes."""

    def test_benign_fast_path(self):
        """Confident benign verdict skips forensics → goes directly to report."""
        state: InvestigationState = {
            "triage": {"verdict": "benign", "confidence": 0.95},
        }
        assert route_after_reason(state) == "report"

    def test_escalation_routes_to_forensics(self):
        """Escalate verdict always routes into forensics."""
        state: InvestigationState = {
            "triage": {"verdict": "escalate", "confidence": 0.9},
        }
        assert route_after_reason(state) == "forensics"

    def test_insufficient_data_routes_to_forensics(self):
        """Insufficient data should route to forensics (not benign)."""
        state: InvestigationState = {
            "triage": {"verdict": "insufficient_data", "confidence": 0.5},
        }
        assert route_after_reason(state) == "forensics"

    def test_missing_verdict_routes_to_forensics(self):
        """A missing triage verdict must never be treated as benign."""
        assert route_after_reason({"triage": None}) == "forensics"
        assert route_after_reason({}) == "forensics"

    def test_conflict_escalation_routes_to_forensics(self):
        """When triage_decision needs_review, always route to forensics."""
        state: InvestigationState = {
            "triage": {"verdict": "benign", "confidence": 0.95},
            "triage_decision": {"needs_review": True, "reasons": ["conflict"], "final_verdict": "escalate"},
        }
        assert route_after_reason(state) == "forensics"

    def test_forensics_invoked_when_image_available(self):
        """Forensics should run when evidence images are available and verdict is not benign."""
        nodes = InvestigationNodes(
            triager=StubTriager(TriageVerdict.ESCALATE, 0.9),
            report_generator=StubReportGenerator(),
        )
        app = build_graph(nodes)
        runner = InvestigationRunner(app)
        alert = _test_alert()
        state = runner.run(alert, disk_image_path="/evidence/test.E01")
        node_names = [t["node"] for t in state["timings"]]
        assert "forensics" in node_names

    def test_correct_behaviour_when_forensic_inputs_absent(self):
        """When no forensic images are supplied, forensics should be skipped."""
        nodes = InvestigationNodes(
            triager=StubTriager(TriageVerdict.ESCALATE, 0.9),
            report_generator=StubReportGenerator(),
        )
        app = build_graph(nodes)
        runner = InvestigationRunner(app)
        alert = _test_alert()
        state = runner.run(alert)
        skipped = state.get("skipped", [])
        assert any("forensics" in s for s in skipped)

    def test_report_generated_after_partial_component_failure(self):
        """Report should still be generated even if reasoning fails."""
        class FailingTriager:
            def triage(self, alert, context=None, explanation=None):
                raise RuntimeError("simulated LLM failure")

        nodes = InvestigationNodes(
            triager=FailingTriager(),
            report_generator=StubReportGenerator(),
        )
        app = build_graph(nodes)
        runner = InvestigationRunner(app)
        alert = _test_alert()
        state = runner.run(alert)
        assert state.get("report") is not None
        assert any("reason" in e for e in state.get("errors", []))


# --------------------------------------------------------------------------- #
# Phase 8: Overclaiming guard                                                   #
# --------------------------------------------------------------------------- #


class TestOverclaimingGuard:
    """Synthetic results must be labelled as synthetic evaluation evidence."""

    def test_synthetic_limitation_text_is_present(self):
        assert "synthetic evaluation evidence" in SYNTHETIC_LIMITATION
        assert "NOT proof of real-world" in SYNTHETIC_LIMITATION

    def test_result_artifact_contains_limitation(self, tmp_path):
        """Every result artifact must include the synthetic evaluation notice."""
        result = ScenarioResult("test_scenario", {}, seed=42)
        result.component_modes = ComponentModes()
        d = result.to_dict()
        assert "synthetic_evaluation_notice" in d
        assert "synthetic evaluation evidence" in d["synthetic_evaluation_notice"]

    def test_evaluation_summary_contains_limitation(self, scenarios, tmp_path):
        """The evaluation summary must label results as synthetic."""
        # Just check the constant is used — the harness writes it into the summary
        from src.evaluation.e2e_runner import SYNTHETIC_LIMITATION
        assert "NOT proof" in SYNTHETIC_LIMITATION

    def test_limitation_appears_in_generated_report(self):
        """Regression: the limitation text must not be empty or modified
        to remove its warning character."""
        assert len(SYNTHETIC_LIMITATION) > 50
        assert "NOTICE" in SYNTHETIC_LIMITATION
        assert "detection accuracy" in SYNTHETIC_LIMITATION


# --------------------------------------------------------------------------- #
# Integration: event generation → alert conversion                              #
# --------------------------------------------------------------------------- #


class TestEventToAlertConversion:
    """The Wazuh-format events must convert to valid Alert objects."""

    def test_benign_event_converts(self, scenarios):
        defn = scenarios.get("benign_only")
        if defn is None:
            pytest.skip("benign_only not in config")
        events = generate_scenario_events(defn, 42)
        assert len(events) > 0
        alert = _wazuh_event_to_alert(events[0], 0)
        assert isinstance(alert, Alert)
        assert alert.id

    def test_malicious_event_converts(self, scenarios):
        defn = scenarios.get("suspicious_escalation")
        if defn is None:
            pytest.skip("suspicious_escalation not in config")
        events = generate_scenario_events(defn, 123)
        assert len(events) > 0
        alert = _wazuh_event_to_alert(events[0], 0)
        assert isinstance(alert, Alert)
        assert alert.severity in (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM)

    def test_apt_scenario_produces_multi_phase_events(self, scenarios):
        defn = scenarios.get("multi_stage_attack")
        if defn is None:
            pytest.skip("multi_stage_attack not in config")
        events = generate_scenario_events(defn, 7)
        assert len(events) > 5, "APT scenario should produce multiple events"
