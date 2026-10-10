"""Tests for the four investigation roles.

``test_all_four_agents_complete_on_a_test_alert`` is the acceptance test: one
alert through Detection, Analysis, Forensics and Reporting, asserting each
produced its declared output type.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone

import pytest

from src.forensics.report import ReportGenerator
from src.models.alert import Alert, Severity
from src.models.disk_forensics import DiskForensicResult
from src.models.forensic_report import ForensicReport
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.models.triage_result import TriageResult, TriageVerdict
from src.orchestration.agents import (
    AgentError,
    AnalysisAgent,
    DetectionAgent,
    ForensicsAgent,
    InvestigationCrew,
    LLMVerdict,
    ReportingAgent,
    log_notifier,
)

UTC = timezone.utc


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="alert-001",
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.CRITICAL,
        rule_id="5710",
        rule_description="SSH brute force: multiple failed logins",
        agent_name="web-01",
        mitre_tactics=["TA0001"],
    )


def classification() -> ThreatClassification:
    return ThreatClassification(
        id="tc-1",
        alert_id="alert-001",
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1",
        predicted_class="bruteforce",
        confidence=0.91,
    )


def verdict(v: TriageVerdict = TriageVerdict.ESCALATE, confidence: float = 0.93) -> TriageResult:
    return TriageResult(
        alert_id="alert-001",
        verdict=v,
        confidence=confidence,
        reasoning_steps=["failed logins then success"],
        recommended_actions=["isolate host"],
        extracted_iocs=[],
    )


class StubDetector:
    def __init__(self, result=None):
        self.result, self.calls, self.explain_flags = result or classification(), 0, []

    def predict_from_alerts(self, alerts, explain: bool = False, top_n: int = 5):
        self.calls += 1
        self.explain_flags.append(explain)
        return self.result


class StubTriager:
    def __init__(self, result=None, fail=False):
        self.result, self.fail, self.contexts = result or verdict(), fail, []

    def triage(self, alert, context=None, explanation=None):
        self.contexts.append(context)
        if self.fail:
            raise RuntimeError("ollama unreachable")
        return self.result


class StubDisk:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, 0

    def analyze(self, path):
        self.calls += 1
        if self.fail:
            raise RuntimeError("unreadable image")
        return DiskForensicResult(image_path=str(path), deleted_files=[{"path": "/tmp/x", "mtime": 1710406800}])


class StubMemory:
    def __init__(self, fail=False):
        self.fail, self.plugins = fail, []

    def run_plugin(self, image, plugin):
        self.plugins.append(plugin)
        if self.fail:
            raise RuntimeError("volatility failed")
        return [{"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": "2024-03-14T09:20:00+00:00"}] if plugin == "pslist" else []


# --------------------------------------------------------------------------- #
# AC1: DetectionAgent                                                           #
# --------------------------------------------------------------------------- #


def test_detection_agent_returns_a_threat_classification(alert):
    agent = DetectionAgent(detector=StubDetector())
    result = agent.run(alert)

    assert isinstance(result, ThreatClassification)
    assert result.predicted_class == "bruteforce"


def test_detection_agent_without_a_detector_is_unavailable_not_broken(alert):
    """A fresh checkout has no trained weights; the investigation must still run."""
    agent = DetectionAgent()
    assert agent.available is False
    assert agent.run(alert) is None


def test_a_failing_explainer_still_yields_the_classification(alert):
    class BadExplainer:
        def explain(self, c):
            raise RuntimeError("shap exploded")

    agent = DetectionAgent(detector=StubDetector(), explainer=BadExplainer())
    assert isinstance(agent.run(alert), ThreatClassification)


# --------------------------------------------------------------------------- #
# AC2: AnalysisAgent                                                            #
# --------------------------------------------------------------------------- #


def test_analysis_agent_returns_the_llm_verdict(alert):
    agent = AnalysisAgent(triager=StubTriager())
    result = agent.run(alert)

    assert isinstance(result, LLMVerdict)
    assert result.verdict is TriageVerdict.ESCALATE
    assert result.reasoning_steps, "a verdict without reasoning is not auditable"


def test_llm_verdict_is_bound_to_the_existing_triage_model():
    """The ACs say 'LLMVerdict'; this codebase already models that as
    TriageResult, so the name is an alias rather than a second model."""
    assert LLMVerdict is TriageResult


def test_analysis_agent_passes_correlation_context_when_available(alert):
    class Window:
        def build(self, a):
            return "context-for-" + a.id

    triager = StubTriager()
    AnalysisAgent(triager=triager, context_window=Window()).run(alert)
    assert triager.contexts == ["context-for-alert-001"]


def test_a_failed_llm_raises_rather_than_returning_a_silent_none(alert):
    """'The model said benign' and 'the model never answered' route
    differently, so they must not both look like None."""
    agent = AnalysisAgent(triager=StubTriager(fail=True))
    with pytest.raises(AgentError, match="triage failed"):
        agent.run(alert)


def test_analysis_agent_without_a_triager_returns_none(alert):
    assert AnalysisAgent().run(alert) is None


# --------------------------------------------------------------------------- #
# AC3: ForensicsAgent                                                           #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "v,confidence,expected",
    [
        (TriageVerdict.BENIGN, 0.95, False),
        (TriageVerdict.BENIGN, 0.50, True),
        (TriageVerdict.ESCALATE, 0.99, True),
        (TriageVerdict.MONITOR, 0.99, True),
        (TriageVerdict.INSUFFICIENT_DATA, 0.99, True),
    ],
)
def test_forensics_agent_triggers_on_everything_but_confident_benign(v, confidence, expected):
    assert ForensicsAgent().should_investigate(verdict(v, confidence)) is expected


def test_a_missing_verdict_still_triggers_forensics():
    """Absence of an opinion is not an opinion that the alert is harmless."""
    assert ForensicsAgent().should_investigate(None) is True


def test_forensics_agent_shares_its_rule_with_the_graph_edge():
    """The crew and the graph must never disagree about 'confidently benign'."""
    from src.orchestration.graph import BENIGN_SKIP_CONFIDENCE, route_after_reason

    borderline = verdict(TriageVerdict.BENIGN, BENIGN_SKIP_CONFIDENCE)
    agent_says = ForensicsAgent().should_investigate(borderline)
    graph_says = route_after_reason({"triage": borderline.model_dump(mode="json")}) == "forensics"
    assert agent_says == graph_says


def test_forensics_agent_gathers_memory_and_disk_evidence():
    agent = ForensicsAgent(forensics_client=StubMemory(), disk_client=StubDisk())
    evidence, problems = agent.run("/mem.raw", "/disk.E01")

    assert problems == []
    assert evidence["volatility_plugins_run"] == ["pslist", "netscan", "malfind", "modscan"]
    assert evidence["disk"]["image_path"] == "/disk.E01"


def test_one_unusable_image_does_not_cost_the_other():
    agent = ForensicsAgent(forensics_client=StubMemory(fail=True), disk_client=StubDisk())
    evidence, problems = agent.run("/bad.raw", "/good.E01")

    assert "disk" in evidence and "volatility" not in evidence
    assert any("memory" in p for p in problems)


def test_forensics_agent_with_no_images_gathers_nothing():
    evidence, problems = ForensicsAgent(disk_client=StubDisk()).run(None, None)
    assert evidence == {} and problems == []


# --------------------------------------------------------------------------- #
# AC4: ReportingAgent                                                           #
# --------------------------------------------------------------------------- #


def test_reporting_agent_assembles_a_forensic_report(alert):
    agent = ReportingAgent(report_generator=ReportGenerator())
    report = agent.run(alert, {})

    assert isinstance(report, ForensicReport)
    assert report.alert_id == "alert-001"


def test_reporting_agent_notifies_the_analyst(alert):
    seen = []
    agent = ReportingAgent(report_generator=ReportGenerator(), notifier=seen.append)
    report = agent.run(alert, {})

    assert len(seen) == 1 and seen[0].report_id == report.report_id


def test_a_failed_notification_does_not_discard_a_finished_report(alert):
    def broken(report):
        raise RuntimeError("smtp down")

    agent = ReportingAgent(report_generator=ReportGenerator(), notifier=broken)
    assert isinstance(agent.run(alert, {}), ForensicReport)


def test_notification_can_be_suppressed(alert):
    seen = []
    agent = ReportingAgent(report_generator=ReportGenerator(), notifier=seen.append)
    agent.run(alert, {}, notify=False)
    assert seen == []


def test_default_notifier_only_logs(alert, caplog):
    """The default must not try to reach the outside world, in a system whose
    premise is that nothing leaves the network."""
    import logging

    report = ReportGenerator().generate(alert, [], llm_summary=None)
    with caplog.at_level(logging.INFO, logger="src.orchestration.agents"):
        log_notifier(report)
    assert any(report.report_id in record.getMessage() for record in caplog.records)


def test_reporting_agent_merges_forensic_evidence_into_the_timeline(alert):
    evidence = {
        "volatility": {"pslist": [{"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": "2024-03-14T09:20:00+00:00"}]},
        # DiskForensicResult is a dataclass, not a pydantic model.
        "disk": asdict(DiskForensicResult(image_path="/d.E01", deleted_files=[{"path": "/tmp/x", "mtime": 1710406800}])),
    }
    report = ReportingAgent(report_generator=ReportGenerator()).run(alert, evidence)

    descriptions = " ".join(event.description for event in report.timeline)
    assert "evil.exe" in descriptions and "/tmp/x" in descriptions


# --------------------------------------------------------------------------- #
# AC5: all four agents complete on a test alert                                 #
# --------------------------------------------------------------------------- #


def test_all_four_agents_complete_on_a_test_alert(alert):
    notified = []
    crew = InvestigationCrew(
        detection=DetectionAgent(detector=StubDetector()),
        analysis=AnalysisAgent(triager=StubTriager()),
        forensics=ForensicsAgent(forensics_client=StubMemory(), disk_client=StubDisk()),
        reporting=ReportingAgent(report_generator=ReportGenerator(), notifier=notified.append),
    )

    outcome = crew.investigate(alert, memory_image_path="/mem.raw", disk_image_path="/disk.E01")

    # Each role produced the output type its acceptance criterion names.
    assert isinstance(outcome["classification"], ThreatClassification)
    assert isinstance(outcome["verdict"], LLMVerdict)
    assert set(outcome["evidence"]) >= {"volatility", "disk"}
    assert isinstance(outcome["report"], ForensicReport)

    assert outcome["forensics_skipped"] is False
    assert outcome["problems"] == []
    assert len(notified) == 1, "the analyst was not notified"

    report = outcome["report"]
    assert report.alert_id == alert.id
    assert report.timeline and report.recommendations
    assert 0.0 <= report.confidence_score <= 1.0


def test_crew_skips_forensics_for_a_confident_benign_verdict(alert):
    disk = StubDisk()
    crew = InvestigationCrew(
        analysis=AnalysisAgent(triager=StubTriager(verdict(TriageVerdict.BENIGN, 0.97))),
        forensics=ForensicsAgent(disk_client=disk),
        reporting=ReportingAgent(report_generator=ReportGenerator()),
    )
    outcome = crew.investigate(alert, disk_image_path="/disk.E01")

    assert outcome["forensics_skipped"] is True
    assert disk.calls == 0
    assert isinstance(outcome["report"], ForensicReport), "a skipped investigation still gets a report"


def test_crew_still_reports_when_reasoning_fails(alert):
    disk = StubDisk()
    crew = InvestigationCrew(
        analysis=AnalysisAgent(triager=StubTriager(fail=True)),
        forensics=ForensicsAgent(disk_client=disk),
        reporting=ReportingAgent(report_generator=ReportGenerator()),
    )
    outcome = crew.investigate(alert, disk_image_path="/disk.E01")

    assert outcome["verdict"] is None
    assert any("triage failed" in p for p in outcome["problems"])
    assert disk.calls == 1, "a failed verdict must not cheap-path past forensics"
    assert isinstance(outcome["report"], ForensicReport)


def test_a_bare_crew_runs_without_any_collaborators(alert):
    """Every role unconfigured: the crew degrades instead of crashing."""
    outcome = InvestigationCrew().investigate(alert)

    assert outcome["classification"] is None
    assert outcome["verdict"] is None
    assert outcome["report"] is None
    assert outcome["forensics_skipped"] is False  # no verdict still means investigate


def test_crew_exposes_its_four_roles_in_order():
    crew = InvestigationCrew()
    assert [agent.name for agent in crew.agents] == ["detection", "analysis", "forensics", "reporting"]


class TestReasonNodeDegradesOnLLMFailure:
    """A slow or unreachable LLM must not fail the investigation.

    scripts/run_e2e_demo.py previously capped the LLM at 10s while a measured
    triage call against phi4-mini takes ~107s, so the reason node could only
    ever time out and the run ended with a recorded error and a traceback.
    Transient LLM failures now degrade to a clean skip, while real defects
    still surface as errors.
    """

    def _nodes(self, run_side_effect):
        from unittest.mock import MagicMock

        from src.orchestration.nodes import InvestigationNodes

        analysis_agent = MagicMock()
        analysis_agent.available = True
        analysis_agent.run.side_effect = run_side_effect

        nodes = InvestigationNodes.__new__(InvestigationNodes)
        nodes.analysis_agent = analysis_agent
        nodes.hallucination_guard = None
        return nodes

    def _state(self):
        sample = Alert(
            id="alert-001",
            ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
            severity=Severity.CRITICAL,
            rule_id="5710",
            rule_description="SSH brute force: multiple failed logins",
            agent_name="web-01",
        )
        return {"alert": sample.model_dump(mode="json")}

    def _agent_error(self, cause):
        from src.orchestration.agents import AgentError

        error = AgentError("triage failed for alert alert-001")
        error.__cause__ = cause
        return error

    def test_llm_timeout_is_recorded_as_skipped_not_an_error(self) -> None:
        from src.reasoning.llm_client import LLMClientError

        nodes = self._nodes(self._agent_error(LLMClientError("read timed out")))
        result = nodes.reason(self._state())

        assert "errors" not in result, "a slow LLM should not be recorded as a failure"
        assert any("triage unavailable" in entry for entry in result["skipped"])
        assert result["timings"][0]["status"] == "skipped"

    def test_connection_failure_is_also_skipped(self) -> None:
        from src.reasoning.llm_client import LLMClientError

        nodes = self._nodes(self._agent_error(LLMClientError("connection refused")))
        result = nodes.reason(self._state())

        assert result["timings"][0]["status"] == "skipped"
        assert "errors" not in result

    def test_non_llm_failures_still_surface_as_errors(self) -> None:
        """Graceful degradation must not swallow genuine defects."""
        nodes = self._nodes(
            self._agent_error(ValueError("verdict 'banana' is not a valid Verdict"))
        )
        result = nodes.reason(self._state())

        assert "skipped" not in result
        assert result["timings"][0]["status"] == "error"
        assert any("AgentError" in entry for entry in result["errors"])
