"""Tests for the LangGraph investigation state machine.

Collaborators are stubbed rather than mocked wholesale, so the graph is
exercised end to end: real node wrappers, real conditional routing and a real
SQLite checkpointer written to a temporary file.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest

# All tests in this file run the compiled LangGraph state machine.  langgraph
# is a required runtime dependency (requirements.txt) but may be absent in
# stripped environments.  importorskip gives a clean SKIP with a reason instead
# of a collection-killing ImportError that prevents the rest of the suite from
# running.
pytest.importorskip("langgraph", reason="langgraph not installed (pip install langgraph langgraph-checkpoint-sqlite)")

from src.models.alert import Alert, Severity
from src.models.triage_result import TriageResult, TriageVerdict
from src.orchestration import (
    BENIGN_SKIP_CONFIDENCE,
    NODE_SEQUENCE,
    InvestigationNodes,
    InvestigationRunner,
    build_graph,
    route_after_reason,
    slowest_node,
    timing_summary,
    total_duration_ms,
)
from src.orchestration.state import InvestigationState

UTC = timezone.utc


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="alert-001",
        ts=datetime(2024, 3, 14, 9, 0, tzinfo=UTC),
        severity=Severity.CRITICAL,
        rule_id="5710",
        rule_description="SSH brute force",
        agent_name="web-01",
        mitre_tactics=["TA0001"],
    )


def triage(verdict: TriageVerdict, confidence: float) -> TriageResult:
    return TriageResult(
        alert_id="alert-001",
        verdict=verdict,
        confidence=confidence,
        reasoning_steps=["step"],
        recommended_actions=["act"],
        extracted_iocs=[],
    )


def test_runner_notifies_after_an_investigation_completes(alert):
    completed = []

    class StubApp:
        def invoke(self, state, config):
            return {**state, "triage_decision": {"verdict": "suspicious"}}

    runner = InvestigationRunner(StubApp(), on_complete=completed.append)

    result = runner.run(alert, investigation_id="INV-COMPLETE")

    assert result["triage_decision"]["verdict"] == "suspicious"
    assert completed == [result]


class StubTriager:
    def __init__(self, result=None, fail: bool = False):
        self.result, self.fail, self.calls = result, fail, 0

    def triage(self, alert, context=None, explanation=None):
        self.last_explanation = explanation
        self.calls += 1
        if self.fail:
            raise RuntimeError("ollama unreachable")
        return self.result or triage(TriageVerdict.ESCALATE, 0.9)




class StubHallucinationGuard:
    def __init__(self, result=None):
        self.result = result
        self.calls = 0

    def check(self, alert, triage_result, ml_classification, triage_prompt, triage_response, input_text=None, **kwargs):
        self.calls += 1
        return self.result

class StubExplainer:
    def __init__(self, result=None):
        self.result = result or {"explanation": "Mock explanation narrative", "feature_attributions": [{"feature_name": "mock_feature", "attribution": 0.99}]}
        self.calls = 0

    def explain(self, classification):
        self.calls += 1
        return self.result

class StubDetector:
    """Mirrors LSTMDetector.predict_from_alerts(alerts, explain=..., top_n=...)."""

    def __init__(self):
        self.calls, self.explain_flags = 0, []

    def predict_from_alerts(self, alerts, explain: bool = False, top_n: int = 5):
        self.calls += 1
        self.explain_flags.append(explain)
        res = {
            "id": "tc-mock",
            "alert_id": "test-alert",
            "model_family": "lstm_nslkdd",
            "model_version": "mock-v1",
            "predicted_class": "malicious",
            "confidence": 0.91
        }
        if explain:
            res["explanation"] = "Mock explanation narrative"
            res["feature_attributions"] = [{"feature_name": "mock_feature", "attribution": 0.99}]
        return res


class StubDiskClient:
    def __init__(self, fail: bool = False):
        self.fail, self.calls = fail, 0

    def analyze(self, path):
        self.calls += 1
        if self.fail:
            raise RuntimeError("image unreadable")
        from src.models.disk_forensics import DiskForensicResult

        return DiskForensicResult(
            image_path=str(path),
            deleted_files=[{"path": "/tmp/x.bin", "mtime": 1710406800}],
        )


class StubForensicsClient:
    def __init__(self, fail: bool = False):
        self.fail, self.plugins = fail, []

    def run_plugin(self, image, plugin):
        self.plugins.append(plugin)
        if self.fail:
            raise RuntimeError("volatility failed")
        if plugin == "pslist":
            return [{"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": "2024-03-14T09:20:00+00:00"}]
        return []


class StubStore:
    def __init__(self):
        self.saved = []

    def save_all(self, alerts):
        self.saved.extend(alerts)
        return len(alerts)


def make_runner(tmp_path=None, **kwargs) -> tuple[InvestigationRunner, InvestigationNodes]:
    from src.forensics.report import ReportGenerator

    kwargs.setdefault("report_generator", ReportGenerator())
    nodes = InvestigationNodes(**kwargs)
    app = build_graph(nodes)
    return InvestigationRunner(app), nodes


# --------------------------------------------------------------------------- #
# AC1: the six nodes, in order                                                  #
# --------------------------------------------------------------------------- #


def test_graph_runs_all_seven_nodes_in_the_declared_order(alert):
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    assert [timing["node"] for timing in state["timings"]] == list(NODE_SEQUENCE)


def test_node_sequence_matches_the_acceptance_criteria():
    assert NODE_SEQUENCE == (
        "ingest", "enrich", "detect", "explain", "reason", "forensics", "respond", "report",
    )


# --------------------------------------------------------------------------- #
# AC2: state carries the alert and every intermediate output                    #
# --------------------------------------------------------------------------- #


def test_state_carries_the_alert_and_each_intermediate_output(alert):
    store = StubStore()
    runner, _ = make_runner(
        alert_store=store, detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient()
    )
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    assert state["alert"]["id"] == "alert-001"
    assert state["classification"]["predicted_class"] == "malicious"
    assert state["triage"]["verdict"] == "escalate"
    assert state["forensics"]["disk"]["image_path"] == "/evidence/lab.E01"
    assert state["report"]["alert_id"] == "alert-001"
    assert store.saved[0].id == "alert-001"  # ingest persisted it


def test_state_is_json_serialisable_so_checkpoints_survive_a_code_change(alert):
    """Nothing in the state may be a live model instance -- LangGraph warns
    that deserialising unregistered types will be blocked in future."""
    import json

    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    json.dumps(state)  # raises if any value is not plain data


def test_a_layer_with_no_collaborator_is_skipped_not_failed(alert):
    runner, _ = make_runner(triager=StubTriager())
    state = runner.run(alert)

    reasons = " ".join(state["skipped"])
    assert "detect: no detector configured" in reasons
    assert "explain" in reasons and "forensics" in reasons
    assert state["errors"] == []  # not configured is not a failure


# --------------------------------------------------------------------------- #
# AC3: conditional edge around forensics                                        #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "verdict,confidence,expected",
    [
        (TriageVerdict.BENIGN, 0.95, "report"),
        (TriageVerdict.BENIGN, BENIGN_SKIP_CONFIDENCE, "report"),
        (TriageVerdict.BENIGN, 0.60, "forensics"),
        (TriageVerdict.ESCALATE, 0.99, "forensics"),
        (TriageVerdict.MONITOR, 0.99, "forensics"),
        (TriageVerdict.INSUFFICIENT_DATA, 0.99, "forensics"),
    ],
)
def test_forensics_is_skipped_only_for_confident_benign_verdicts(verdict, confidence, expected):
    state: InvestigationState = {"triage": {"verdict": verdict.value, "confidence": confidence}}
    assert route_after_reason(state) == expected


@pytest.mark.parametrize("triage", [None, {}, {"verdict": "benign"}, {"verdict": "benign", "confidence": None}])
def test_a_missing_verdict_is_never_treated_as_benign(triage):
    """If reasoning did not run or failed, the alert must still be investigated:
    absence of a verdict is not a benign verdict."""
    assert route_after_reason({"triage": triage}) == "forensics"


def test_confident_benign_alert_reaches_report_without_running_forensics(alert):
    disk = StubDiskClient()
    runner, _ = make_runner(triager=StubTriager(triage(TriageVerdict.BENIGN, 0.97)), disk_client=disk)
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    # `respond` is on both branches by design, so the guarantee that every
    # escalation passes the gate comes from the graph's shape rather than from
    # the routing function. It skips itself on a benign verdict.
    assert [t["node"] for t in state["timings"]] == [
        "ingest", "enrich", "detect", "explain", "reason", "respond", "report",
    ]
    assert "forensics" not in state
    assert disk.calls == 0, "forensics ran despite a confident benign verdict"
    assert state["report"]["alert_id"] == "alert-001"


def test_a_failed_reasoning_step_still_routes_into_forensics(alert):
    disk = StubDiskClient()
    runner, _ = make_runner(triager=StubTriager(fail=True), disk_client=disk)
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    assert any("reason:" in error for error in state["errors"])
    assert disk.calls == 1
    assert state["report"] is not None


def test_the_skip_threshold_is_configurable(alert):
    from src.orchestration.graph import build_graph as build

    nodes = InvestigationNodes(triager=StubTriager(triage(TriageVerdict.BENIGN, 0.70)), disk_client=StubDiskClient())
    lenient = InvestigationRunner(build(nodes, benign_skip_confidence=0.5))
    state = lenient.run(alert, disk_image_path="/evidence/lab.E01")

    assert "forensics" not in [t["node"] for t in state["timings"]]


# --------------------------------------------------------------------------- #
# AC4: state persists so investigations survive a restart                       #
# --------------------------------------------------------------------------- #


def test_state_is_checkpointed_to_disk_and_readable_after_a_restart(alert, tmp_path):
    from langgraph.checkpoint.sqlite import SqliteSaver

    database = tmp_path / "investigations.db"
    nodes = InvestigationNodes(
        detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient(),
        report_generator=__import__("src.forensics.report", fromlist=["x"]).ReportGenerator(),
    )

    connection = sqlite3.connect(database, check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(connection)))
    state = runner.run(alert, investigation_id="inv-restart", disk_image_path="/evidence/lab.E01")
    connection.close()

    assert database.exists() and database.stat().st_size > 0

    # A brand-new process: fresh connection, freshly compiled graph.
    reopened = sqlite3.connect(database, check_same_thread=False)
    resumed = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(reopened)))
    recovered = resumed.get_state("inv-restart")
    reopened.close()

    assert recovered.values["alert"]["id"] == "alert-001"
    assert recovered.values["report"]["alert_id"] == state["report"]["alert_id"]
    assert [t["node"] for t in recovered.values["timings"]] == list(NODE_SEQUENCE)


def test_an_interrupted_investigation_resumes_from_where_it_stopped(alert, tmp_path):
    """The point of checkpointing: a crash mid-investigation must not mean
    re-running the nodes that already completed."""
    from langgraph.checkpoint.sqlite import SqliteSaver

    database = tmp_path / "interrupted.db"
    detector = StubDetector()
    nodes = InvestigationNodes(
        detector=detector, triager=StubTriager(), disk_client=StubDiskClient(),
        report_generator=__import__("src.forensics.report", fromlist=["x"]).ReportGenerator(),
    )

    connection = sqlite3.connect(database, check_same_thread=False)
    # Stop before reasoning, as though the process died after detection.
    # LangGraph only honours interrupt_before at compile time.
    app = build_graph(nodes, checkpointer=SqliteSaver(connection), interrupt_before=["reason"])
    config = {"configurable": {"thread_id": "inv-crash"}}
    app.invoke(
        InvestigationRunner.initial_state(alert, investigation_id="inv-crash", disk_image_path="/e.E01"),
        config,
    )
    interrupted = app.get_state(config)
    connection.close()

    assert interrupted.next == ("reason",), f"expected to halt before reason, got {interrupted.next}"
    assert "report" not in interrupted.values
    detection_calls_before = detector.calls

    reopened = sqlite3.connect(database, check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(reopened)))
    assert runner.pending_nodes("inv-crash") == ("reason",)
    final = runner.resume("inv-crash")
    reopened.close()

    assert final["report"] is not None
    assert detector.calls == detection_calls_before, "detect re-ran instead of resuming from the checkpoint"


def test_sqlite_checkpointer_helper_closes_its_connection(tmp_path):
    from src.orchestration import sqlite_checkpointer

    database = tmp_path / "ctx.db"
    with sqlite_checkpointer(database) as saver:
        assert saver is not None
    # The file is released; reopening and writing must not raise "database is locked".
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE probe (id INTEGER)")
    connection.close()


# --------------------------------------------------------------------------- #
# AC5: per-node latency for bottleneck analysis                                 #
# --------------------------------------------------------------------------- #


def test_every_node_transition_records_latency_and_status(alert):
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    for timing in state["timings"]:
        assert timing["node"] in NODE_SEQUENCE
        assert timing["status"] in {"ok", "error", "skipped"}
        assert timing["duration_ms"] >= 0.0
        datetime.fromisoformat(timing["started_at"])  # raises if not ISO-8601


def test_timings_distinguish_ok_from_skipped_from_error(alert):
    runner, _ = make_runner(triager=StubTriager(fail=True))
    state = runner.run(alert)
    by_node = {t["node"]: t["status"] for t in state["timings"]}

    assert by_node["ingest"] == "ok"
    assert by_node["detect"] == "skipped"
    assert by_node["reason"] == "error"


def test_bottleneck_helpers_summarise_the_run(alert):
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")

    assert total_duration_ms(state) == pytest.approx(
        sum(t["duration_ms"] for t in state["timings"]), rel=1e-6
    )
    assert slowest_node(state)["node"] in NODE_SEQUENCE
    assert len(timing_summary(state)) == len(NODE_SEQUENCE)


def test_bottleneck_helpers_tolerate_an_empty_run():
    assert total_duration_ms({}) == 0.0
    assert slowest_node({}) is None
    assert timing_summary({}) == []


# --------------------------------------------------------------------------- #
# Resilience                                                                    #
# --------------------------------------------------------------------------- #


def test_one_unusable_image_does_not_cost_the_other(alert):
    """A broken memory image must not lose the disk evidence beside it."""
    runner, _ = make_runner(
        triager=StubTriager(), forensics_client=StubForensicsClient(fail=True), disk_client=StubDiskClient()
    )
    state = runner.run(alert, memory_image_path="/bad.raw", disk_image_path="/good.E01")

    assert "disk" in state["forensics"]
    assert "volatility" not in state["forensics"]
    assert any("memory" in error for error in state["errors"])
    assert state["report"] is not None


def test_memory_evidence_flows_through_to_the_report(alert):
    forensics = StubForensicsClient()
    runner, _ = make_runner(triager=StubTriager(), forensics_client=forensics)
    state = runner.run(alert, memory_image_path="/evidence/mem.raw")

    assert forensics.plugins == ["pslist", "netscan", "malfind", "modscan"]
    descriptions = [event["description"] for event in state["report"]["timeline"]]
    assert any("evil.exe" in description for description in descriptions)


def test_reason_node_receives_explanation(alert):
    explainer = StubExplainer()
    triager = StubTriager()
    runner, _ = make_runner(detector=StubDetector(), explainer=explainer, triager=triager, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert triager.last_explanation is not None
    assert triager.last_explanation["narrative"] == "Mock explanation narrative"


def test_reason_node_skips_guard_when_no_ml_classification(alert):
    guard = StubHallucinationGuard()
    runner, _ = make_runner(detector=None, triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 0

def test_reason_node_calls_guard_on_conflict(alert):
    from src.models.conflict import ConflictRecord, ConflictStatus
    from datetime import datetime, timezone
    record = ConflictRecord(
        id="test-conflict",
        alert_id="test",
        status=ConflictStatus.CONFLICT,
        llm_verdict="escalate",
        llm_confidence=0.9,
        llm_says_malicious=True,
        ml_model_family="cnn_cicids2017",
        ml_predicted_class="benign",
        ml_says_malicious=False,
        ml_confidence=0.9,
        detected_at=datetime.now(timezone.utc),
        triage_prompt="p",
        triage_response="r"
    )
    guard = StubHallucinationGuard(result=record)
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 1
    assert "conflict" in state
    assert state["conflict"]["status"] == "conflict"

def test_reason_node_calls_guard_on_agreement(alert):
    from src.models.conflict import ConflictRecord, ConflictStatus
    from datetime import datetime, timezone
    record = ConflictRecord(
        id="test-agreement",
        alert_id="test",
        status=ConflictStatus.AGREEMENT,
        llm_verdict="escalate",
        llm_confidence=0.9,
        llm_says_malicious=True,
        ml_model_family="cnn_cicids2017",
        ml_predicted_class="malicious",
        ml_says_malicious=True,
        ml_confidence=0.9,
        detected_at=datetime.now(timezone.utc),
        triage_prompt="p",
        triage_response="r"
    )
    guard = StubHallucinationGuard(result=record)
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 1
    assert "conflict" in state
    assert state["conflict"]["status"] == "agreement"
