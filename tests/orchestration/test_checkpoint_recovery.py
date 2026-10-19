"""Checkpoint recovery tests (Phase 6).

Extends the existing checkpoint tests to cover the full interrupt/resume
lifecycle:
1. Starting an investigation.
2. Completing one or more stages.
3. Interrupting execution.
4. Resuming from the persisted state.
5. Verifying that completed work is not incorrectly repeated or lost.
6. Confirming that final state and report evidence are consistent.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest

pytest.importorskip(
    "langgraph",
    reason="langgraph not installed (pip install langgraph langgraph-checkpoint-sqlite)",
)

from langgraph.checkpoint.sqlite import SqliteSaver

from src.models.alert import Alert, Severity
from src.models.triage_result import TriageResult, TriageVerdict
from src.orchestration.graph import (
    NODE_SEQUENCE,
    InvestigationRunner,
    build_graph,
    sqlite_checkpointer,
)
from src.orchestration.nodes import InvestigationNodes
from src.orchestration.state import InvestigationState

UTC = timezone.utc


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="ckpt-test-001",
        ts=datetime(2024, 6, 15, 14, 30, tzinfo=UTC),
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="Checkpoint recovery test alert",
        agent_name="ckpt-host-01",
        mitre_tactics=["TA0001"],
    )


class StubTriager:
    """Deterministic triager that counts calls for repeat-detection."""

    def __init__(self, verdict=TriageVerdict.ESCALATE, confidence=0.9):
        self.calls = 0
        self._verdict = verdict
        self._confidence = confidence

    def triage(self, alert, context=None, explanation=None):
        self.calls += 1
        return TriageResult(
            alert_id=alert.id,
            verdict=self._verdict,
            confidence=self._confidence,
            reasoning_steps=["[checkpoint test]"],
            recommended_actions=["review"],
            extracted_iocs=[],
        )


class StubDetector:
    """Counts how many times detection was invoked."""

    def __init__(self):
        self.calls = 0

    def predict_from_alerts(self, alerts, explain=False, top_n=5):
        self.calls += 1
        return {
            "id": "tc-ckpt",
            "alert_id": "ckpt-test",
            "model_family": "lstm_nslkdd",
            "model_version": "ckpt-test",
            "predicted_class": "malicious",
            "confidence": 0.88,
        }


class StubDiskClient:
    def __init__(self):
        self.calls = 0

    def analyze(self, path):
        self.calls += 1
        from src.models.disk_forensics import DiskForensicResult
        return DiskForensicResult(
            image_path=str(path),
            deleted_files=[{"path": "/tmp/suspicious.bin", "mtime": 1718460600}],
        )


def _make_report_generator():
    from src.forensics.report import ReportGenerator
    return ReportGenerator()


# --------------------------------------------------------------------------- #
# Test 1: Start → complete → verify all stages ran                              #
# --------------------------------------------------------------------------- #


def test_full_investigation_completes_and_checkpoints(alert, tmp_path):
    """A full investigation writes every node timing and checkpoints the state."""
    db = tmp_path / "full.db"
    detector = StubDetector()
    triager = StubTriager()
    disk = StubDiskClient()
    nodes = InvestigationNodes(
        detector=detector,
        triager=triager,
        disk_client=disk,
        report_generator=_make_report_generator(),
    )

    conn = sqlite3.connect(str(db), check_same_thread=False)
    app = build_graph(nodes, checkpointer=SqliteSaver(conn))
    runner = InvestigationRunner(app)

    state = runner.run(alert, investigation_id="inv-full-ckpt", disk_image_path="/evidence/test.E01")
    conn.close()

    # All seven nodes ran
    assert [t["node"] for t in state["timings"]] == list(NODE_SEQUENCE)
    assert state.get("report") is not None
    assert detector.calls >= 1
    assert triager.calls >= 1


# --------------------------------------------------------------------------- #
# Test 2: Interrupt after detection, resume from checkpoint                     #
# --------------------------------------------------------------------------- #


def test_interrupt_after_detect_and_resume(alert, tmp_path):
    """Interrupt before reasoning, resume, and verify detect is not re-run."""
    db = tmp_path / "interrupt.db"
    detector = StubDetector()
    triager = StubTriager()
    nodes = InvestigationNodes(
        detector=detector,
        triager=triager,
        disk_client=StubDiskClient(),
        report_generator=_make_report_generator(),
    )

    # Phase A: run until interrupted before 'reason'
    conn = sqlite3.connect(str(db), check_same_thread=False)
    app_interrupted = build_graph(
        nodes, checkpointer=SqliteSaver(conn), interrupt_before=["reason"]
    )
    config = {"configurable": {"thread_id": "inv-interrupt"}}
    app_interrupted.invoke(
        InvestigationRunner.initial_state(
            alert, investigation_id="inv-interrupt", disk_image_path="/e.E01"
        ),
        config,
    )
    interrupted = app_interrupted.get_state(config)
    conn.close()

    # Verify we stopped at the right place
    assert interrupted.next == ("reason",), f"Expected halt before reason, got {interrupted.next}"
    assert "report" not in interrupted.values
    detection_calls_before = detector.calls

    # Phase B: resume from checkpoint
    conn2 = sqlite3.connect(str(db), check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn2)))

    # Verify pending nodes
    assert runner.pending_nodes("inv-interrupt") == ("reason",)

    final = runner.resume("inv-interrupt")
    conn2.close()

    # Detection must NOT have re-run
    assert detector.calls == detection_calls_before, (
        f"Detection re-ran ({detector.calls} vs {detection_calls_before}) instead of resuming"
    )
    # But the remaining nodes should have completed
    assert final.get("report") is not None
    assert final.get("triage") is not None


# --------------------------------------------------------------------------- #
# Test 3: Interrupt after ingestion (early), resume                             #
# --------------------------------------------------------------------------- #


def test_interrupt_after_ingest_resume_completes(alert, tmp_path):
    """Interrupt very early (after ingest), resume completes the full pipeline."""
    db = tmp_path / "early_interrupt.db"
    nodes = InvestigationNodes(
        triager=StubTriager(),
        report_generator=_make_report_generator(),
    )

    conn = sqlite3.connect(str(db), check_same_thread=False)
    app = build_graph(nodes, checkpointer=SqliteSaver(conn), interrupt_before=["enrich"])
    config = {"configurable": {"thread_id": "inv-early"}}
    app.invoke(
        InvestigationRunner.initial_state(alert, investigation_id="inv-early"),
        config,
    )
    interrupted = app.get_state(config)
    conn.close()

    assert interrupted.next == ("enrich",)

    conn2 = sqlite3.connect(str(db), check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn2)))
    final = runner.resume("inv-early")
    conn2.close()

    assert final.get("report") is not None


# --------------------------------------------------------------------------- #
# Test 4: Interrupt after forensics, resume produces the report                 #
# --------------------------------------------------------------------------- #


def test_interrupt_before_report_resume_generates_report(alert, tmp_path):
    """Interrupt before the report node; resume must produce a report
    consistent with the forensic evidence already gathered."""
    db = tmp_path / "pre_report.db"
    disk = StubDiskClient()
    nodes = InvestigationNodes(
        triager=StubTriager(),
        disk_client=disk,
        report_generator=_make_report_generator(),
    )

    conn = sqlite3.connect(str(db), check_same_thread=False)
    app = build_graph(nodes, checkpointer=SqliteSaver(conn), interrupt_before=["report"])
    config = {"configurable": {"thread_id": "inv-pre-report"}}
    app.invoke(
        InvestigationRunner.initial_state(
            alert, investigation_id="inv-pre-report", disk_image_path="/evidence/disk.E01"
        ),
        config,
    )
    interrupted = app.get_state(config)
    conn.close()

    assert interrupted.next == ("report",)
    assert "disk" in interrupted.values.get("forensics", {})
    disk_calls_before = disk.calls

    conn2 = sqlite3.connect(str(db), check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn2)))
    final = runner.resume("inv-pre-report")
    conn2.close()

    assert final.get("report") is not None
    assert final["report"]["alert_id"] == "ckpt-test-001"
    # Disk analysis should not re-run
    assert disk.calls == disk_calls_before


# --------------------------------------------------------------------------- #
# Test 5: Recovered state is consistent with original run                       #
# --------------------------------------------------------------------------- #


def test_checkpoint_state_matches_original_run(alert, tmp_path):
    """The checkpointed state read back must match what the run produced."""
    db = tmp_path / "consistency.db"
    nodes = InvestigationNodes(
        detector=StubDetector(),
        triager=StubTriager(),
        disk_client=StubDiskClient(),
        report_generator=_make_report_generator(),
    )

    conn = sqlite3.connect(str(db), check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn)))
    original = runner.run(alert, investigation_id="inv-consistent", disk_image_path="/e.E01")
    conn.close()

    conn2 = sqlite3.connect(str(db), check_same_thread=False)
    reader = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn2)))
    recovered = reader.get_state("inv-consistent")
    conn2.close()

    assert recovered.values["alert"]["id"] == original["alert"]["id"]
    assert recovered.values["report"]["alert_id"] == original["report"]["alert_id"]
    assert [t["node"] for t in recovered.values["timings"]] == [t["node"] for t in original["timings"]]


# --------------------------------------------------------------------------- #
# Test 6: Multiple interrupts at different stages                               #
# --------------------------------------------------------------------------- #


def test_multiple_interrupts_converge_to_correct_final_state(alert, tmp_path):
    """Interrupt at 'explain', resume, interrupt at 'forensics', resume again.
    The final state should be identical to a single uninterrupted run."""
    db = tmp_path / "multi_interrupt.db"
    detector = StubDetector()
    triager = StubTriager()
    nodes = InvestigationNodes(
        detector=detector,
        triager=triager,
        disk_client=StubDiskClient(),
        report_generator=_make_report_generator(),
    )

    # Interrupt 1: before 'explain'
    conn = sqlite3.connect(str(db), check_same_thread=False)
    app = build_graph(nodes, checkpointer=SqliteSaver(conn), interrupt_before=["explain"])
    config = {"configurable": {"thread_id": "inv-multi"}}
    app.invoke(
        InvestigationRunner.initial_state(
            alert, investigation_id="inv-multi", disk_image_path="/e.E01"
        ),
        config,
    )
    s1 = app.get_state(config)
    assert s1.next == ("explain",)
    conn.close()

    # Resume but interrupt before 'forensics'
    conn2 = sqlite3.connect(str(db), check_same_thread=False)
    app2 = build_graph(nodes, checkpointer=SqliteSaver(conn2), interrupt_before=["forensics"])
    app2.invoke(None, config)
    s2 = app2.get_state(config)
    assert s2.next == ("forensics",)
    assert s2.values.get("triage") is not None  # reasoning ran
    conn2.close()

    # Final resume
    conn3 = sqlite3.connect(str(db), check_same_thread=False)
    runner = InvestigationRunner(build_graph(nodes, checkpointer=SqliteSaver(conn3)))
    final = runner.resume("inv-multi")
    conn3.close()

    assert final.get("report") is not None
    # All seven nodes should appear in timings
    assert len(final.get("timings", [])) == len(NODE_SEQUENCE)
