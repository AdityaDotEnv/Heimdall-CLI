"""The baseline-vs-Heimdall comparison harness (issue #119, TG#4).

The harness exists to produce numbers someone will quote, so these tests are
mostly about the numbers being *derivable*: that every latency in the report can
be recomputed from the audit log by hand, that the log it was read from
verifies, and that a missing measurement is reported as missing rather than as
zero.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from src.baseline.rules import BaselineConfig
from src.evaluation.comparison import (
    AnalystModel,
    EntityCorrelator,
    ReplayTriageOracle,
    Stream,
    StreamEvent,
    StubTriageOracle,
    TriageOpinion,
    aggregate_over_seeds,
    compare_arms,
    run_baseline_arm,
    run_heimdall_arm,
    score_arm,
    summarise,
)
from src.models.alert import Alert, Severity
from src.models.approval import AuditEvent
from src.response.audit import AuditLog

START = datetime(2026, 1, 5, 10, 0, tzinfo=timezone.utc)


def audit(tmp_path, name: str) -> AuditLog:
    return AuditLog(f"sqlite:///{tmp_path / name}")


def event(
    index: int,
    *,
    malicious: bool,
    level: int = 12,
    host: str = "wk-01",
    ip: str = "198.51.100.77",
    user: str = "alice",
    scenario: str = "apt-intrusion",
    offset: int = 10,
    tactics: tuple[str, ...] = ("Lateral Movement",),
) -> StreamEvent:
    return StreamEvent(
        alert=Alert(
            id=f"a{index}",
            ts=START + timedelta(seconds=index * offset),
            severity=Severity.HIGH if level >= 10 else Severity.LOW,
            severity_raw=level,
            rule_id="5503",
            rule_description="synthetic",
            agent_id="001",
            agent_name=host,
            source_ip=ip,
            user=user,
            mitre_tactics=list(tactics),
            mitre_techniques=["T1021"],
        ),
        malicious=malicious,
        scenario=scenario if malicious else "benign",
        stage="lateral-movement",
    )


@pytest.fixture
def analyst() -> AnalystModel:
    return AnalystModel(
        analyst_response_seconds=300.0,
        baseline_triage_seconds_per_alert=240.0,
        heimdall_triage_seconds=20.0,
        execution_seconds=5.0,
        rollback_seconds=30.0,
        baseline_analysts=1,
    )


@pytest.fixture
def stream() -> Stream:
    return Stream(name="test", seed=1, events=[event(i, malicious=True) for i in range(4)])


# ── Stream labelling ────────────────────────────────────────────────────────


def test_stream_orders_events_by_timestamp():
    out_of_order = [event(2, malicious=True), event(0, malicious=True), event(1, malicious=True)]
    assert [e.alert.id for e in Stream(name="t", seed=1, events=out_of_order).events] == [
        "a0", "a1", "a2"
    ]


def test_ground_truth_incidents_group_by_scenario():
    events = [
        event(0, malicious=True, scenario="apt-intrusion"),
        event(1, malicious=True, scenario="ransomware"),
        event(2, malicious=False),
    ]
    incidents = Stream(name="t", seed=1, events=events).ground_truth_incidents()
    assert set(incidents) == {"apt-intrusion", "ransomware"}
    assert incidents["apt-intrusion"]["first_event"] == events[0].alert.ts


def test_benign_only_stream_has_no_incident_to_detect():
    stream = Stream(name="t", seed=1, events=[event(i, malicious=False) for i in range(3)])
    assert stream.ground_truth_incidents() == {}


# ── Correlation ─────────────────────────────────────────────────────────────


def test_correlator_groups_alerts_sharing_an_entity():
    correlator = EntityCorrelator(window_seconds=3600)
    incidents = {correlator.add(event(i, malicious=True).alert).id for i in range(4)}
    assert len(incidents) == 1


def test_correlator_splits_unrelated_entities():
    correlator = EntityCorrelator(window_seconds=3600)
    first = correlator.add(event(0, malicious=True, host="wk-01", ip="198.51.100.1", user="alice").alert)
    second = correlator.add(event(1, malicious=True, host="srv-9", ip="198.51.100.2", user="bob").alert)
    assert first.id != second.id


def test_correlator_splits_outside_the_window():
    correlator = EntityCorrelator(window_seconds=60)
    first = correlator.add(event(0, malicious=True).alert)
    second = correlator.add(event(100, malicious=True).alert)  # 1000s later
    assert first.id != second.id


# ── Triage oracles ──────────────────────────────────────────────────────────


def test_stub_oracle_is_deterministic():
    oracle = StubTriageOracle()
    alert = event(0, malicious=True).alert
    assert oracle.triage(alert).escalate == oracle.triage(alert).escalate


def test_stub_oracle_does_not_claim_to_measure_quality():
    """The report keys 'provisional' off this flag, so it must stay false."""
    assert StubTriageOracle().measures_detection_quality is False


def test_stub_oracle_ignores_low_level_alerts_without_tactics():
    oracle = StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0)
    quiet = event(0, malicious=True, level=3, tactics=()).alert
    assert not oracle.triage(quiet).escalate


def test_replay_oracle_refuses_to_guess():
    """A gap in a recording must not read as a quiet 'monitor'."""
    oracle = ReplayTriageOracle.from_records([
        {"alert_id": "a0", "verdict": "escalate", "confidence": 0.9}
    ])
    assert oracle.triage(event(0, malicious=True).alert).escalate
    with pytest.raises(KeyError, match="no recorded triage verdict"):
        oracle.triage(event(1, malicious=True).alert)


def test_replay_oracle_measures_quality():
    assert ReplayTriageOracle.from_records([]).measures_detection_quality is True


# ── The baseline arm ────────────────────────────────────────────────────────


def test_baseline_opens_one_case_per_alert(tmp_path, stream, analyst):
    """No correlation means no grouping. This is where alert volume comes from."""
    run = run_baseline_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "b.db"), config=BaselineConfig()
    )
    assert len(run.case_alerts) == len(stream.events)


def test_baseline_triage_queue_is_serial(tmp_path, stream, analyst):
    """One analyst works tickets one at a time, so detections are spaced out."""
    run = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    detections = sorted(
        r.timestamp for r in run.audit.all_records() if r.event is AuditEvent.DETECTED
    )
    gaps = [(b - a).total_seconds() for a, b in zip(detections, detections[1:])]
    assert gaps and all(gap == pytest.approx(240.0) for gap in gaps)


def test_baseline_never_auto_approves(tmp_path, stream, analyst):
    run = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    records = run.audit.all_records()
    assert not [r for r in records if r.event is AuditEvent.AUTO_APPROVED]
    assert [r for r in records if r.event is AuditEvent.APPROVED]


def test_more_analysts_shorten_the_baseline_queue(tmp_path, stream):
    """A sanity check on the queue model: parallel servers detect sooner."""
    one = run_baseline_arm(
        stream, analyst=AnalystModel(baseline_analysts=1), audit=audit(tmp_path, "one.db")
    )
    four = run_baseline_arm(
        stream, analyst=AnalystModel(baseline_analysts=4), audit=audit(tmp_path, "four.db")
    )
    last_one = max(r.timestamp for r in one.audit.all_records() if r.event is AuditEvent.DETECTED)
    last_four = max(r.timestamp for r in four.audit.all_records() if r.event is AuditEvent.DETECTED)
    assert last_four < last_one


# ── The Heimdall arm ────────────────────────────────────────────────────────


def test_heimdall_correlates_into_fewer_cases(tmp_path, stream, analyst):
    run = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    assert len(run.case_alerts) == 1
    detections = [r for r in run.audit.all_records() if r.event is AuditEvent.DETECTED]
    assert len(detections) == 1, "an open incident must not be re-detected per alert"


def test_heimdall_detection_is_automated(tmp_path, stream, analyst):
    run = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    detections = [r for r in run.audit.all_records() if r.event is AuditEvent.DETECTED]
    assert all(r.actor == "auto" for r in detections)


def test_repeated_targets_are_noops_not_second_containments(tmp_path, stream, analyst):
    """Blocking one address four times is one containment."""
    run = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    executed = [r for r in run.audit.all_records() if r.event is AuditEvent.EXECUTED]
    succeeded = [r for r in executed if r.execution_status == "succeeded"]
    noops = [r for r in executed if r.execution_status == "noop"]
    assert noops, "repeat targets should be recorded as noops"
    assert len({(r.action, r.target) for r in succeeded}) == len(succeeded)


# ── Scoring: the numbers must be re-derivable from the log ──────────────────


def test_mttd_matches_the_audit_log(tmp_path, stream, analyst):
    run = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    metrics = score_arm(run, stream)

    first_malicious = min(e.alert.ts for e in stream.malicious_events)
    first_detection = min(
        r.timestamp for r in run.audit.all_records() if r.event is AuditEvent.DETECTED
    )
    assert metrics.latency["mttd_seconds"] == pytest.approx(
        (first_detection - first_malicious).total_seconds()
    )


def test_mttr_is_detection_to_containment(tmp_path, stream, analyst):
    run = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    metrics = score_arm(run, stream)
    records = run.audit.all_records()
    detection = min(r.timestamp for r in records if r.event is AuditEvent.DETECTED)
    containment = min(
        r.timestamp for r in records
        if r.event is AuditEvent.EXECUTED and r.execution_status == "succeeded"
    )
    assert metrics.latency["mttr_seconds"] == pytest.approx(
        (containment - detection).total_seconds()
    )


def test_undetected_incident_is_reported_as_missing_not_zero(tmp_path, analyst):
    """An arm that never detects must show a miss, not an MTTD of 0."""
    quiet = Stream(
        name="quiet", seed=1,
        events=[event(i, malicious=True, level=2, tactics=()) for i in range(3)],
    )
    run = run_heimdall_arm(
        quiet, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    metrics = score_arm(run, quiet)
    assert metrics.latency["mttd_seconds"] is None
    assert metrics.incident_level["missed_incidents"] == 1
    assert metrics.incident_level["recall"] == 0.0


def test_benign_only_stream_reports_recall_as_not_applicable(tmp_path, analyst):
    benign = Stream(name="b", seed=1, events=[event(i, malicious=False) for i in range(3)])
    run = run_baseline_arm(benign, analyst=analyst, audit=audit(tmp_path, "b.db"))
    metrics = score_arm(run, benign)
    assert metrics.incident_level["recall"] is None
    assert metrics.incident_level["ground_truth_incidents"] == 0


def test_audit_chain_is_verified_as_part_of_scoring(tmp_path, stream, analyst):
    run = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    metrics = score_arm(run, stream)
    assert metrics.audit["chain_ok"] is True
    assert metrics.audit["records"] == metrics.audit["records_checked"] > 0
    assert metrics.audit["problems"] == []


def test_analyst_effort_counts_only_human_decisions(tmp_path, stream, analyst):
    baseline = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    heimdall = run_heimdall_arm(
        stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
        oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
    )
    baseline_metrics = score_arm(baseline, stream)
    heimdall_metrics = score_arm(heimdall, stream)

    assert baseline_metrics.effort["manual_triage_steps"] == len(stream.events)
    assert heimdall_metrics.effort["manual_triage_steps"] == 0
    assert (
        heimdall_metrics.effort["total_analyst_steps"]
        < baseline_metrics.effort["total_analyst_steps"]
    )


def test_action_mix_reports_the_share_reaching_a_human(tmp_path, stream, analyst):
    run = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    actions = score_arm(run, stream).actions
    assert actions["auto_approved"] == 0
    assert actions["share_requiring_human"] == pytest.approx(1.0)


# ── Head-to-head and aggregation ────────────────────────────────────────────


def test_alert_reduction_is_the_case_ratio(tmp_path, stream, analyst):
    baseline = score_arm(
        run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db")), stream
    )
    heimdall = score_arm(
        run_heimdall_arm(
            stream, analyst=analyst, audit=audit(tmp_path, "h.db"),
            oracle=StubTriageOracle(miss_rate=0.0, false_alarm_rate=0.0),
        ),
        stream,
    )
    result = compare_arms(baseline, heimdall)
    expected = 1.0 - (
        heimdall.workload["cases_presented"] / baseline.workload["cases_presented"]
    )
    assert result["alert_reduction_ratio"] == pytest.approx(expected)


def test_comparison_survives_missing_measurements(tmp_path, analyst):
    """A benign-only stream has no MTTD on either side; that must not divide by zero."""
    benign = Stream(name="b", seed=1, events=[event(i, malicious=False) for i in range(3)])
    baseline = score_arm(
        run_baseline_arm(benign, analyst=analyst, audit=audit(tmp_path, "b.db")), benign
    )
    heimdall = score_arm(
        run_heimdall_arm(benign, analyst=analyst, audit=audit(tmp_path, "h.db")), benign
    )
    result = compare_arms(baseline, heimdall)
    assert result["mttd_speedup"] is None
    assert result["mttr_speedup"] is None


def test_summarise_reports_a_single_seed_as_zero_deviation():
    assert summarise([4.0]) == {"mean": 4.0, "std": 0.0, "min": 4.0, "max": 4.0, "n": 1}


def test_summarise_ignores_missing_values():
    out = summarise([2.0, None, 4.0])
    assert out["mean"] == pytest.approx(3.0)
    assert out["n"] == 2


def test_summarise_of_nothing_is_not_zero():
    """All-missing must stay missing, or an undetected incident becomes 'instant'."""
    assert summarise([None, None]) == {"mean": None, "std": None, "min": None, "max": None, "n": 0}


def test_aggregate_walks_nested_metric_dicts():
    aggregated = aggregate_over_seeds([
        {"latency": {"mttd_seconds": 10.0}, "arm": "heimdall"},
        {"latency": {"mttd_seconds": 20.0}, "arm": "heimdall"},
    ])
    assert aggregated["latency"]["mttd_seconds"]["mean"] == pytest.approx(15.0)
    assert aggregated["latency"]["mttd_seconds"]["std"] == pytest.approx(7.0710678, rel=1e-5)
    assert aggregated["arm"] == "heimdall"


def test_aggregate_of_no_seeds_is_empty():
    assert aggregate_over_seeds([]) == {}


# ── Fairness guards ─────────────────────────────────────────────────────────


def test_neither_arm_can_see_the_labels(tmp_path, stream, analyst):
    """Both arms consume Alert objects, which carry no ground-truth field."""
    for alert in stream.alerts:
        assert "_ground_truth" not in alert.model_dump()
        assert "_ground_truth" not in (alert.full_log or {})


def test_both_arms_see_the_same_alerts(tmp_path, stream, analyst):
    baseline = run_baseline_arm(stream, analyst=analyst, audit=audit(tmp_path, "b.db"))
    heimdall = run_heimdall_arm(stream, analyst=analyst, audit=audit(tmp_path, "h.db"))
    assert set(baseline.escalated) == set(heimdall.escalated) == {a.id for a in stream.alerts}
