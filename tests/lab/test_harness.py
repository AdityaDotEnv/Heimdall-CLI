"""The validation harness and its diagnosis (issue #156, QoL#5).

The diagnosis is the point of this issue -- the challenge is explicit that a
failing model must be diagnosed rather than retrained into passing. So most of
these tests feed the harness a miss with a specific upstream cause and assert it
names the right stage, in the right order: a visibility gap is found before a
feature-mapping gap, which is found before a threshold problem, which is found
before blaming the model.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.lab.exercises import Exercise, by_name
from src.lab.harness import diagnose_miss, run_exercise
from src.lab.records import DetectionOutcome, FailureStage, TelemetryOrigin
from src.models.alert import Alert, Severity

WHEN = datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)


def alert(i, level, **kw):
    fields = dict(
        id=f"ex-{i:04d}", ts=WHEN, severity=Severity.HIGH if level >= 10 else Severity.LOW,
        severity_raw=level, rule_id="5710", agent_name="target-01",
        source_ip="198.51.100.9", decoder="sshd",
    )
    fields.update(kw)
    return Alert(**fields)


BRUTE = by_name("ssh-brute-force")
CONTROL = by_name("benign-admin-login")


# ── Diagnosis, in pipeline order ─────────────────────────────────────────────


def test_no_events_is_a_visibility_problem():
    stage, detail = diagnose_miss(
        BRUTE, events_ingested=0, detector_scored=False, detector_coverage=None,
        min_coverage=0.9, any_layer_fired=False, best_score=None, threshold=None,
    )
    assert stage is FailureStage.TELEMETRY_VISIBILITY
    assert "not logged" in detail or "not forward" in detail


def test_low_feature_coverage_is_a_mapping_problem():
    stage, detail = diagnose_miss(
        BRUTE, events_ingested=25, detector_scored=False, detector_coverage=0.1,
        min_coverage=0.9, any_layer_fired=False, best_score=None, threshold=None,
    )
    assert stage is FailureStage.FEATURE_MAPPING
    assert "10%" in detail


def test_events_arrived_but_nothing_covers_them_is_a_logic_gap():
    stage, _ = diagnose_miss(
        BRUTE, events_ingested=25, detector_scored=False, detector_coverage=None,
        min_coverage=0.9, any_layer_fired=False, best_score=None, threshold=None,
    )
    assert stage is FailureStage.DETECTION_LOGIC


def test_a_score_below_threshold_is_a_threshold_problem():
    stage, detail = diagnose_miss(
        BRUTE, events_ingested=25, detector_scored=True, detector_coverage=0.95,
        min_coverage=0.9, any_layer_fired=False, best_score=0.2, threshold=0.5,
    )
    assert stage is FailureStage.THRESHOLD
    assert "do not move the threshold" in detail.lower()


def test_everything_upstream_fine_and_still_missed_is_the_model():
    stage, detail = diagnose_miss(
        BRUTE, events_ingested=25, detector_scored=True, detector_coverage=0.95,
        min_coverage=0.9, any_layer_fired=False, best_score=0.9, threshold=0.5,
    )
    assert stage is FailureStage.MODEL_PERFORMANCE
    assert "genuine model gap" in detail


def test_visibility_is_diagnosed_before_mapping():
    """A visibility gap upstream makes everything downstream look broken."""
    stage, _ = diagnose_miss(
        BRUTE, events_ingested=0, detector_scored=False, detector_coverage=0.1,
        min_coverage=0.9, any_layer_fired=False, best_score=None, threshold=None,
    )
    assert stage is FailureStage.TELEMETRY_VISIBILITY


# ── Running an exercise ──────────────────────────────────────────────────────


def test_no_telemetry_is_recorded_as_a_visibility_failure():
    record = run_exercise(BRUTE, alerts=[], origin=TelemetryOrigin.SYNTHETIC)
    assert record.outcome is DetectionOutcome.NO_TELEMETRY
    assert record.failure_stage is FailureStage.TELEMETRY_VISIBILITY
    assert record.missed_detections == 1


def test_a_loud_attack_is_detected_by_the_rule_layer():
    alerts = [alert(i, level=12) for i in range(5)]
    record = run_exercise(BRUTE, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.outcome is DetectionOutcome.DETECTED
    assert "wazuh-rule" in [layer.value for layer in record.layers_fired]
    assert record.needs_diagnosis is False


def test_a_multi_alert_attack_fires_the_correlation_layer():
    alerts = [alert(i, level=12) for i in range(5)]
    record = run_exercise(BRUTE, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert "correlation" in [layer.value for layer in record.layers_fired]


def test_a_quiet_attack_is_missed_and_diagnosed():
    """Low-level alerts that no rule catches, with no detector available."""
    alerts = [alert(i, level=3) for i in range(3)]
    record = run_exercise(BRUTE, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.outcome is DetectionOutcome.MISSED
    assert record.failure_stage is FailureStage.DETECTION_LOGIC
    assert record.diagnosis
    assert record.needs_diagnosis is False, "a missed detection must arrive diagnosed"


def test_a_benign_control_that_stays_quiet_is_correctly_ignored():
    alerts = [alert(i, level=3) for i in range(3)]
    record = run_exercise(CONTROL, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.outcome is DetectionOutcome.CORRECTLY_IGNORED
    assert record.succeeded is True


def test_a_benign_control_that_is_flagged_is_a_false_positive():
    alerts = [alert(i, level=12) for i in range(3)]
    record = run_exercise(CONTROL, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.outcome is DetectionOutcome.FALSE_POSITIVE
    assert record.false_positives == 1
    assert record.succeeded is False


def test_the_record_captures_the_origin_it_was_given():
    record = run_exercise(
        BRUTE, alerts=[alert(0, level=12)], origin=TelemetryOrigin.REPLAYED
    )
    assert record.origin is TelemetryOrigin.REPLAYED
    assert record.to_dict()["validates_end_to_end"] is False


def test_detection_latency_is_recorded_for_a_detected_attack():
    alerts = [alert(i, level=12, ingested_at=WHEN) for i in range(3)]
    record = run_exercise(BRUTE, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.detection_latency_seconds is not None
    assert record.detection_latency_seconds >= 0


def test_telemetry_kinds_are_tallied():
    alerts = [alert(i, level=12, decoder="sshd") for i in range(4)]
    record = run_exercise(BRUTE, alerts=alerts, origin=TelemetryOrigin.SYNTHETIC)
    assert record.telemetry_generated.get("sshd") == 4
