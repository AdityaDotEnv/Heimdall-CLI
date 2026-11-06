"""The validation recording schema (issue #156, QoL#5).

Two things the issue is firm about, and both are enforced here: telemetry
origin is never blurred (a synthetic run cannot pass for a real one), and a
missed detection is diagnosed to a pipeline stage rather than left as a bare
miss that invites retraining.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from src.lab.records import (
    DetectionLayer,
    DetectionOutcome,
    ExerciseManifest,
    ExerciseRecord,
    FailureStage,
    TelemetryOrigin,
)

WHEN = datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)


# ── Telemetry origin is never blurred ───────────────────────────────────────


def test_only_genuine_telemetry_validates_end_to_end():
    assert TelemetryOrigin.GENUINE.validates_end_to_end is True
    assert TelemetryOrigin.REPLAYED.validates_end_to_end is False
    assert TelemetryOrigin.SYNTHETIC.validates_end_to_end is False


def test_every_origin_has_a_caution():
    for origin in TelemetryOrigin:
        assert origin.caution


def test_a_manifest_validates_end_to_end_only_with_genuine_telemetry():
    synthetic = ExerciseManifest(records=[
        ExerciseRecord(name="a", origin=TelemetryOrigin.SYNTHETIC),
        ExerciseRecord(name="b", origin=TelemetryOrigin.REPLAYED),
    ])
    assert synthetic.validates_end_to_end is False

    with_genuine = ExerciseManifest(records=[
        ExerciseRecord(name="a", origin=TelemetryOrigin.SYNTHETIC),
        ExerciseRecord(name="c", origin=TelemetryOrigin.GENUINE),
    ])
    assert with_genuine.validates_end_to_end is True


def test_the_manifest_lists_which_origins_were_present():
    manifest = ExerciseManifest(records=[
        ExerciseRecord(name="a", origin=TelemetryOrigin.SYNTHETIC),
        ExerciseRecord(name="b", origin=TelemetryOrigin.REPLAYED),
    ])
    assert set(manifest.to_dict()["origins_present"]) == {"synthetic", "replayed"}


# ── Outcomes ─────────────────────────────────────────────────────────────────


def test_an_attack_record_succeeds_only_when_detected():
    detected = ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                              outcome=DetectionOutcome.DETECTED)
    missed = ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                            outcome=DetectionOutcome.MISSED)
    assert detected.succeeded is True
    assert missed.succeeded is False


def test_a_control_succeeds_only_when_correctly_ignored():
    good = ExerciseRecord(name="c", origin=TelemetryOrigin.GENUINE, benign_control=True,
                          outcome=DetectionOutcome.CORRECTLY_IGNORED)
    bad = ExerciseRecord(name="c", origin=TelemetryOrigin.GENUINE, benign_control=True,
                         outcome=DetectionOutcome.FALSE_POSITIVE)
    assert good.succeeded is True
    assert bad.succeeded is False


def test_a_detected_attack_is_not_a_success_for_a_control():
    """A control that was 'detected' is a false positive, not a win."""
    control = ExerciseRecord(name="c", origin=TelemetryOrigin.GENUINE, benign_control=True,
                             outcome=DetectionOutcome.DETECTED)
    assert control.succeeded is False


@pytest.mark.parametrize("outcome,is_failure", [
    (DetectionOutcome.DETECTED, False),
    (DetectionOutcome.CORRECTLY_IGNORED, False),
    (DetectionOutcome.MISSED, True),
    (DetectionOutcome.FALSE_POSITIVE, True),
    (DetectionOutcome.NO_TELEMETRY, True),
])
def test_which_outcomes_are_failures(outcome, is_failure):
    assert outcome.is_failure is is_failure


# ── A miss must be diagnosed ─────────────────────────────────────────────────


def test_a_missed_detection_without_a_diagnosis_flags_as_needing_one():
    record = ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                            outcome=DetectionOutcome.MISSED)
    assert record.needs_diagnosis is True


def test_a_diagnosed_miss_does_not_need_diagnosis():
    record = ExerciseRecord(
        name="a", origin=TelemetryOrigin.GENUINE, outcome=DetectionOutcome.MISSED,
        failure_stage=FailureStage.TELEMETRY_VISIBILITY,
    )
    assert record.needs_diagnosis is False


def test_a_successful_detection_never_needs_diagnosis():
    record = ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                            outcome=DetectionOutcome.DETECTED)
    assert record.needs_diagnosis is False


def test_every_failure_stage_carries_guidance():
    for stage in FailureStage:
        assert stage.guidance


def test_the_threshold_guidance_warns_against_tuning_to_pass():
    assert "do not move" in FailureStage.THRESHOLD.guidance.lower()


def test_model_performance_guidance_points_at_training_not_the_scenario():
    guidance = FailureStage.MODEL_PERFORMANCE.guidance.lower()
    assert "training data" in guidance
    assert "scenario" in guidance


# ── Manifest counts and serialisation ────────────────────────────────────────


def test_counts_separate_attacks_from_controls():
    manifest = ExerciseManifest(records=[
        ExerciseRecord(name="atk", origin=TelemetryOrigin.GENUINE,
                       outcome=DetectionOutcome.DETECTED),
        ExerciseRecord(name="ctl", origin=TelemetryOrigin.GENUINE, benign_control=True,
                       outcome=DetectionOutcome.CORRECTLY_IGNORED),
    ])
    counts = manifest.counts()
    assert counts["attack_exercises"] == 1
    assert counts["benign_controls"] == 1
    assert counts["detected"] == 1
    assert counts["correctly_ignored"] == 1


def test_counts_surface_undiagnosed_failures():
    manifest = ExerciseManifest(records=[
        ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                       outcome=DetectionOutcome.MISSED),
    ])
    assert manifest.counts()["undiagnosed_failures"] == 1


def test_layers_exercised_tallies_across_records():
    manifest = ExerciseManifest(records=[
        ExerciseRecord(name="a", origin=TelemetryOrigin.GENUINE,
                       layers_fired=[DetectionLayer.WAZUH_RULE, DetectionLayer.CORRELATION]),
        ExerciseRecord(name="b", origin=TelemetryOrigin.GENUINE,
                       layers_fired=[DetectionLayer.WAZUH_RULE]),
    ])
    tally = manifest.layers_exercised()
    assert tally["wazuh-rule"] == 2
    assert tally["correlation"] == 1


def test_duration_is_computed_from_the_timestamps():
    record = ExerciseRecord(
        name="a", origin=TelemetryOrigin.GENUINE,
        started_at=WHEN, finished_at=WHEN + timedelta(seconds=42),
    )
    assert record.duration_seconds == 42.0


def test_records_and_manifest_serialise():
    manifest = ExerciseManifest(records=[
        ExerciseRecord(
            name="a", origin=TelemetryOrigin.GENUINE, attack_technique="T1110",
            outcome=DetectionOutcome.DETECTED,
            layers_fired=[DetectionLayer.WAZUH_RULE],
        ),
    ])
    payload = manifest.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["exercises"][0]["validates_end_to_end"] is True
    assert payload["schema"] == "heimdall.lab.v1"
