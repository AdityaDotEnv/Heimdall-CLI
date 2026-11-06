"""Running a validation exercise through the real pipeline (issue #156, QoL#5).

An exercise is validated by pushing its telemetry through Heimdall's actual
ingestion and detection path and recording what happened, including a diagnosis
when nothing fired. The harness does not generate attacks -- the adversary
behaviour comes from an external framework on the lab target (see
``src/lab/exercises.py``); the harness consumes the telemetry that behaviour
produced and measures the pipeline's response.

Two telemetry paths work without a lab:

* **replay** -- a sanitised capture from a real exercise, pushed through the
  production ``AlertFileReader``. This validates the end-to-end ingestion and
  detection path against real-shaped telemetry, which is most of what the issue
  asks, short of the live host.
* **synthetic** -- the event generator, for exercising the harness itself in CI.

The third path, **genuine** telemetry from a live controlled exercise, needs the
lab in ``docs/validation_lab.md`` and cannot be produced from this process. The
harness accepts it (a capture tailed live is still a file to the reader) but
cannot stand the lab up; the manifest records which origin was actually used and
refuses to claim end-to-end validation on synthetic data alone.

The value here is the diagnosis. When an exercise's telemetry arrives but
nothing flags it, :func:`diagnose_miss` walks the same stages the issue
enumerates -- visibility, feature mapping, detection logic, threshold, model --
and names the first one that explains the miss, so the finding points at a fix
rather than defaulting to "retrain the model".
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from src.lab.exercises import Exercise
from src.lab.records import (
    DetectionLayer,
    DetectionOutcome,
    ExerciseRecord,
    FailureStage,
    TelemetryOrigin,
)

logger = logging.getLogger(__name__)


def diagnose_miss(
    exercise: Exercise,
    *,
    events_ingested: int,
    detector_scored: bool,
    detector_coverage: Optional[float],
    min_coverage: float,
    any_layer_fired: bool,
    best_score: Optional[float],
    threshold: Optional[float],
) -> tuple[FailureStage, str]:
    """Name the first stage that explains why an exercise was missed.

    The order is the pipeline order, and it matters: a visibility gap upstream
    makes everything downstream look broken, so it has to be ruled out first.
    The issue is explicit that a failing model must be diagnosed rather than
    retrained into passing, and this is that diagnosis.
    """
    if events_ingested == 0:
        return (
            FailureStage.TELEMETRY_VISIBILITY,
            "no events reached the pipeline; the activity was not logged on the host or the "
            "agent did not forward it. The detectors are not involved.",
        )

    if not detector_scored:
        if detector_coverage is not None and detector_coverage < min_coverage:
            return (
                FailureStage.FEATURE_MAPPING,
                f"events arrived but only {detector_coverage:.0%} of the detector's features "
                f"were populated, below the {min_coverage:.0%} minimum. The alert schema does "
                f"not carry what this model needs; map the fields or use a detector suited to "
                f"this source.",
            )
        return (
            FailureStage.DETECTION_LOGIC,
            "events arrived and were not scored by any detector, and no rule matched. Nothing "
            "currently covers this behaviour; a rule is needed.",
        )

    if (
        best_score is not None
        and threshold is not None
        and best_score < threshold
    ):
        return (
            FailureStage.THRESHOLD,
            f"the detector scored this at {best_score:.3f}, below the configured "
            f"{threshold:.3f} threshold. Re-calibrate against labelled data -- do not move the "
            f"threshold to make one exercise pass.",
        )

    if not any_layer_fired:
        return (
            FailureStage.MODEL_PERFORMANCE,
            "events arrived, features were populated, the score cleared the threshold, and the "
            "detector still did not flag it. This is a genuine model gap: record it and address "
            "it with training data, not by tuning this scenario.",
        )

    return (
        FailureStage.NOT_DIAGNOSED,
        "the miss could not be attributed to a single stage; inspect the recorded telemetry.",
    )


def run_exercise(
    exercise: Exercise,
    *,
    alerts: list[Any],
    origin: TelemetryOrigin,
    detection_service: Any = None,
    min_coverage: float = 0.9,
    source_host: str = "",
) -> ExerciseRecord:
    """Push one exercise's telemetry through the pipeline and record the result.

    `alerts` are the normalised events the exercise produced -- from a replay
    file, the generator, or a live capture. The harness ingests, correlates and
    (when a detector is supplied) scores them, then records the outcome with a
    diagnosis if nothing fired.
    """
    started = datetime.now(timezone.utc)
    record = ExerciseRecord(
        name=exercise.name,
        origin=origin,
        attack_technique=exercise.attack_technique,
        attack_tactic=exercise.attack_tactic,
        procedure=exercise.reference,
        benign_control=exercise.benign_control,
        started_at=started,
        source_host=source_host,
        events_ingested=len(alerts),
    )

    if not alerts:
        record.finished_at = datetime.now(timezone.utc)
        record.outcome = DetectionOutcome.NO_TELEMETRY
        record.failure_stage = FailureStage.TELEMETRY_VISIBILITY
        record.diagnosis = (
            "no telemetry was supplied for this exercise; the activity was not captured"
        )
        record.missed_detections = 0 if exercise.benign_control else 1
        return record

    for alert in alerts:
        kind = alert.decoder or alert.location or "event"
        record.telemetry_generated[kind] = record.telemetry_generated.get(kind, 0) + 1

    layers: list[DetectionLayer] = []
    first_flag_at: Optional[datetime] = None

    # Rule layer: any alert carrying a non-trivial rule level is something the
    # SIEM itself raised, which is a Wazuh-rule detection.
    rule_flagged = [a for a in alerts if (a.severity_raw or 0) >= 10]
    if rule_flagged:
        layers.append(DetectionLayer.WAZUH_RULE)
        first_flag_at = min(a.ingested_at or started for a in rule_flagged)

    # Detection layer, when a service is available.
    detector_scored = False
    detector_coverage: Optional[float] = None
    best_score: Optional[float] = None
    threshold: Optional[float] = None
    flagged_by_model = False

    if detection_service is not None:
        for alert in alerts:
            outcome = detection_service.ingest_alert(alert)
            mapping = outcome.lstm_mapping or outcome.cnn_mapping or {}
            if isinstance(mapping, dict) and "coverage" in mapping:
                detector_coverage = mapping.get("coverage")
                threshold = mapping.get("min_coverage", min_coverage)
            if outcome.has_result():
                detector_scored = True
                primary = outcome.primary()
                predicted = str(getattr(primary, "predicted_class", "") or "")
                if predicted.strip().lower() not in ("", "benign"):
                    flagged_by_model = True
        if flagged_by_model:
            layers.append(DetectionLayer.ML_LSTM)

    # Correlation layer: more than one alert sharing an entity is a correlated
    # incident, which is itself a detection signal the baseline lacks.
    if len(alerts) > 1:
        from src.evaluation.comparison import EntityCorrelator

        correlator = EntityCorrelator(window_seconds=3600)
        for alert in alerts:
            correlator.add(alert)
        multi = [inc for inc in correlator.incidents if len(inc.alert_ids) > 1]
        if multi and (rule_flagged or flagged_by_model):
            layers.append(DetectionLayer.CORRELATION)

    record.layers_fired = layers
    record.alerts_raised = len(rule_flagged)
    any_fired = bool(layers)

    if first_flag_at is not None:
        record.detection_latency_seconds = max(
            0.0, (first_flag_at - started).total_seconds()
        )

    record.finished_at = datetime.now(timezone.utc)

    # Score the outcome against what the exercise was: a control must stay
    # quiet, an attack must be noticed.
    if exercise.benign_control:
        if any_fired:
            record.outcome = DetectionOutcome.FALSE_POSITIVE
            record.false_positives = 1
            record.diagnosis = (
                "a benign control was flagged; this is a false positive, which is a tuning "
                "problem rather than a success"
            )
        else:
            record.outcome = DetectionOutcome.CORRECTLY_IGNORED
    else:
        if any_fired:
            record.outcome = DetectionOutcome.DETECTED
            record.investigation_result = (
                f"detected by {', '.join(layer.value for layer in layers)}"
            )
        else:
            record.outcome = DetectionOutcome.MISSED
            record.missed_detections = 1
            stage, diagnosis = diagnose_miss(
                exercise,
                events_ingested=len(alerts),
                detector_scored=detector_scored,
                detector_coverage=detector_coverage,
                min_coverage=min_coverage,
                any_layer_fired=any_fired,
                best_score=best_score,
                threshold=threshold,
            )
            record.failure_stage = stage
            record.diagnosis = diagnosis

    return record


def replay_capture(path: str | Path) -> list[Any]:
    """Read a sanitised capture file through the production alert reader.

    Uses ``AlertFileReader`` so a replayed exercise exercises exactly the
    ingestion path a live one would, rather than a shortcut that skips it.
    """
    from src.wazuh.client import AlertFileReader

    capture = Path(path)
    if not capture.is_file():
        raise FileNotFoundError(f"no capture at {capture}")

    import tempfile

    # A fresh offset file per read, so replaying a capture twice yields the
    # same events rather than resuming where a previous run stopped.
    with tempfile.NamedTemporaryFile(suffix=".offset", delete=False) as handle:
        offset_path = handle.name
    reader = AlertFileReader(str(capture), state_path=offset_path)
    return list(reader.read_new_alerts())
