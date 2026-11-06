"""What a controlled exercise records (issue #156, QoL#5).

The challenge needs end-to-end validation against telemetry a real exercise
produced, not against generated fixtures. This module is the recording schema
for such an exercise: every field the issue lists, plus the one thing that makes
a failed detection useful rather than embarrassing -- a diagnosis of *where* it
failed.

The distinction that organises everything here is **data origin**. An exercise
driven by Atomic Red Team against a real VM produces genuine telemetry; one
driven from a sanitised capture produces replayed telemetry; one driven by the
event generator produces synthetic telemetry. These are not interchangeable, and
a report that blurs them is worse than no report -- so :class:`TelemetryOrigin`
is required on every record and printed on every row.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class TelemetryOrigin(str, Enum):
    """Where an exercise's telemetry came from. Never inferred, always stated."""

    #: A real host produced it during a controlled exercise. The only origin
    #: that validates the end-to-end path the challenge asks about.
    GENUINE = "genuine"
    #: Captured earlier from a real host, sanitised, replayed through the
    #: normal ingestion path. Real shape, real fields, historical.
    REPLAYED = "replayed"
    #: Produced by the event generator. Useful for exercising the harness;
    #: establishes nothing about real telemetry.
    SYNTHETIC = "synthetic"

    @property
    def validates_end_to_end(self) -> bool:
        return self is TelemetryOrigin.GENUINE

    @property
    def caution(self) -> str:
        return {
            TelemetryOrigin.GENUINE: (
                "genuine telemetry from a controlled exercise on a real host"
            ),
            TelemetryOrigin.REPLAYED: (
                "replayed from a sanitised capture; the fields are real, the exercise is not live"
            ),
            TelemetryOrigin.SYNTHETIC: (
                "generated; exercises the harness but establishes nothing about real telemetry"
            ),
        }[self]


class DetectionLayer(str, Enum):
    """Which layer produced a detection. The issue asks this be documented."""

    WAZUH_RULE = "wazuh-rule"
    HEIMDALL_RULE = "heimdall-rule"
    ML_CNN = "ml-cnn"
    ML_LSTM = "ml-lstm"
    LLM_TRIAGE = "llm-triage"
    CORRELATION = "correlation"


class DetectionOutcome(str, Enum):
    DETECTED = "detected"
    #: Telemetry arrived but nothing flagged it.
    MISSED = "missed"
    #: Nothing arrived at all -- a visibility problem, not a detection one.
    NO_TELEMETRY = "no-telemetry"
    #: Benign control that was correctly left alone.
    CORRECTLY_IGNORED = "correctly-ignored"
    #: Benign control that was flagged.
    FALSE_POSITIVE = "false-positive"
    #: The exercise itself did not complete.
    INCONCLUSIVE = "inconclusive"

    @property
    def is_failure(self) -> bool:
        return self in (
            DetectionOutcome.MISSED, DetectionOutcome.FALSE_POSITIVE,
            DetectionOutcome.NO_TELEMETRY,
        )


class FailureStage(str, Enum):
    """Where a missed detection actually went wrong.

    The issue is explicit that a failing model must be diagnosed rather than
    retrained into passing, and these are the candidate stages it names. A
    missed detection with no diagnosis invites the wrong fix -- usually
    retraining, when the real problem was that nothing reached the pipeline.
    """

    #: Nothing was logged on the host, or the agent did not forward it.
    TELEMETRY_VISIBILITY = "telemetry-visibility"
    #: It arrived, but the alert fields do not populate the model's features.
    FEATURE_MAPPING = "feature-mapping"
    #: No rule or detector covers this behaviour.
    DETECTION_LOGIC = "detection-logic"
    #: Covered, but the score fell below the configured threshold.
    THRESHOLD = "threshold"
    #: Covered, mapped, above threshold, and the model still got it wrong.
    MODEL_PERFORMANCE = "model-performance"
    NOT_DIAGNOSED = "not-diagnosed"

    @property
    def guidance(self) -> str:
        return {
            FailureStage.TELEMETRY_VISIBILITY: (
                "fix logging or agent configuration on the host; the model is not involved"
            ),
            FailureStage.FEATURE_MAPPING: (
                "the alert schema does not carry what the model needs; map the fields or use a "
                "detector suited to this source"
            ),
            FailureStage.DETECTION_LOGIC: "write or enable a rule covering this behaviour",
            FailureStage.THRESHOLD: (
                "re-calibrate the threshold against labelled data; do not move it to make one "
                "exercise pass"
            ),
            FailureStage.MODEL_PERFORMANCE: (
                "a genuine model gap: record it, and address it with training data rather than "
                "by tuning this scenario"
            ),
            FailureStage.NOT_DIAGNOSED: "diagnose before changing anything",
        }[self]


@dataclass
class ExerciseRecord:
    """One controlled simulation, recorded in full.

    Every field the issue enumerates. Defaults are deliberately pessimistic --
    an unset outcome is ``INCONCLUSIVE`` and an unset diagnosis is
    ``NOT_DIAGNOSED`` -- so a half-filled record reads as incomplete rather than
    as a pass.
    """

    name: str
    origin: TelemetryOrigin
    #: ATT&CK technique the simulation exercises, where it maps to one.
    attack_technique: str = ""
    attack_tactic: str = ""
    #: What the exercise does, in one line, so it can be reproduced by hand.
    procedure: str = ""
    #: True for a control that must *not* be flagged.
    benign_control: bool = False

    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    source_host: str = ""

    #: Telemetry the exercise generated, by kind, e.g. {"auth.log": 25}.
    telemetry_generated: dict[str, int] = field(default_factory=dict)
    events_ingested: int = 0
    alerts_raised: int = 0

    outcome: DetectionOutcome = DetectionOutcome.INCONCLUSIVE
    #: Which layers fired. The issue asks this be documented explicitly.
    layers_fired: list[DetectionLayer] = field(default_factory=list)
    #: First detection, measured from the exercise start.
    detection_latency_seconds: Optional[float] = None

    investigation_result: str = ""
    recommended_response: list[str] = field(default_factory=list)

    false_positives: int = 0
    missed_detections: int = 0

    failure_stage: FailureStage = FailureStage.NOT_DIAGNOSED
    diagnosis: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.started_at is None or self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def succeeded(self) -> bool:
        """Whether the exercise produced the outcome it was meant to."""
        if self.benign_control:
            return self.outcome is DetectionOutcome.CORRECTLY_IGNORED
        return self.outcome is DetectionOutcome.DETECTED

    @property
    def needs_diagnosis(self) -> bool:
        return self.outcome.is_failure and self.failure_stage is FailureStage.NOT_DIAGNOSED

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "origin": self.origin.value,
            "origin_caution": self.origin.caution,
            "validates_end_to_end": self.origin.validates_end_to_end,
            "attack_technique": self.attack_technique,
            "attack_tactic": self.attack_tactic,
            "procedure": self.procedure,
            "benign_control": self.benign_control,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "duration_seconds": self.duration_seconds,
            "source_host": self.source_host,
            "telemetry_generated": dict(self.telemetry_generated),
            "events_ingested": self.events_ingested,
            "alerts_raised": self.alerts_raised,
            "outcome": self.outcome.value,
            "succeeded": self.succeeded,
            "layers_fired": [layer.value for layer in self.layers_fired],
            "detection_latency_seconds": self.detection_latency_seconds,
            "investigation_result": self.investigation_result,
            "recommended_response": list(self.recommended_response),
            "false_positives": self.false_positives,
            "missed_detections": self.missed_detections,
            "failure_stage": self.failure_stage.value,
            "failure_guidance": self.failure_stage.guidance,
            "diagnosis": self.diagnosis,
            "notes": list(self.notes),
        }


@dataclass
class ExerciseManifest:
    """Every exercise in one run, with what the run does and does not establish."""

    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    lab_description: str = ""
    records: list[ExerciseRecord] = field(default_factory=list)
    #: Things this run could not establish. Populated by the runner, not by hand.
    limitations: list[str] = field(default_factory=list)

    @property
    def origins(self) -> set[TelemetryOrigin]:
        return {record.origin for record in self.records}

    @property
    def validates_end_to_end(self) -> bool:
        """True only if at least one exercise used genuine telemetry."""
        return any(record.origin.validates_end_to_end for record in self.records)

    @property
    def attack_exercises(self) -> list[ExerciseRecord]:
        return [r for r in self.records if not r.benign_control]

    @property
    def controls(self) -> list[ExerciseRecord]:
        return [r for r in self.records if r.benign_control]

    def counts(self) -> dict[str, int]:
        return {
            "exercises": len(self.records),
            "attack_exercises": len(self.attack_exercises),
            "benign_controls": len(self.controls),
            "detected": sum(
                1 for r in self.attack_exercises if r.outcome is DetectionOutcome.DETECTED
            ),
            "missed": sum(
                1 for r in self.attack_exercises if r.outcome is DetectionOutcome.MISSED
            ),
            "no_telemetry": sum(
                1 for r in self.records if r.outcome is DetectionOutcome.NO_TELEMETRY
            ),
            "false_positives": sum(
                1 for r in self.controls if r.outcome is DetectionOutcome.FALSE_POSITIVE
            ),
            "correctly_ignored": sum(
                1 for r in self.controls if r.outcome is DetectionOutcome.CORRECTLY_IGNORED
            ),
            "undiagnosed_failures": sum(1 for r in self.records if r.needs_diagnosis),
        }

    def layers_exercised(self) -> dict[str, int]:
        tally: dict[str, int] = {}
        for record in self.records:
            for layer in record.layers_fired:
                tally[layer.value] = tally.get(layer.value, 0) + 1
        return tally

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "heimdall.lab.v1",
            "generated_at": self.generated_at.isoformat(),
            "lab_description": self.lab_description,
            "validates_end_to_end": self.validates_end_to_end,
            "origins_present": sorted(origin.value for origin in self.origins),
            "counts": self.counts(),
            "layers_exercised": self.layers_exercised(),
            "limitations": list(self.limitations),
            "exercises": [record.to_dict() for record in self.records],
        }
