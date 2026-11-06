"""Controlled live-telemetry validation lab (issue #156, QoL#5).

The challenge needs end-to-end validation against telemetry a controlled
exercise produced, not against generated fixtures. This package provides the
parts that can exist without a running lab -- the recording schema, the exercise
checklist, the pipeline harness, and the manifest -- and the setup guide
(``docs/validation_lab.md``) covers the parts that need real hosts.

Nothing here generates adversary behaviour. That is the job of the external
frameworks the challenge names, run on the lab target; this package consumes the
telemetry they produce and measures Heimdall's response, diagnosing where a miss
occurred rather than defaulting to "retrain".
"""

from src.lab.exercises import EXERCISES, Exercise, attack_exercises, benign_controls, by_name
from src.lab.harness import diagnose_miss, replay_capture, run_exercise
from src.lab.records import (
    DetectionLayer,
    DetectionOutcome,
    ExerciseManifest,
    ExerciseRecord,
    FailureStage,
    TelemetryOrigin,
)

__all__ = [
    "EXERCISES",
    "DetectionLayer",
    "DetectionOutcome",
    "Exercise",
    "ExerciseManifest",
    "ExerciseRecord",
    "FailureStage",
    "TelemetryOrigin",
    "attack_exercises",
    "benign_controls",
    "by_name",
    "diagnose_miss",
    "replay_capture",
    "run_exercise",
]
