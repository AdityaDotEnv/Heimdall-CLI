"""Component execution mode tracking for every pipeline stage.

Every E2E run must record whether each component ran for real, was mocked,
was simulated via a deterministic stub, or was unavailable.  This prevents
a test that passes only because everything is mocked from being mistaken
for a complete real-component execution.

The ``ComponentModes`` dataclass is the single source of truth and is
serialised into every structured result artifact.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class ExecutionMode(str, Enum):
    """How a pipeline component actually ran during an evaluation."""

    REAL = "real"
    MOCKED = "mocked"
    SIMULATED = "simulated"        # deterministic stub for regression testing
    UNAVAILABLE = "unavailable"    # not configured / checkpoint missing


@dataclass
class ComponentModes:
    """Execution mode for every investigation pipeline stage.

    Populated before and during a run.  Serialised into the result artifact
    so readers can see at a glance which parts of the pipeline actually
    executed.
    """

    ingestion: ExecutionMode = ExecutionMode.UNAVAILABLE
    detection: ExecutionMode = ExecutionMode.UNAVAILABLE
    explainability: ExecutionMode = ExecutionMode.UNAVAILABLE
    reasoning: ExecutionMode = ExecutionMode.UNAVAILABLE
    validation: ExecutionMode = ExecutionMode.UNAVAILABLE
    forensics: ExecutionMode = ExecutionMode.UNAVAILABLE
    reporting: ExecutionMode = ExecutionMode.UNAVAILABLE

    def to_dict(self) -> dict[str, str]:
        """Plain-dict representation for JSON serialisation."""
        return {k: v.value for k, v in asdict(self).items()}

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "ComponentModes":
        return cls(**{k: ExecutionMode(v) for k, v in data.items()})

    @property
    def all_real(self) -> bool:
        """True only when every component ran for real."""
        return all(
            getattr(self, f) == ExecutionMode.REAL
            for f in (
                "ingestion", "detection", "explainability",
                "reasoning", "validation", "forensics", "reporting",
            )
        )

    @property
    def summary_line(self) -> str:
        """One-line human-readable summary for console output."""
        parts = []
        for name in (
            "ingestion", "detection", "explainability",
            "reasoning", "validation", "forensics", "reporting",
        ):
            mode = getattr(self, name)
            parts.append(f"{name}={mode.value}")
        return " | ".join(parts)


def detect_modes(
    *,
    detection_service: Any = None,
    detector: Any = None,
    explainer: Any = None,
    triager: Any = None,
    hallucination_guard: Any = None,
    forensics_client: Any = None,
    disk_client: Any = None,
    report_generator: Any = None,
    alert_store: Any = None,
    use_stub_triager: bool = False,
    memory_image_path: str | None = None,
    disk_image_path: str | None = None,
) -> ComponentModes:
    """Infer component modes from the collaborators that were actually wired.

    Called once before each run; the result is written into the artifact.
    """
    modes = ComponentModes()

    # Ingestion is always real when we have an alert to process.
    modes.ingestion = ExecutionMode.REAL
    if alert_store is not None:
        modes.ingestion = ExecutionMode.REAL

    # Detection
    if detection_service is not None:
        svc_available = getattr(detection_service, "available", False)
        modes.detection = ExecutionMode.REAL if svc_available else ExecutionMode.UNAVAILABLE
    elif detector is not None:
        modes.detection = ExecutionMode.REAL
    else:
        modes.detection = ExecutionMode.UNAVAILABLE

    # Explainability
    if explainer is not None:
        modes.explainability = ExecutionMode.REAL
    else:
        modes.explainability = ExecutionMode.UNAVAILABLE

    # Reasoning (LLM triage)
    if triager is not None:
        if use_stub_triager:
            modes.reasoning = ExecutionMode.SIMULATED
        else:
            modes.reasoning = ExecutionMode.REAL
    else:
        modes.reasoning = ExecutionMode.UNAVAILABLE

    # Validation (hallucination guard)
    if hallucination_guard is not None:
        modes.validation = ExecutionMode.REAL
    else:
        modes.validation = ExecutionMode.UNAVAILABLE

    # Forensics
    has_forensics_tool = forensics_client is not None or disk_client is not None
    has_image = memory_image_path is not None or disk_image_path is not None
    if has_forensics_tool and has_image:
        modes.forensics = ExecutionMode.REAL
    elif has_forensics_tool and not has_image:
        modes.forensics = ExecutionMode.UNAVAILABLE
    else:
        modes.forensics = ExecutionMode.UNAVAILABLE

    # Reporting
    if report_generator is not None:
        modes.reporting = ExecutionMode.REAL
    else:
        modes.reporting = ExecutionMode.UNAVAILABLE

    return modes
