"""ForensicReport model — output of the forensic investigation layer
(Volatility3, Autopsy-CLI), tying findings back to the originating alert."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from src.models.mitre import MitreMapping
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator


class InvestigationStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETE = "complete"
    FAILED = "failed"


class IOC(BaseModel):
    """A single indicator of compromise found during investigation."""

    ioc_type: str = Field(..., description="e.g. 'ip', 'domain', 'hash', 'process', 'registry_key'")
    value: str
    context: str | None = Field(default=None, description="Where/how this IOC was found")


class AttackPhase(str, Enum):
    """Where an event sits in the attack lifecycle.

    A deliberately coarse subset of the MITRE ATT&CK tactics -- the four
    phases an analyst reconstructs a timeline to answer: how did they get
    in, what did they run, how did they stay, and what did they take.
    Anything that cannot be attributed with confidence stays UNKNOWN rather
    than being guessed into a phase.
    """

    INITIAL_ACCESS = "initial_access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    EXFILTRATION = "exfiltration"
    UNKNOWN = "unknown"


# Order the phases are expected to occur in; UNKNOWN sorts last.
PHASE_ORDER: tuple[AttackPhase, ...] = (
    AttackPhase.INITIAL_ACCESS,
    AttackPhase.EXECUTION,
    AttackPhase.PERSISTENCE,
    AttackPhase.EXFILTRATION,
    AttackPhase.UNKNOWN,
)


class TimelineEvent(BaseModel):
    """A single event in the reconstructed forensic timeline.

    ``timestamp`` is always timezone-aware UTC. Sources report time in wildly
    different epochs (Unix seconds, Windows FILETIME, Chrome's 1601-based
    microseconds), so normalisation happens at ingest -- see
    src/forensics/timeline.py -- and never on read.
    """

    timestamp: datetime
    description: str
    source_tool: str = Field(..., description="e.g. 'volatility3', 'autopsy-cli'")
    phase: AttackPhase = Field(
        default=AttackPhase.UNKNOWN, description="Attack-lifecycle phase this event was attributed to"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Source-specific fields kept for traceability back to the raw artefact"
    )

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_utc(cls, value: datetime) -> datetime:
        """Reject naive datetimes rather than silently assuming a zone.

        A timeline that mixes zones is worse than no timeline, and a naive
        value is indistinguishable from one that was never converted.
        """
        if value.tzinfo is None:
            raise ValueError("TimelineEvent.timestamp must be timezone-aware UTC")
        return value.astimezone(timezone.utc)


class ForensicReport(BaseModel):
    """Result of a forensic investigation triggered by an alert.

    ``exec_summary`` was named ``summary`` before the reporting layer landed;
    the old name is still accepted on input so existing callers keep working.
    """

    model_config = ConfigDict(populate_by_name=True)

    report_id: str = Field(..., description="Unique ID for this report")
    alert_id: str = Field(..., description="ID of the Alert that triggered this investigation")

    investigator: str = Field(..., description="'llm-agent' or a human analyst identifier")
    status: InvestigationStatus = Field(default=InvestigationStatus.PENDING)

    memory_image_path: str | None = Field(default=None, description="Path to the acquired memory image, if any")
    disk_image_path: str | None = Field(default=None, description="Path to the acquired disk image, if any")

    volatility_plugins_run: list[str] = Field(
        default_factory=list, description="Volatility3 plugins executed, e.g. ['windows.pslist', 'windows.netscan']"
    )

    findings: list[str] = Field(default_factory=list, description="Human-readable findings, one per item")
    iocs: list[IOC] = Field(default_factory=list, description="Indicators of compromise discovered")
    timeline: list[TimelineEvent] = Field(default_factory=list, description="Reconstructed event timeline")

    exec_summary: str | None = Field(
        default=None,
        validation_alias=AliasChoices("exec_summary", "summary"),
        description="LLM- or analyst-authored executive summary of the investigation",
    )
    recommendations: list[str] = Field(
        default_factory=list, description="Concrete remediation steps an analyst should take next"
    )

    mitre: "MitreMapping" = Field(
        default_factory=lambda: MitreMapping(reason="no ATT&CK mapping attempted"),
        description=(
            "ATT&CK coverage for the whole incident, merged from the alert's "
            "own tags, the detector classification and the validated triage "
            "citations."
        ),
    )

    def kill_chain(self) -> list[str]:
        """The incident's tactics in kill-chain order, ready to print.

        Ordering by the kill chain rather than by when each detector fired is
        what makes this readable as an attack narrative: an analyst sees
        initial access before exfiltration even if the exfiltration alert
        arrived first.
        """
        from src.mitre.mapping import kill_chain_summary

        return kill_chain_summary(self.mitre.tactics)
    confidence_score: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="How well the evidence supports the summary: 0 = no corroboration, 1 = fully corroborated",
    )

    # --- Evidence validation (Phase 1 / Phase 6) ---
    evidence_tier: str = Field(
        default="real-image",
        description=(
            "How the evidence was obtained: 'synthetic-schema', "
            "'fixture-real-output', or 'real-image'"
        ),
    )
    finding_provenance: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Per-finding provenance records (see src.forensics.evidence.FindingProvenance)",
    )

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = Field(default=None)
