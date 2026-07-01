"""ForensicReport model — output of the forensic investigation layer
(Volatility3, Autopsy-CLI), tying findings back to the originating alert."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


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


class TimelineEvent(BaseModel):
    """A single event in the reconstructed forensic timeline."""

    timestamp: datetime
    description: str
    source_tool: str = Field(..., description="e.g. 'volatility3', 'autopsy-cli'")


class ForensicReport(BaseModel):
    """Result of a forensic investigation triggered by an alert."""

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

    summary: str | None = Field(default=None, description="LLM- or analyst-authored summary of the investigation")

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = Field(default=None)
