"""TrendAlert — a proactive warning raised from patterns across many alerts.

Distinct from ``Alert`` (something happened) and ``TriageResult`` (is this one
alert worth an analyst's time).  A TrendAlert answers a third question: given
how traffic has moved over the last day, what should the team expect next.
Nothing here corresponds to a single event, which is why it carries windows
and statistics rather than a source log line.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class TrendSeverity(str, Enum):
    """How far outside normal a trend sits.

    Graded by how far the observed volume exceeds the threshold, not by the
    raw count: fifty alerts is unremarkable on a busy estate and alarming on
    a quiet one.
    """

    INFO = "info"  # notable, no action implied
    ELEVATED = "elevated"  # worth a look this shift
    HIGH = "high"  # investigate now
    CRITICAL = "critical"  # likely active campaign


class WindowStats(BaseModel):
    """Aggregate statistics for one sliding window."""

    window: str = Field(..., description="Window label, e.g. '1h', '6h', '24h'")
    window_seconds: int = Field(..., gt=0)
    started_at: datetime = Field(..., description="Inclusive start of the window, UTC")
    ended_at: datetime = Field(..., description="Exclusive end of the window, UTC")

    entity_count: int = Field(..., ge=0, description="Distinct source IPs seen in this window")
    total_alerts: int = Field(..., ge=0)
    mean: float = Field(..., ge=0.0, description="Mean alert volume per source IP")
    stdev: float = Field(..., ge=0.0, description="Population standard deviation of that volume")
    threshold: float = Field(..., description="mean + k*stdev; volumes above this are anomalous")

    @field_validator("started_at", "ended_at")
    @classmethod
    def must_be_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware UTC")
        return value.astimezone(timezone.utc)


class EntityVolume(BaseModel):
    """One source IP's volume within one window, and how far out it sits."""

    entity: str = Field(..., description="The source IP this volume belongs to")
    window: str
    count: int = Field(..., ge=0)
    z_score: float = Field(
        ...,
        description="Standard deviations above the window mean; 0.0 when the window has no spread",
    )
    exceeds_threshold: bool
    sample_alert_ids: list[str] = Field(
        default_factory=list, description="A few contributing alert IDs, for traceability"
    )


class WatchlistEntry(BaseModel):
    """An indicator the team should watch, with the reason it was chosen."""

    indicator_type: str = Field(..., description="'ip' or 'domain'")
    value: str
    reason: str = Field(..., description="Why this indicator earned a place on the watchlist")
    observed_count: int = Field(default=0, ge=0)


class TrendAlert(BaseModel):
    """A proactive alert raised from aggregate behaviour, not a single event."""

    id: str = Field(..., description="Unique ID for this trend alert")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    severity: TrendSeverity
    title: str = Field(..., description="One-line summary an analyst can triage from")

    windows: list[WindowStats] = Field(default_factory=list)
    anomalies: list[EntityVolume] = Field(
        default_factory=list, description="Entities that exceeded their window threshold"
    )
    watchlist: list[WatchlistEntry] = Field(
        default_factory=list, description="IPs and domains recommended for monitoring"
    )

    narrative: str | None = Field(
        default=None, description="LLM answer to what the team should anticipate; None if unavailable"
    )
    notes: list[str] = Field(
        default_factory=list,
        description="Caveats about the analysis itself, e.g. a window too sparse to judge",
    )

    @field_validator("generated_at")
    @classmethod
    def generated_at_must_be_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("generated_at must be timezone-aware UTC")
        return value.astimezone(timezone.utc)

    @property
    def anomalous_entities(self) -> list[str]:
        """Distinct source IPs that tripped a threshold, worst first."""
        ordered = sorted(self.anomalies, key=lambda a: a.z_score, reverse=True)
        seen: list[str] = []
        for anomaly in ordered:
            if anomaly.entity not in seen:
                seen.append(anomaly.entity)
        return seen
