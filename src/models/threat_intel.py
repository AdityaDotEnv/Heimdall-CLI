"""ThreatIntelResult model — output of the threat intelligence enrichment
layer (src/threat_intel/). See DESIGN.md: this is the only intentional
outbound-to-third-party call the system makes, and can be disabled entirely
via TI_ENABLED=false.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class IndicatorType(str, Enum):
    IP = "ip"
    URL = "url"
    HASH = "hash"


class Verdict(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class SourceResult(BaseModel):
    """A single provider's raw contribution to a ThreatIntelResult."""

    source: str = Field(..., description="Name of the TI provider, e.g. 'abuseipdb'")
    verdict: Verdict = Field(default=Verdict.UNKNOWN)
    score: float | None = Field(
        default=None, ge=0.0, le=100.0, description="Provider-native score, normalised to 0-100"
    )
    raw: dict = Field(default_factory=dict, description="Raw provider response, for forensic traceability")
    error: str | None = Field(default=None, description="Set if this source failed or was skipped")


class ThreatIntelResult(BaseModel):
    """Aggregated enrichment result for a single indicator of compromise."""

    indicator: str = Field(..., description="The IOC value queried (IP, URL, or hash)")
    indicator_type: IndicatorType

    verdict: Verdict = Field(default=Verdict.UNKNOWN, description="Aggregated verdict across all sources")
    score: float = Field(default=0.0, ge=0.0, le=100.0, description="Aggregated 0-100 malicious score")

    sources: list[SourceResult] = Field(default_factory=list, description="Per-provider results")

    cache_hit: bool = Field(default=False, description="True if this result was served from cache")
    queried_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
