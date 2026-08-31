"""Alert model — a normalised representation of a SIEM alert (e.g. from Wazuh)."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    """Normalised severity bucket. SIEM-native numeric levels are mapped into
    these buckets at ingestion time (see src/wazuh/client.py)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Alert(BaseModel):
    """A single normalised security alert.

    Field names are SIEM-agnostic where possible; `raw_log` / `full_log`
    preserve the original payload for forensic traceability.
    """

    id: str = Field(..., description="Unique alert ID from the source SIEM")
    ts: datetime = Field(..., description="Timestamp the event occurred, as reported by the SIEM")
    ingested_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp this alert was ingested into our system",
    )

    severity: Severity = Field(..., description="Normalised severity bucket")
    severity_raw: Optional[int] = Field(
        default=None, description="Original numeric severity/level from the source SIEM"
    )

    rule_id: Optional[str] = Field(default=None, description="SIEM rule ID that fired")
    rule_description: Optional[str] = Field(default=None, description="Human-readable rule description")

    agent_id: Optional[str] = Field(default=None, description="ID of the monitored host/agent that generated this alert")
    agent_name: Optional[str] = Field(default=None, description="Hostname of the monitored agent")

    source_ip: Optional[str] = Field(default=None, description="Source IP address, if applicable")
    dest_ip: Optional[str] = Field(default=None, description="Destination IP address, if applicable")

    user: Optional[str] = Field(
        default=None,
        description="Username associated with the event (e.g. SSH login target), if applicable",
    )

    decoder: Optional[str] = Field(default=None, description="Name of the log decoder that parsed this event")
    location: Optional[str] = Field(default=None, description="Log file / source location on the monitored host")

    mitre_tactics: list[str] = Field(default_factory=list, description="MITRE ATT&CK tactic IDs, if mapped")
    mitre_techniques: list[str] = Field(default_factory=list, description="MITRE ATT&CK technique IDs, if mapped")

    raw_log: Optional[str] = Field(default=None, description="Raw single-line log entry as received")
    full_log: Optional[dict[str, Any]] = Field(default=None, description="Full structured JSON payload from the SIEM")

    source: str = Field(default="wazuh", description="Which SIEM/source system this alert came from")

    @field_validator("id")
    @classmethod
    def id_must_not_be_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Alert.id must not be blank")
        return v

    model_config = {
        "str_strip_whitespace": True,
    }
