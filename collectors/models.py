from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class LogSource(str, Enum):
    JOURNALCTL = "journalctl"
    OSQUERY = "osquery"
    REPLAY = "replay"


class LogEvent(BaseModel):
    """Unified structured log event emitted by every collector."""

    id: uuid.UUID = Field(default_factory=uuid.uuid4)
    source: LogSource
    host: str
    timestamp: datetime
    event_type: str  # e.g. "syslog", "process", "network"
    message: str
    severity: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @staticmethod
    def now() -> datetime:
        return datetime.now(timezone.utc)
