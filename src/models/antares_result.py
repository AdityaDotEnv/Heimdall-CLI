"""AntaresResult model — outcome of one Antares-350M vulnerability
localization agent run (src.reasoning.antares_client.AntaresClient).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field


class AntaresToolCall(BaseModel):
    """One terminal command Antares issued during an investigation,
    including whether the sandbox executed or rejected it."""

    command: str
    exit_code: Optional[int] = None
    output: str = ""
    rejected_reason: Optional[str] = Field(
        default=None, description="Set if the sandbox refused to run this command, instead of executing it"
    )


class AntaresResult(BaseModel):
    """Result of asking Antares-350M to localize a described vulnerability
    within a target repository."""

    cwe_id: str = Field(..., description="CWE identifier the investigation was scoped to")

    vulnerable_files: list[str] = Field(
        default_factory=list, description="Files Antares identified as containing the vulnerability"
    )
    reasoning: Optional[str] = Field(default=None, description="Antares' stated reasoning for its verdict")

    terminated_reason: str = Field(
        ...,
        description=(
            "Why the agent loop stopped: 'submitted_vulnerable', "
            "'submitted_no_vulnerability', 'max_calls_exceeded', "
            "'malformed_output', or 'max_turns_exceeded'"
        ),
    )
    terminal_calls_used: int = Field(default=0, description="Number of terminal commands actually executed")
    tool_calls: list[AntaresToolCall] = Field(
        default_factory=list, description="Full audit log of terminal commands issued during the run"
    )

    model_name: Optional[str] = Field(default=None, description="Ollama model tag used for this run")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
