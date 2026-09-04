"""CampaignCorrelation model — output of the cross-alert correlation step of
the LLM reasoning layer (Milestone 4). Answers a narrower question than the
full triage verdict: given an alert and its recent history of related
alerts (same source IP / user / host), does this look like a single
multi-stage campaign rather than isolated, unrelated events?
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field


class CampaignCorrelation(BaseModel):
    """Result of asking the LLM whether a set of related alerts forms a
    campaign (a coordinated, multi-stage attack chain)."""

    alert_id: str = Field(..., description="ID of the Alert this correlation was run for")

    campaign_flag: bool = Field(
        ..., description="True if the LLM judged the related alerts to form a single campaign"
    )
    related_alert_ids: list[str] = Field(
        default_factory=list,
        description="IDs of related alerts the LLM considered part of the same campaign",
    )

    reasoning: str | None = Field(
        default=None, description="LLM's stated reasoning for the verdict, if provided"
    )

    model_name: str | None = Field(default=None, description="Ollama model tag used to produce this verdict")
    context_alert_count: int = Field(
        default=0, description="Number of related alerts that were included in the context window"
    )

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
