"""TriageResult model — structured output of the LLM chain-of-thought triage.

This is the Pydantic schema that every LLM triage response is validated
against.
``extracted_iocs`` is an intentional additional field — IOC extraction is
one of the four required triage stages, so the structured output needs
somewhere to return them.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class TriageVerdict(str, Enum):
    """Triage-level verdict for an alert.

    Distinct from ``threat_intel.Verdict`` (malicious/suspicious/benign/unknown)
    which answers "is this IOC bad?" — ``TriageVerdict`` answers "should a SOC
    analyst look at this alert?"
    """

    ESCALATE = "escalate"  # needs immediate human analyst attention
    MONITOR = "monitor"  # not immediately dangerous, keep tracking
    BENIGN = "benign"  # false positive / expected behaviour
    INSUFFICIENT_DATA = "insufficient_data"  # cannot determine from available data


class ExtractedIOC(BaseModel):
    """An indicator of compromise extracted by the LLM from the supplied data.

    The triage prompt explicitly instructs the model to only report IOCs
    whose values are present in the supplied alert, alert history, or log
    data — never to invent, infer, or fabricate IOCs.
    """

    ioc_type: str = Field(
        ...,
        description="Type of IOC: ip, domain, url, hash, file_path, username, email",
    )
    value: str = Field(..., description="The IOC value exactly as it appears in the source data")
    context: Optional[str] = Field(
        default=None,
        description="Where/how this IOC was found in the source data",
    )


class TriageResult(BaseModel):
    """Validated structured output from the LLM triage reasoning.

    Every LLM triage response is parsed and validated against this model
    via ``model_validate()``.  Validation failures trigger a format retry
    (up to 2 retries).
    """

    verdict: TriageVerdict = Field(..., description="Triage verdict for the alert")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Model confidence in the verdict, 0.0–1.0",
    )
    reasoning_steps: list[str] = Field(
        ...,
        description=(
            "Concise, auditable, evidence-based reasoning steps summarising "
            "the evidence used to reach the verdict"
        ),
    )
    recommended_actions: list[str] = Field(
        ...,
        description="Recommended next steps for the SOC analyst",
    )
    extracted_iocs: list[ExtractedIOC] = Field(
        default_factory=list,
        description="IOCs extracted from the supplied alert/log data (never fabricated)",
    )
    raw_prompt: Optional[str] = Field(
        default=None,
        exclude=True,
        description="The raw prompt string sent to the LLM",
    )
    raw_response: Optional[str] = Field(
        default=None,
        exclude=True,
        description="The raw response string returned by the LLM",
    )
    input_text: Optional[str] = Field(
        default=None,
        exclude=True,
        description="The raw text supplied to the LLM for IOC grounding",
    )
