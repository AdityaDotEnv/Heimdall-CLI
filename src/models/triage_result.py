"""TriageResult model — structured output of the LLM chain-of-thought triage.

This is the Pydantic schema that every LLM triage response is validated
against.
``extracted_iocs`` is an intentional additional field — IOC extraction is
one of the four required triage stages, so the structured output needs
somewhere to return them.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal, Optional

from src.models.mitre import MitreMapping
from pydantic import BaseModel, Field, field_validator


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


class IOCSupport(str, Enum):
    """Grounding classification of one IOC (set by the application, never by the LLM).

    ``supported``   the value occurs (as a whole token) in the supplied evidence;
                    ``evidence_refs`` names where.
    ``inferred``    the model declared it inferred (``basis="inferred"``) and it is
                    not in the evidence. Kept, but never presented as observed.
    ``unsupported`` the model claimed it was observed but it is not in the evidence
                    -- a hallucination.
    """

    SUPPORTED = "supported"
    INFERRED = "inferred"
    UNSUPPORTED = "unsupported"


IOC_TYPES = ("ip", "domain", "url", "hash", "file_path", "username", "email", "process", "port")


class ExtractedIOC(BaseModel):
    """An indicator of compromise extracted by the LLM from the supplied data.

    The triage prompt explicitly instructs the model to only report IOCs
    whose values are present in the supplied alert, alert history, or log
    data — never to invent, infer, or fabricate IOCs.  ``basis`` lets the
    model say an indicator is a deduction rather than an observation;
    ``support`` and ``evidence_refs`` are filled in by
    :mod:`src.reasoning.ioc_grounding`, not trusted from the model.
    """

    ioc_type: str = Field(
        ...,
        min_length=1,
        description="Type of IOC: ip, domain, url, hash, file_path, username, email, process, port",
    )
    value: str = Field(..., min_length=1, description="The IOC value exactly as it appears in the source data")
    context: Optional[str] = Field(
        default=None,
        description="Where/how this IOC was found in the source data",
    )
    basis: Literal["observed", "inferred"] = Field(
        default="observed",
        description="Model's own claim: observed in the data, or inferred from it",
    )
    support: Optional[IOCSupport] = Field(
        default=None,
        description="Grounding result assigned by the application (supported/inferred/unsupported)",
    )
    evidence_refs: list[str] = Field(
        default_factory=list,
        description="Evidence sources containing the value (e.g. 'alert.source_ip', 'log_entries[2]')",
    )

    @field_validator("value", "ioc_type")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


class EvidenceFinding(BaseModel):
    """A decision-relevant observation tied to the evidence it rests on."""

    statement: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(
        default_factory=list,
        description="Evidence sources the statement is based on (validated against the supplied evidence)",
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
        allow_inf_nan=False,
        description="Model confidence in the verdict, 0.0–1.0",
    )
    reasoning_steps: list[str] = Field(
        ...,
        min_length=1,
        description=(
            "Concise, auditable, evidence-based reasoning steps summarising "
            "the evidence used to reach the verdict"
        ),
    )
    recommended_actions: list[str] = Field(
        ...,
        description="Recommended next steps for the SOC analyst",
    )
    mitre: "MitreMapping" = Field(
        default_factory=lambda: MitreMapping(reason="no ATT&CK mapping attempted"),
        description=(
            "ATT&CK mapping for this verdict. Technique IDs the model cited "
            "are validated before they land here; rejected ones are kept in "
            "`mitre.rejected_techniques` rather than dropped, because a model "
            "inventing ATT&CK IDs is a measurable hallucination signal."
        ),
    )

    extracted_iocs: list[ExtractedIOC] = Field(
        default_factory=list,
        description=(
            "IOCs extracted from the supplied alert/log data. After grounding this holds only "
            "``supported`` IOCs, so it can be treated as directly observed evidence."
        ),
    )
    findings: list[EvidenceFinding] = Field(
        default_factory=list,
        description="Evidence-backed findings (each with evidence references)",
    )
    assumptions: list[str] = Field(
        default_factory=list,
        description="Statements the model relied on that are not backed by supplied evidence",
    )
    hypotheses: list[str] = Field(
        default_factory=list,
        description="Possible explanations the model considered but could not confirm",
    )
    inferred_iocs: list[ExtractedIOC] = Field(
        default_factory=list,
        description="IOCs the model declared inferred and that are absent from the evidence",
    )
    ioc_assessments: list[ExtractedIOC] = Field(
        default_factory=list,
        description="Every IOC the model returned, with its grounding classification (audit trail)",
    )
    @field_validator("reasoning_steps")
    @classmethod
    def _steps_not_blank(cls, steps: list[str]) -> list[str]:
        if any(not str(step).strip() for step in steps):
            raise ValueError("reasoning_steps must not contain blank entries")
        return steps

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
