"""Conflict model — audit record produced by the hallucination guard.

``HallucinationGuard`` (src/reasoning/hallucination_guard.py) cross-checks
the primary LLM's triage verdict against the CNN/LSTM detection layer's
classification for the same alert, and independently re-checks every
extracted IOC against the source data the LLM was given. The result of
that check — agreement, conflict, or "can't tell" — is captured here,
along with the full prompt/response pair that produced the triage
verdict, so a disagreement is fully auditable after the fact.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from .threat_classification import ModelFamily
from .triage_result import TriageVerdict


class ConflictStatus(str, Enum):
    """Outcome of comparing the LLM triage verdict against the ML
    detection-layer classification for the same alert."""

    AGREEMENT = "agreement"  # LLM and ML model both call it malicious, or both call it benign
    CONFLICT = "conflict"  # LLM and ML model disagree — needs analyst review
    INSUFFICIENT_DATA = "insufficient_data"  # LLM verdict was insufficient_data — not comparable


class SecondaryValidationVerdict(str, Enum):
    """Which side the secondary validator model sided with, when a
    primary-vs-ML conflict triggers a secondary confirmation call."""

    AGREES_WITH_LLM = "agrees_with_llm"
    AGREES_WITH_ML = "agrees_with_ml"
    INCONCLUSIVE = "inconclusive"


class SecondaryValidation(BaseModel):
    """Result of passing the primary LLM's reasoning to a second,
    independent model for confirmation (AC: "Secondary LLM validation:
    pass LLM reasoning to Llama 3.3 for confirmation")."""

    model_name: str = Field(..., description="Name of the secondary validator model used")
    verdict: SecondaryValidationVerdict
    confidence: float = Field(..., ge=0.0, le=1.0)
    reasoning: str = Field(..., description="The secondary model's own justification")


class HallucinatedIOC(BaseModel):
    """An IOC the primary LLM extracted whose value could not be found
    anywhere in the alert/log/context data it was given."""

    ioc_type: str
    value: str
    reason: str = "value not found in supplied alert, log, or context data"


class ConflictRecord(BaseModel):
    """A single hallucination-guard check result for one alert's triage.

    Persisted (via ``ConflictStore``) whenever ``status`` is not
    ``AGREEMENT`` or any hallucinated IOCs were found — this is the audit
    trail an analyst reviews when the guard flags something. ``triage_prompt``
    / ``triage_response`` are always the full text sent to and received
    from the primary LLM (AC: "Log all conflicts with full prompt +
    response for audit").
    """

    id: str = Field(..., description="Unique ID for this guard check")
    alert_id: str

    status: ConflictStatus

    llm_verdict: TriageVerdict
    llm_confidence: float = Field(..., ge=0.0, le=1.0)
    llm_says_malicious: Optional[bool] = Field(
        default=None,
        description="True/False if the LLM verdict maps to malicious/benign; "
        "None when the verdict was insufficient_data",
    )

    ml_model_family: ModelFamily
    ml_predicted_class: str
    ml_confidence: float = Field(..., ge=0.0, le=1.0)
    ml_says_malicious: bool

    hallucinated_iocs: list[HallucinatedIOC] = Field(default_factory=list)

    secondary_validation: Optional[SecondaryValidation] = Field(
        default=None,
        description="llama3.2 secondary validation result (runs when a conflict is detected)",
    )
    antares_validation: Optional[SecondaryValidation] = Field(
        default=None,
        description="Antares-350M secondary validation result (runs in parallel with llama3.2 when available)",
    )

    audit_persisted: Optional[bool] = Field(
        default=None,
        description="True once written to ConflictStore; False if the write failed; None if not attempted",
    )
    audit_error: Optional[str] = Field(default=None, description="Why the audit write failed, if it did")

    triage_prompt: str = Field(..., description="Full prompt sent to the primary LLM, for audit")
    triage_response: str = Field(..., description="Full raw response from the primary LLM, for audit")

    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
