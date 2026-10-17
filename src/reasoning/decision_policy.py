"""Fail-safe resolution of LLM, ML and guard evidence into one triage decision (issue #135).

Every disagreement or failure mode has an explicit, tested outcome, and none
of them can silently become ``benign``:

====================================  =========================================
Situation                             Final decision
====================================  =========================================
LLM output missing (not run)          ``insufficient_data``, needs review
LLM timeout / unavailable             ``insufficient_data``, needs review
Invalid JSON / schema failure         ``insufficient_data``, needs review
Missing ML result                     LLM verdict stands; flagged uncorroborated
ML benign, LLM escalate/monitor       LLM verdict (more severe side), needs review
ML malicious, LLM benign              ``escalate``, needs review -- or ``monitor``
                                      if the secondary validator independently
                                      sides with the LLM (never ``benign``)
LLM ``insufficient_data``             ``insufficient_data`` (no comparison)
Unsupported (hallucinated) IOC        needs review; a benign verdict becomes
                                      ``monitor``
Secondary validator disagrees         recorded; it can only raise severity,
                                      never clear an alert
ConflictStore write failure           decision unchanged, needs review, the
                                      audit failure is reported
====================================  =========================================

``needs_review`` decisions are never cheap-pathed past forensics by
:func:`src.orchestration.graph.route_after_reason`.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.models.conflict import ConflictRecord, ConflictStatus, SecondaryValidationVerdict
from src.models.triage_result import IOCSupport, TriageResult, TriageVerdict

_SEVERITY_ORDER = {
    TriageVerdict.BENIGN: 0,
    TriageVerdict.INSUFFICIENT_DATA: 1,
    TriageVerdict.MONITOR: 2,
    TriageVerdict.ESCALATE: 3,
}


class FailureKind(str, Enum):
    NOT_RUN = "llm_not_run"
    TIMEOUT = "llm_timeout"
    UNAVAILABLE = "llm_unavailable"
    INVALID_OUTPUT = "llm_invalid_output"
    ERROR = "llm_step_error"


class TriageDecision(BaseModel):
    """What the investigation acts on after combining all evidence."""

    final_verdict: TriageVerdict
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    llm_verdict: Optional[TriageVerdict] = None
    ml_says_malicious: Optional[bool] = None
    needs_review: bool = False
    reasons: list[str] = Field(default_factory=list)
    failure: Optional[FailureKind] = None
    unsupported_iocs: int = 0
    audit_persisted: Optional[bool] = None

    @property
    def is_benign(self) -> bool:
        return self.final_verdict is TriageVerdict.BENIGN


def classify_failure(exc: BaseException | None) -> FailureKind:
    """Map an exception raised while producing a triage verdict to a failure kind."""
    from src.reasoning.llm_client import LLMClientError, LLMTimeoutError
    from src.reasoning.triage import TriageError

    seen: set[int] = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, LLMTimeoutError):
            return FailureKind.TIMEOUT
        if isinstance(current, LLMClientError):
            return FailureKind.UNAVAILABLE
        if isinstance(current, TriageError):
            return FailureKind.INVALID_OUTPUT
        current = current.__cause__ or current.__context__
    return FailureKind.ERROR if exc is not None else FailureKind.NOT_RUN


def _ml_malicious(ml: Any) -> Optional[bool]:
    if ml is None:
        return None
    predicted = ml.get("predicted_class") if isinstance(ml, dict) else getattr(ml, "predicted_class", None)
    if predicted is None:
        return None
    return str(predicted).strip().lower() != "benign"


def resolve_triage(
    triage: TriageResult | dict | None,
    ml_classification: Any = None,
    conflict: ConflictRecord | dict | None = None,
    *,
    failure: BaseException | FailureKind | None = None,
) -> TriageDecision:
    """Combine the LLM verdict, the ML result and the guard record fail-safely."""
    if triage is None:
        kind = failure if isinstance(failure, FailureKind) else classify_failure(failure)
        return TriageDecision(
            final_verdict=TriageVerdict.INSUFFICIENT_DATA,
            needs_review=True,
            failure=kind,
            ml_says_malicious=_ml_malicious(ml_classification),
            reasons=[f"no valid LLM verdict ({kind.value}); not treated as benign"],
        )

    result = triage if isinstance(triage, TriageResult) else TriageResult.model_validate(triage)
    record = conflict if (conflict is None or isinstance(conflict, ConflictRecord)) else ConflictRecord.model_validate(conflict)

    verdict = result.verdict
    reasons: list[str] = []
    needs_review = False
    ml_bad = _ml_malicious(ml_classification)

    if verdict is TriageVerdict.INSUFFICIENT_DATA:
        reasons.append("LLM reported insufficient data")
        needs_review = True
    elif ml_bad is None:
        reasons.append("no ML result to corroborate the LLM verdict")
    else:
        llm_bad = verdict is not TriageVerdict.BENIGN
        if llm_bad and not ml_bad:
            needs_review = True
            reasons.append(f"conflict: ML benign, LLM {verdict.value}; keeping the more severe verdict")
        elif ml_bad and not llm_bad:
            needs_review = True
            secondary = record.secondary_validation if record is not None else None
            if (
                secondary is not None
                and secondary.verdict is SecondaryValidationVerdict.AGREES_WITH_LLM
                and secondary.confidence >= 0.8
            ):
                verdict = TriageVerdict.MONITOR
                reasons.append("conflict: ML malicious, LLM benign; secondary validator sided with LLM -> monitor, not benign")
            else:
                verdict = TriageVerdict.ESCALATE
                reasons.append("conflict: ML malicious, LLM benign; unresolved conflict escalated")

    if record is not None:
        if record.status is ConflictStatus.CONFLICT:
            needs_review = True
        secondary = record.secondary_validation
        if secondary is not None and secondary.verdict is SecondaryValidationVerdict.AGREES_WITH_ML and ml_bad:
            if _SEVERITY_ORDER[verdict] < _SEVERITY_ORDER[TriageVerdict.ESCALATE]:
                verdict = TriageVerdict.ESCALATE
                reasons.append("secondary validator sided with the ML detection -> escalate")
        if record.audit_persisted is False:
            needs_review = True
            reasons.append(f"conflict audit record was not persisted: {record.audit_error}")

    unsupported = [a for a in result.ioc_assessments if a.support is IOCSupport.UNSUPPORTED]
    hallucinated = len(unsupported) or (len(record.hallucinated_iocs) if record is not None else 0)
    if hallucinated:
        needs_review = True
        reasons.append(f"{hallucinated} IOC(s) claimed as observed are absent from the evidence")
        if verdict is TriageVerdict.BENIGN:
            verdict = TriageVerdict.MONITOR
            reasons.append("benign verdict with unsupported IOCs downgraded to monitor")

    return TriageDecision(
        final_verdict=verdict,
        confidence=result.confidence,
        llm_verdict=result.verdict,
        ml_says_malicious=ml_bad,
        needs_review=needs_review,
        reasons=reasons,
        unsupported_iocs=hallucinated,
        audit_persisted=record.audit_persisted if record is not None else None,
    )
