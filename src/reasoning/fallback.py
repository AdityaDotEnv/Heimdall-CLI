"""Fallback routing to Cisco-Antares-350M (issue #157, QoL#6).

When the primary reasoning model is unsure or unavailable, ask a second model
instead of acting on a weak answer. The policy is a threshold on the primary's
reported confidence, defaulting to 80%.

## What that confidence number actually is

**It is the primary model's own claim about itself, not a calibrated
probability.** The triage prompt asks for ``"confidence": <float 0.0-1.0>`` and
the model fills it in; nothing measures it against outcomes, and nothing in
this repository has ever validated it. An LLM reporting 0.9 is reporting a
token, not a 90% long-run hit rate.

That is why this module treats the threshold as a **routing trigger** and never
as a probability. Crossing it does not mean the verdict is right, and failing it
does not mean the verdict is wrong -- it means "this one is worth a second
opinion", which is a cheap and defensible thing to key a second model call on.
Anything stronger would need calibration work that has not been done, and
``docs/model_fallback.md`` says so.

## What Antares is, and the limit that follows

Antares-350M is a **vulnerability-localization agent**: trained on multi-turn
trajectories that reason in ``<think>`` blocks and issue terminal tool calls to
find which files in a repository are vulnerable to a given CWE. Its native
interface is ``investigate(cwe_id, description)``, not "is this alert
malicious".

So this is a repurposing, exactly as the existing secondary validator already
repurposes it, and the honest consequence is recorded on every result:
:attr:`FallbackAssessment.outside_trained_domain` is True for alert triage. A
350M model answering outside its training domain is a second opinion worth
having when the primary is unsure, and it is not an authority. The renderer says
so in the output rather than leaving a reader to assume otherwise.

## Rules that are enforced, not just intended

* **The fallback's confidence is its own.** The primary's number is never
  copied across. A fallback that produced no confidence reports ``None``.
* **The natural-language text is built by template, not by a model.** No
  second inference translates the structured answer, so nothing can invent a
  field that was not there.
* **The translation is validated against the structured response.** Every
  number and verdict in the rendered text must trace back to a field, and a
  mismatch is reported rather than printed.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)

#: Default routing threshold. A trigger, not a probability -- see the module
#: docstring. 0.80 is the figure the issue specifies.
DEFAULT_FALLBACK_THRESHOLD = 0.80


class FallbackReason(str, Enum):
    """Why the fallback did or did not run. Recorded on every routing decision."""

    NOT_TRIGGERED = "not_triggered"
    DISABLED = "disabled"
    LOW_CONFIDENCE = "low_confidence"
    #: The primary reported no confidence at all. Treated as low rather than
    #: as high: an answer that will not say how sure it is has not earned the
    #: benefit of the doubt.
    NO_CONFIDENCE = "no_confidence"
    PRIMARY_NOT_RUN = "primary_not_run"
    PRIMARY_UNAVAILABLE = "primary_unavailable"
    PRIMARY_TIMEOUT = "primary_timeout"
    PRIMARY_INVALID_OUTPUT = "primary_invalid_output"
    PRIMARY_ERROR = "primary_error"


#: Failure kinds that route to the fallback. Every one of them, because the
#: alternative to a second opinion here is no opinion at all.
_FAILURE_REASONS: dict[str, FallbackReason] = {
    "llm_not_run": FallbackReason.PRIMARY_NOT_RUN,
    "llm_unavailable": FallbackReason.PRIMARY_UNAVAILABLE,
    "llm_timeout": FallbackReason.PRIMARY_TIMEOUT,
    "llm_invalid_output": FallbackReason.PRIMARY_INVALID_OUTPUT,
    "llm_step_error": FallbackReason.PRIMARY_ERROR,
}


@dataclass(frozen=True)
class FallbackPolicy:
    """When to ask the second model."""

    enabled: bool = True
    threshold: float = DEFAULT_FALLBACK_THRESHOLD
    #: Whether a primary failure routes to the fallback, as distinct from low
    #: confidence. Separable because a deployment may want one and not the other.
    on_primary_failure: bool = True

    def __post_init__(self) -> None:
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError(f"threshold must be between 0 and 1, got {self.threshold}")

    @classmethod
    def from_settings(cls, settings: Any) -> "FallbackPolicy":
        return cls(
            enabled=bool(getattr(settings, "llm_fallback_enabled", True)),
            threshold=float(
                getattr(settings, "llm_fallback_confidence_threshold", DEFAULT_FALLBACK_THRESHOLD)
            ),
            on_primary_failure=bool(getattr(settings, "llm_fallback_on_failure", True)),
        )


@dataclass(frozen=True)
class FallbackDecision:
    """The routing decision, with enough detail to audit it."""

    triggered: bool
    reason: FallbackReason
    detail: str
    threshold: float
    primary_confidence: Optional[float] = None
    primary_verdict: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "triggered": self.triggered,
            "reason": self.reason.value,
            "detail": self.detail,
            "threshold": self.threshold,
            "primary_confidence": self.primary_confidence,
            "primary_verdict": self.primary_verdict,
        }


def should_fall_back(
    triage: Any = None,
    *,
    failure: Any = None,
    policy: Optional[FallbackPolicy] = None,
) -> FallbackDecision:
    """Decide whether to ask the fallback model.

    `triage` is a ``TriageResult`` or ``TriageDecision`` (anything exposing a
    verdict and confidence); `failure` is a ``FailureKind`` or an exception.
    Both may be absent, which is itself a reason to fall back.
    """
    policy = policy or FallbackPolicy()
    threshold = policy.threshold

    verdict = _verdict_of(triage)
    confidence = _confidence_of(triage)

    if not policy.enabled:
        return FallbackDecision(
            False, FallbackReason.DISABLED,
            "fallback is disabled by configuration", threshold, confidence, verdict,
        )

    if failure is not None:
        kind = _failure_kind(failure)
        reason = _FAILURE_REASONS.get(kind, FallbackReason.PRIMARY_ERROR)
        if not policy.on_primary_failure:
            return FallbackDecision(
                False, reason,
                f"primary failed ({kind}) but failure routing is disabled",
                threshold, confidence, verdict,
            )
        return FallbackDecision(
            True, reason, f"the primary model failed: {kind}", threshold, confidence, verdict,
        )

    if triage is None:
        return FallbackDecision(
            True, FallbackReason.PRIMARY_NOT_RUN,
            "there is no primary verdict to act on", threshold, None, None,
        )

    if confidence is None:
        # Not treated as high. An answer that will not say how sure it is has
        # not earned the benefit of the doubt.
        return FallbackDecision(
            True, FallbackReason.NO_CONFIDENCE,
            "the primary verdict carries no confidence value", threshold, None, verdict,
        )

    if confidence < threshold:
        return FallbackDecision(
            True, FallbackReason.LOW_CONFIDENCE,
            f"primary confidence {confidence:.0%} is below the {threshold:.0%} threshold",
            threshold, confidence, verdict,
        )

    return FallbackDecision(
        False, FallbackReason.NOT_TRIGGERED,
        f"primary confidence {confidence:.0%} is at or above the {threshold:.0%} threshold",
        threshold, confidence, verdict,
    )


# ── The fallback's answer, normalised ───────────────────────────────────────


#: Verdicts the normalised representation uses. `no_opinion` is a real outcome
#: and the most likely one: a model asked something outside its domain that
#: declines is behaving correctly.
FALLBACK_VERDICTS = ("malicious", "suspicious", "benign", "inconclusive", "no_opinion")


@dataclass
class FallbackAssessment:
    """What the fallback model said, in this system's terms.

    ``structured`` keeps the model's own response verbatim, so the rendered
    text can be checked against it rather than trusted.
    """

    model: str
    verdict: str = "no_opinion"
    #: The fallback's *own* confidence. Never the primary's -- a test asserts
    #: that the primary's number cannot reach this field.
    confidence: Optional[float] = None
    reasoning: str = ""
    structured: dict[str, Any] = field(default_factory=dict)
    #: True when the fallback was asked something outside what it was trained
    #: for. Always true for alert triage with Antares-350M.
    outside_trained_domain: bool = False
    domain_note: str = ""
    ran: bool = False
    failure: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def usable(self) -> bool:
        """Whether this contributed anything a reader should weigh."""
        return self.ran and self.verdict != "no_opinion"

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "reasoning": self.reasoning,
            "structured": self.structured,
            "outside_trained_domain": self.outside_trained_domain,
            "domain_note": self.domain_note,
            "ran": self.ran,
            "failure": self.failure,
            "usable": self.usable,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class RoutingRecord:
    """The whole episode: what the primary said, what was asked next, and why.

    Kept as one object because the issue requires the primary and fallback
    responses to be recorded *separately* -- a single merged verdict loses which
    model said what, which is the first thing a reviewer asks.
    """

    decision: FallbackDecision
    primary_model: Optional[str] = None
    primary_verdict: Optional[str] = None
    primary_confidence: Optional[float] = None
    assessment: Optional[FallbackAssessment] = None
    translation: Optional["TranslationCheck"] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "routing": self.decision.to_dict(),
            "primary": {
                "model": self.primary_model,
                "verdict": self.primary_verdict,
                "confidence": self.primary_confidence,
            },
            "fallback": self.assessment.to_dict() if self.assessment else None,
            "translation": self.translation.to_dict() if self.translation else None,
        }


# ── Deterministic translation, and checking it ──────────────────────────────


@dataclass
class TranslationCheck:
    """Whether the rendered text faithfully reflects the structured answer."""

    valid: bool
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"valid": self.valid, "problems": list(self.problems)}


_VERDICT_SENTENCE: dict[str, str] = {
    "malicious": "The fallback model assessed this as malicious.",
    "suspicious": "The fallback model assessed this as suspicious.",
    "benign": "The fallback model assessed this as benign.",
    "inconclusive": "The fallback model could not reach a conclusion.",
    "no_opinion": "The fallback model offered no opinion on this alert.",
}

_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?%?")


def render_assessment(assessment: FallbackAssessment) -> str:
    """Turn the structured answer into prose, by template.

    No model is involved. Every sentence is assembled from a field that is
    present, so there is no mechanism by which a missing field could be
    invented -- which is the requirement, and the reason a second LLM is not
    used to do this.
    """
    lines: list[str] = []

    if not assessment.ran:
        reason = assessment.failure or "it was not run"
        return f"The fallback model ({assessment.model}) produced no assessment: {reason}."

    lines.append(_VERDICT_SENTENCE.get(assessment.verdict, _VERDICT_SENTENCE["no_opinion"]))

    if assessment.confidence is not None:
        lines.append(
            f"It reported its own confidence as {assessment.confidence:.0%}; this is the "
            f"fallback's figure, not the primary's."
        )
    else:
        lines.append("It reported no confidence value of its own.")

    if assessment.reasoning:
        lines.append(f"Its stated reasoning: {assessment.reasoning}")

    if assessment.outside_trained_domain:
        note = assessment.domain_note or (
            "this model was trained for a different task, so treat its answer as a second "
            "opinion rather than an authority"
        )
        lines.append(f"Caveat: {note}.")

    lines.append(f"Model: {assessment.model}.")
    return " ".join(lines)


def check_translation(assessment: FallbackAssessment, rendered: str) -> TranslationCheck:
    """Verify the rendered text against the structured response.

    Three checks, each targeting a way a translation can lie: a verdict the
    model did not give, a number that appears nowhere in the structured answer,
    and reasoning text that was not returned.
    """
    problems: list[str] = []

    if assessment.ran:
        expected = _VERDICT_SENTENCE.get(assessment.verdict)
        if expected and expected not in rendered:
            problems.append(
                f"the rendered text does not state the structured verdict {assessment.verdict!r}"
            )
        for other, sentence in _VERDICT_SENTENCE.items():
            if other != assessment.verdict and sentence in rendered:
                problems.append(f"the rendered text also states verdict {other!r}")

    # Every number in the prose must be derivable from the structured answer.
    allowed: set[str] = set()
    if assessment.confidence is not None:
        allowed.add(f"{assessment.confidence:.0%}")
        allowed.add(f"{assessment.confidence}")
    for value in _iter_numbers(assessment.structured):
        allowed.add(value)
    # Numbers belonging to fields the renderer legitimately prints: the model
    # name carries one ("350m"), and a domain note may too. They are fields of
    # the assessment, not claims about the alert, so they are not fabrications.
    for text in (assessment.reasoning or "", assessment.model or "", assessment.domain_note or "",
                 assessment.failure or ""):
        for value in _NUMBER_RE.findall(text):
            allowed.add(value)

    for found in _NUMBER_RE.findall(rendered):
        if found not in allowed:
            problems.append(
                f"the rendered text contains {found!r}, which is not in the structured response"
            )

    if assessment.reasoning and assessment.reasoning not in rendered:
        problems.append("the structured reasoning was not carried into the rendered text")

    return TranslationCheck(valid=not problems, problems=problems)


def _iter_numbers(value: Any) -> list[str]:
    """Every number appearing anywhere in the structured response, as text."""
    out: list[str] = []
    if isinstance(value, dict):
        for inner in value.values():
            out.extend(_iter_numbers(inner))
    elif isinstance(value, (list, tuple)):
        for inner in value:
            out.extend(_iter_numbers(inner))
    elif isinstance(value, bool):
        pass
    elif isinstance(value, (int, float)):
        out.append(str(value))
        out.append(f"{float(value):.0%}")
    elif isinstance(value, str):
        out.extend(_NUMBER_RE.findall(value))
    return out


# ── Helpers ─────────────────────────────────────────────────────────────────


def _verdict_of(triage: Any) -> Optional[str]:
    if triage is None:
        return None
    for attr in ("final_verdict", "verdict"):
        value = getattr(triage, attr, None) if not isinstance(triage, dict) else triage.get(attr)
        if value is not None:
            return str(getattr(value, "value", value))
    return None


def _confidence_of(triage: Any) -> Optional[float]:
    if triage is None:
        return None
    value = triage.get("confidence") if isinstance(triage, dict) else getattr(triage, "confidence", None)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _failure_kind(failure: Any) -> str:
    """Normalise a FailureKind or an exception into its kind string."""
    value = getattr(failure, "value", None)
    if isinstance(value, str):
        return value
    if isinstance(failure, str):
        return failure
    if isinstance(failure, BaseException):
        from src.reasoning.decision_policy import classify_failure

        return classify_failure(failure).value
    return "llm_step_error"
