"""Evidence-graded verdicts (issue #158, QoL#7).

The system could report a confident verdict resting on almost nothing. A
language model saying "malicious, 0.95" about an alert that was never
corroborated, whose detectors declined to score it, and for which no forensics
ran, produced the same headline as a verdict with three independent signals
behind it. That is the defect this closes.

So a verdict is assembled from **four separate dimensions**, and the issue is
explicit that a confidence percentage alone must not decide it:

===========================  ================================================
Dimension                    What it answers
===========================  ================================================
detection confidence         How sure did the model say it was?
evidence completeness        How much of the evidence we would expect is
                             actually present?
investigation certainty      How many independent signals agree?
severity                     How bad would it be, per the source's own rule?
===========================  ================================================

Mitigation confidence is deliberately *not* here -- it is a property of each
recommendation, not of the verdict, and lives in
:mod:`src.mitigation.knowledge_base`.

The rule that makes this more than relabelling: **evidence completeness can
veto.** Below the floor, the verdict is ``insufficient_evidence`` no matter what
confidence was claimed. A 99% verdict with nothing behind it is not a confirmed
finding; it is an unverifiable claim, and saying so is more useful than ranking
it above a corroborated 70%.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)


class Verdict(str, Enum):
    """The six categories the issue specifies.

    ``INCONCLUSIVE`` and ``INSUFFICIENT_EVIDENCE`` are different findings and
    are kept apart on purpose: the first means the signals disagree and nothing
    resolved it, the second means there was not enough to form a view at all.
    An analyst does different things about each -- resolve the conflict, or go
    and collect something.
    """

    CONFIRMED_MALICIOUS = "confirmed_malicious"
    LIKELY_MALICIOUS = "likely_malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"

    @property
    def is_adverse(self) -> bool:
        return self in (
            Verdict.CONFIRMED_MALICIOUS, Verdict.LIKELY_MALICIOUS, Verdict.SUSPICIOUS,
        )

    @property
    def is_actionable(self) -> bool:
        """Whether containment may be proposed on this verdict.

        ``suspicious`` is deliberately included and ``inconclusive`` is not:
        doubt escalates to a human rather than suppressing the proposal, but a
        genuine conflict is resolved before acting.
        """
        return self in (Verdict.CONFIRMED_MALICIOUS, Verdict.LIKELY_MALICIOUS, Verdict.SUSPICIOUS)


VERDICT_MEANING: dict[Verdict, str] = {
    Verdict.CONFIRMED_MALICIOUS: (
        "multiple independent signals agree and the supporting evidence is present"
    ),
    Verdict.LIKELY_MALICIOUS: (
        "the evidence points this way but corroboration or completeness is partial"
    ),
    Verdict.SUSPICIOUS: "worth investigating; the evidence does not yet support a stronger call",
    Verdict.BENIGN: "assessed as expected behaviour, with enough evidence to say so",
    Verdict.INCONCLUSIVE: "the available signals disagree and nothing resolved the conflict",
    Verdict.INSUFFICIENT_EVIDENCE: (
        "too little evidence was available to form a view; this is not a finding of benign"
    ),
}


#: Below this share of expected evidence, no positive verdict is available --
#: adverse or benign. The veto described in the module docstring.
EVIDENCE_FLOOR = 0.34

#: Detection confidence at or above which a corroborated adverse verdict may be
#: called confirmed. Matched to the fallback threshold in #157 so the two
#: policies draw the line in the same place.
HIGH_CONFIDENCE = 0.80

#: Independent agreeing signals required for `confirmed_malicious`. Two, not
#: one: a single model agreeing with itself is not corroboration.
CORROBORATION_FOR_CONFIRMED = 2


@dataclass
class EvidenceItem:
    """One piece of evidence we expected, and whether it is there."""

    name: str
    present: bool
    detail: str = ""
    #: Weight in the completeness score. Some evidence matters more: a raw log
    #: line is worth more than a decoder name.
    weight: float = 1.0


@dataclass
class EvidenceProfile:
    """What evidence exists for this alert, and what is missing.

    Completeness is a *ratio of what we looked for*, not an absolute. It says
    "we have two of the five things we would want", which is the honest claim --
    an absolute score would imply a scale nobody defined.
    """

    items: list[EvidenceItem] = field(default_factory=list)

    def add(self, name: str, present: Any, *, detail: str = "", weight: float = 1.0) -> None:
        self.items.append(
            EvidenceItem(name=name, present=bool(present), detail=detail, weight=weight)
        )

    @property
    def present(self) -> list[EvidenceItem]:
        return [item for item in self.items if item.present]

    @property
    def missing(self) -> list[EvidenceItem]:
        return [item for item in self.items if not item.present]

    @property
    def completeness(self) -> float:
        total = sum(item.weight for item in self.items)
        if total <= 0:
            return 0.0
        return sum(item.weight for item in self.present) / total

    def to_dict(self) -> dict[str, Any]:
        return {
            "completeness": round(self.completeness, 3),
            "present": [item.name for item in self.present],
            "missing": [item.name for item in self.missing],
            "detail": {item.name: item.detail for item in self.items if item.detail},
        }


@dataclass
class Signal:
    """One independent opinion about whether this alert is malicious.

    ``independent`` is what makes corroboration mean something. Two readings of
    the same model output are one signal; a detector and a language model are
    two.
    """

    name: str
    says_malicious: Optional[bool]
    confidence: Optional[float] = None
    independent: bool = True
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "says_malicious": self.says_malicious,
            "confidence": self.confidence,
            "independent": self.independent,
            "detail": self.detail,
        }


@dataclass
class VerdictAssessment:
    """The verdict, and every dimension that produced it."""

    verdict: Verdict
    #: Why this category and not an adjacent one. Always populated.
    rationale: list[str] = field(default_factory=list)
    detection_confidence: Optional[float] = None
    evidence: EvidenceProfile = field(default_factory=EvidenceProfile)
    signals: list[Signal] = field(default_factory=list)
    severity: Optional[str] = None
    needs_review: bool = False

    @property
    def meaning(self) -> str:
        return VERDICT_MEANING[self.verdict]

    @property
    def agreeing_signals(self) -> list[Signal]:
        return [s for s in self.signals if s.says_malicious is True and s.independent]

    @property
    def dissenting_signals(self) -> list[Signal]:
        return [s for s in self.signals if s.says_malicious is False and s.independent]

    @property
    def corroboration(self) -> int:
        """How many independent signals agree with the adverse reading."""
        return len(self.agreeing_signals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "meaning": self.meaning,
            "rationale": list(self.rationale),
            "detection_confidence": self.detection_confidence,
            "evidence": self.evidence.to_dict(),
            "signals": [s.to_dict() for s in self.signals],
            "corroboration": self.corroboration,
            "severity": self.severity,
            "needs_review": self.needs_review,
        }


# ── Building the inputs ─────────────────────────────────────────────────────


def profile_evidence(
    alert: Any,
    *,
    detection: Any = None,
    triage: Any = None,
    forensics: Any = None,
    enrichment: Any = None,
) -> EvidenceProfile:
    """What evidence exists for this alert.

    The weights say which absences actually matter. A missing decoder name is a
    curiosity; a missing raw log means nobody can check the finding by hand,
    which is why it carries the most.
    """
    profile = EvidenceProfile()

    def value(name: str) -> Any:
        return alert.get(name) if isinstance(alert, dict) else getattr(alert, name, None)

    profile.add(
        "raw_log", value("raw_log"), weight=2.0,
        detail="the original log line, so a finding can be checked by hand",
    )
    profile.add("rule", value("rule_id"), weight=1.0, detail="the source rule that fired")
    profile.add(
        "entities",
        any(value(f) for f in ("source_ip", "dest_ip", "agent_name", "agent_id", "user")),
        weight=1.5, detail="at least one host, account or address to act on",
    )
    profile.add(
        "attack_mapping",
        bool(value("mitre_tactics") or value("mitre_techniques")),
        weight=1.0, detail="ATT&CK mapping from the source rule",
    )

    classified = _detector_classified(detection)
    profile.add(
        "detector_output", classified, weight=2.0,
        detail=(
            "a detector produced a classification" if classified
            else "no detector scored this input"
        ),
    )
    profile.add(
        "reasoned_verdict", triage is not None, weight=1.5,
        detail="a reasoning pass over the alert",
    )
    profile.add(
        "forensics", bool(forensics), weight=1.0,
        detail="forensic artefacts collected for this alert",
    )
    profile.add(
        "enrichment", bool(enrichment), weight=0.5,
        detail="threat-intelligence context for the indicators",
    )
    return profile


def collect_signals(
    *,
    detection: Any = None,
    triage: Any = None,
    secondary: Any = None,
    fallback: Any = None,
    rule_verdict: Optional[bool] = None,
) -> list[Signal]:
    """Independent opinions on whether this alert is malicious.

    The secondary validator is marked **not independent**: it is shown the
    primary's answer, so counting it as corroboration would let one model
    agreeing with itself look like two sources agreeing.
    """
    signals: list[Signal] = []

    predicted = _detector_class(detection)
    if predicted is not None:
        signals.append(
            Signal(
                name="detector",
                says_malicious=predicted.strip().lower() not in ("", "benign"),
                confidence=_detector_confidence(detection),
                detail=f"classified as {predicted}",
            )
        )

    if triage is not None:
        verdict = _verdict_text(triage)
        if verdict:
            says = None if verdict in ("insufficient_data", "") else verdict != "benign"
            signals.append(
                Signal(
                    name="reasoning",
                    says_malicious=says,
                    confidence=_confidence(triage),
                    detail=f"verdict {verdict}",
                )
            )

    if secondary is not None:
        verdict = str(_attr(secondary, "verdict") or "")
        verdict = getattr(verdict, "value", verdict)
        signals.append(
            Signal(
                name="secondary_validator",
                says_malicious=None if "inconclusive" in str(verdict) else None,
                confidence=_confidence(secondary),
                independent=False,
                detail=f"{verdict} (shown the primary's answer, so not independent)",
            )
        )

    if fallback is not None and _attr(fallback, "ran"):
        verdict = str(_attr(fallback, "verdict") or "no_opinion")
        says = (
            None if verdict in ("no_opinion", "inconclusive")
            else verdict in ("malicious", "suspicious")
        )
        signals.append(
            Signal(
                name="fallback_model",
                says_malicious=says,
                confidence=_attr(fallback, "confidence"),
                independent=True,
                detail=f"verdict {verdict}",
            )
        )

    if rule_verdict is not None:
        signals.append(
            Signal(
                name="rule_baseline", says_malicious=rule_verdict,
                detail="static rule match" if rule_verdict else "no static rule matched",
            )
        )
    return signals


# ── The assessment ──────────────────────────────────────────────────────────


def assess_verdict(
    *,
    evidence: EvidenceProfile,
    signals: Iterable[Signal],
    detection_confidence: Optional[float] = None,
    severity: Optional[str] = None,
    guard_flagged: bool = False,
    evidence_floor: float = EVIDENCE_FLOOR,
) -> VerdictAssessment:
    """Combine the dimensions into one of the six categories.

    The order of the checks is the policy. Evidence is tested before
    confidence, because the whole point is that confidence cannot carry a
    verdict on its own.
    """
    signal_list = list(signals)
    assessment = VerdictAssessment(
        verdict=Verdict.INSUFFICIENT_EVIDENCE,
        detection_confidence=detection_confidence,
        evidence=evidence,
        signals=signal_list,
        severity=severity,
        needs_review=guard_flagged,
    )

    agreeing = [s for s in signal_list if s.says_malicious is True and s.independent]
    dissenting = [s for s in signal_list if s.says_malicious is False and s.independent]
    completeness = evidence.completeness

    # 1. Evidence veto, before anything else.
    if completeness < evidence_floor:
        assessment.verdict = Verdict.INSUFFICIENT_EVIDENCE
        assessment.needs_review = True
        missing = ", ".join(item.name for item in evidence.missing) or "nothing recorded"
        assessment.rationale.append(
            f"evidence completeness {completeness:.0%} is below the {evidence_floor:.0%} floor; "
            f"missing: {missing}"
        )
        if detection_confidence is not None and detection_confidence >= HIGH_CONFIDENCE:
            # Worth stating. A high-confidence claim that cannot be checked is
            # the exact case this category exists for.
            assessment.rationale.append(
                f"a model reported {detection_confidence:.0%} confidence, but confidence alone "
                f"does not establish a verdict without evidence to support it"
            )
        return assessment

    # 2. No opinion at all.
    if not agreeing and not dissenting:
        assessment.verdict = Verdict.INCONCLUSIVE
        assessment.needs_review = True
        assessment.rationale.append("no signal took a position on this alert")
        return assessment

    # 3. A genuine conflict between independent signals.
    if agreeing and dissenting:
        assessment.verdict = Verdict.SUSPICIOUS
        assessment.needs_review = True
        assessment.rationale.append(
            f"{len(agreeing)} signal(s) read this as malicious and {len(dissenting)} as benign "
            f"({_names(agreeing)} against {_names(dissenting)}); keeping the more severe reading "
            f"pending review"
        )
        return assessment

    # 4. Everyone who spoke says benign.
    if dissenting and not agreeing:
        assessment.verdict = Verdict.BENIGN
        assessment.rationale.append(
            f"{_names(dissenting)} assessed this as benign and nothing contradicted it"
        )
        assessment.rationale.append(f"evidence completeness {completeness:.0%}")
        if guard_flagged:
            # A flagged verdict does not get to be the benign one.
            assessment.verdict = Verdict.SUSPICIOUS
            assessment.rationale.append(
                "the hallucination guard flagged this verdict, so it is not treated as benign"
            )
        return assessment

    # 5. Adverse. Which of the three adverse categories depends on
    #    corroboration and completeness -- not on confidence alone.
    corroboration = len(agreeing)
    confident = detection_confidence is not None and detection_confidence >= HIGH_CONFIDENCE

    if corroboration >= CORROBORATION_FOR_CONFIRMED and confident and not guard_flagged:
        assessment.verdict = Verdict.CONFIRMED_MALICIOUS
        assessment.rationale.append(
            f"{corroboration} independent signals agree ({_names(agreeing)}) at "
            f"{detection_confidence:.0%} confidence, with {completeness:.0%} of the expected "
            f"evidence present"
        )
    elif corroboration >= CORROBORATION_FOR_CONFIRMED or confident:
        assessment.verdict = Verdict.LIKELY_MALICIOUS
        reason = (
            f"{corroboration} independent signal(s) agree ({_names(agreeing)})"
            if corroboration >= CORROBORATION_FOR_CONFIRMED
            else f"one signal ({_names(agreeing)}) at {detection_confidence:.0%} confidence"
        )
        assessment.rationale.append(reason)
        if corroboration < CORROBORATION_FOR_CONFIRMED:
            assessment.rationale.append(
                f"not confirmed: {CORROBORATION_FOR_CONFIRMED} independent agreeing signals are "
                f"required and there {'is' if corroboration == 1 else 'are'} {corroboration}"
            )
        if not confident:
            assessment.rationale.append(
                "not confirmed: detection confidence is below "
                f"{HIGH_CONFIDENCE:.0%}"
                + (f" ({detection_confidence:.0%})" if detection_confidence is not None else "")
            )
    else:
        assessment.verdict = Verdict.SUSPICIOUS
        assessment.rationale.append(
            f"one signal ({_names(agreeing)}) reads this as malicious, without corroboration or "
            f"high confidence"
        )

    if guard_flagged and assessment.verdict is Verdict.CONFIRMED_MALICIOUS:
        assessment.verdict = Verdict.LIKELY_MALICIOUS
        assessment.rationale.append("downgraded: the hallucination guard flagged this verdict")
    if guard_flagged:
        assessment.needs_review = True

    assessment.rationale.append(f"evidence completeness {completeness:.0%}")
    return assessment


# ── Helpers ─────────────────────────────────────────────────────────────────


def _names(signals: list[Signal]) -> str:
    return ", ".join(s.name for s in signals) or "nothing"


def _attr(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _verdict_text(triage: Any) -> str:
    for attr in ("final_verdict", "verdict"):
        value = _attr(triage, attr)
        if value is not None:
            return str(getattr(value, "value", value)).strip().lower()
    return ""


def _confidence(obj: Any) -> Optional[float]:
    value = _attr(obj, "confidence")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _detector_class(detection: Any) -> Optional[str]:
    """The detector's predicted class, from a DetectionResult or its dict."""
    if detection is None:
        return None
    primary = _attr(detection, "primary")
    if callable(primary):
        try:
            primary = primary()
        except Exception:  # noqa: BLE001
            primary = None
    for candidate in (primary, _attr(detection, "lstm"), _attr(detection, "cnn")):
        predicted = _attr(candidate, "predicted_class")
        if predicted:
            return str(predicted)
    predicted = _attr(detection, "predicted_class")
    return str(predicted) if predicted else None


def _detector_confidence(detection: Any) -> Optional[float]:
    primary = _attr(detection, "primary")
    if callable(primary):
        try:
            primary = primary()
        except Exception:  # noqa: BLE001
            primary = None
    for candidate in (primary, _attr(detection, "lstm"), _attr(detection, "cnn"), detection):
        value = _confidence(candidate)
        if value is not None:
            return value
    return None


def _detector_classified(detection: Any) -> bool:
    return _detector_class(detection) is not None
