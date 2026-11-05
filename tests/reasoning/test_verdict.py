"""Evidence-graded verdicts (issue #158, QoL#7).

The requirement that shapes every test here: **a confidence percentage alone
must not determine the verdict.** So the first and most important case is a
99%-confidence model claim with nothing behind it, which must come out as
`insufficient_evidence` rather than `confirmed_malicious`.

The six categories are also tested for the distinction that is easy to collapse:
`inconclusive` (the signals disagree) and `insufficient_evidence` (there was not
enough to form a view) are different findings an analyst acts on differently.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.models.alert import Alert, Severity
from src.reasoning.verdict import (
    CORROBORATION_FOR_CONFIRMED,
    EVIDENCE_FLOOR,
    HIGH_CONFIDENCE,
    VERDICT_MEANING,
    EvidenceProfile,
    Signal,
    Verdict,
    assess_verdict,
    collect_signals,
    profile_evidence,
)

WHEN = datetime(2026, 5, 1, 10, 0, tzinfo=timezone.utc)


def full_alert(**overrides) -> Alert:
    fields = dict(
        id="alert-1", ts=WHEN, severity=Severity.CRITICAL, severity_raw=12,
        rule_id="5503", rule_description="authentication failures",
        agent_id="003", agent_name="web-01", source_ip="198.51.100.7", user="alice",
        mitre_tactics=["Credential Access"], mitre_techniques=["T1110"],
        raw_log="sshd: failed password for alice",
    )
    fields.update(overrides)
    return Alert(**fields)


def bare_alert() -> Alert:
    return Alert(id="alert-bare", ts=WHEN, severity=Severity.HIGH)


class Triage:
    def __init__(self, verdict="escalate", confidence=0.9, final=False):
        if final:
            self.final_verdict = verdict
        else:
            self.verdict = verdict
        self.confidence = confidence


class Detection:
    def __init__(self, predicted="brute_force", confidence=0.93):
        self.predicted_class = predicted
        self.confidence = confidence

    def primary(self):
        return self


def complete_evidence() -> EvidenceProfile:
    return profile_evidence(
        full_alert(), detection=Detection(), triage=Triage(),
        forensics={"found": "something"}, enrichment={"verdict": "malicious"},
    )


# ── The defect: confidence alone must not decide ────────────────────────────


def test_high_confidence_with_no_evidence_is_insufficient_evidence():
    """The headline requirement, as one assertion."""
    assessment = assess_verdict(
        evidence=profile_evidence(bare_alert(), triage=Triage(confidence=0.99)),
        signals=collect_signals(triage=Triage(confidence=0.99)),
        detection_confidence=0.99,
    )
    assert assessment.verdict is Verdict.INSUFFICIENT_EVIDENCE
    assert assessment.needs_review is True


def test_the_rationale_says_confidence_is_not_enough():
    assessment = assess_verdict(
        evidence=profile_evidence(bare_alert(), triage=Triage(confidence=0.99)),
        signals=[Signal("reasoning", True, 0.99)],
        detection_confidence=0.99,
    )
    joined = " ".join(assessment.rationale)
    assert "confidence alone does not establish a verdict" in joined


def test_the_evidence_floor_vetoes_before_anything_else():
    """Even two agreeing signals cannot carry a verdict with no evidence."""
    assessment = assess_verdict(
        evidence=profile_evidence(bare_alert()),
        signals=[Signal("detector", True, 0.95), Signal("reasoning", True, 0.95)],
        detection_confidence=0.95,
    )
    assert assessment.verdict is Verdict.INSUFFICIENT_EVIDENCE


def test_the_floor_is_configurable():
    assessment = assess_verdict(
        evidence=profile_evidence(bare_alert(), triage=Triage()),
        signals=[Signal("reasoning", True, 0.9)],
        detection_confidence=0.9,
        evidence_floor=0.0,
    )
    assert assessment.verdict is not Verdict.INSUFFICIENT_EVIDENCE


def test_the_rationale_names_the_missing_evidence():
    assessment = assess_verdict(
        evidence=profile_evidence(bare_alert()),
        signals=[Signal("reasoning", True, 0.9)],
        detection_confidence=0.9,
    )
    joined = " ".join(assessment.rationale)
    assert "raw_log" in joined and "detector_output" in joined


# ── The six categories ──────────────────────────────────────────────────────


def test_every_category_has_a_stated_meaning():
    for verdict in Verdict:
        assert VERDICT_MEANING[verdict], f"{verdict} has no meaning"


def test_confirmed_requires_corroboration_confidence_and_evidence():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.93), Signal("reasoning", True, 0.9)],
        detection_confidence=0.93,
        severity="critical",
    )
    assert assessment.verdict is Verdict.CONFIRMED_MALICIOUS
    assert assessment.corroboration >= CORROBORATION_FOR_CONFIRMED


def test_one_agreeing_signal_is_only_likely_not_confirmed():
    """A single model agreeing with itself is not corroboration."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("reasoning", True, 0.95)],
        detection_confidence=0.95,
    )
    assert assessment.verdict is Verdict.LIKELY_MALICIOUS
    assert any("independent agreeing signals are required" in r for r in assessment.rationale)


def test_two_signals_below_the_confidence_bar_is_likely_not_confirmed():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.6), Signal("reasoning", True, 0.6)],
        detection_confidence=0.6,
    )
    assert assessment.verdict is Verdict.LIKELY_MALICIOUS
    assert any("below" in r for r in assessment.rationale)


def test_one_uncorroborated_low_confidence_signal_is_suspicious():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("reasoning", True, 0.4)],
        detection_confidence=0.4,
    )
    assert assessment.verdict is Verdict.SUSPICIOUS


def test_conflicting_signals_are_suspicious_and_flagged():
    """Keeping the more severe reading, and asking a human."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.9), Signal("reasoning", False, 0.85)],
        detection_confidence=0.9,
    )
    assert assessment.verdict is Verdict.SUSPICIOUS
    assert assessment.needs_review is True
    assert any("read this as malicious" in r for r in assessment.rationale)


def test_everyone_agreeing_benign_is_benign():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", False, 0.9), Signal("reasoning", False, 0.9)],
        detection_confidence=0.9,
    )
    assert assessment.verdict is Verdict.BENIGN


def test_no_signal_taking_a_position_is_inconclusive_not_insufficient():
    """Different findings: nothing spoke, versus nothing to go on."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", None), Signal("reasoning", None)],
        detection_confidence=None,
    )
    assert assessment.verdict is Verdict.INCONCLUSIVE
    assert assessment.verdict is not Verdict.INSUFFICIENT_EVIDENCE
    assert assessment.needs_review is True


def test_inconclusive_and_insufficient_are_distinguishable():
    inconclusive = assess_verdict(
        evidence=complete_evidence(), signals=[Signal("detector", None)],
    )
    insufficient = assess_verdict(
        evidence=profile_evidence(bare_alert()), signals=[Signal("detector", True, 0.9)],
        detection_confidence=0.9,
    )
    assert inconclusive.verdict is Verdict.INCONCLUSIVE
    assert insufficient.verdict is Verdict.INSUFFICIENT_EVIDENCE
    assert "disagree" in inconclusive.meaning or "no signal" in " ".join(inconclusive.rationale)
    assert "not a finding of benign" in insufficient.meaning


# ── The guard can only make things worse ────────────────────────────────────


def test_a_flagged_verdict_cannot_be_confirmed():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.95), Signal("reasoning", True, 0.95)],
        detection_confidence=0.95,
        guard_flagged=True,
    )
    assert assessment.verdict is Verdict.LIKELY_MALICIOUS
    assert assessment.needs_review is True


def test_a_flagged_benign_verdict_becomes_suspicious():
    """A flagged verdict does not get to be the benign one."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("reasoning", False, 0.9)],
        detection_confidence=0.9,
        guard_flagged=True,
    )
    assert assessment.verdict is Verdict.SUSPICIOUS
    assert any("hallucination guard" in r for r in assessment.rationale)


# ── Independence ────────────────────────────────────────────────────────────


def test_a_non_independent_signal_does_not_count_as_corroboration():
    """One model agreeing with itself must not look like two sources."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[
            Signal("reasoning", True, 0.95),
            Signal("echo", True, 0.95, independent=False),
        ],
        detection_confidence=0.95,
    )
    assert assessment.corroboration == 1
    assert assessment.verdict is Verdict.LIKELY_MALICIOUS


def test_the_secondary_validator_is_marked_not_independent():
    class Secondary:
        verdict = "agrees_with_llm"
        confidence = 0.9

    signals = collect_signals(triage=Triage(), secondary=Secondary())
    secondary = [s for s in signals if s.name == "secondary_validator"][0]
    assert secondary.independent is False
    assert "not independent" in secondary.detail


def test_the_fallback_model_is_independent():
    class Fallback:
        ran = True
        verdict = "suspicious"
        confidence = 0.6

    signals = collect_signals(fallback=Fallback())
    fallback = [s for s in signals if s.name == "fallback_model"][0]
    assert fallback.independent is True
    assert fallback.says_malicious is True


def test_a_fallback_with_no_opinion_takes_no_position():
    class Fallback:
        ran = True
        verdict = "no_opinion"
        confidence = None

    signals = collect_signals(fallback=Fallback())
    assert [s for s in signals if s.name == "fallback_model"][0].says_malicious is None


def test_a_fallback_that_did_not_run_contributes_nothing():
    class Fallback:
        ran = False
        verdict = "no_opinion"
        confidence = None

    assert collect_signals(fallback=Fallback()) == []


# ── Evidence profiling ──────────────────────────────────────────────────────


def test_a_complete_alert_profiles_as_complete():
    profile = complete_evidence()
    assert profile.completeness == pytest.approx(1.0)
    assert profile.missing == []


def test_a_bare_alert_profiles_as_mostly_missing():
    profile = profile_evidence(bare_alert())
    assert profile.completeness < EVIDENCE_FLOOR
    assert {item.name for item in profile.missing} >= {"raw_log", "detector_output"}


def test_the_raw_log_is_weighted_most_heavily():
    """Without it nobody can check a finding by hand."""
    with_raw = profile_evidence(full_alert())
    without_raw = profile_evidence(full_alert(raw_log=None))
    assert with_raw.completeness > without_raw.completeness


def test_a_detector_that_declined_counts_as_no_detector_output():
    """The schema gate refusing is not a classification."""
    profile = profile_evidence(full_alert(), detection={"status": "insufficient_data"})
    missing = {item.name for item in profile.missing}
    assert "detector_output" in missing


def test_the_profile_explains_what_is_missing_and_why_it_matters():
    profile = profile_evidence(bare_alert())
    payload = profile.to_dict()
    assert payload["missing"]
    assert any("check" in detail for detail in payload["detail"].values())


def test_an_empty_profile_is_zero_not_a_division_error():
    assert EvidenceProfile().completeness == 0.0


# ── Signal collection ───────────────────────────────────────────────────────


def test_a_detector_classification_becomes_a_signal():
    signals = collect_signals(detection=Detection("brute_force", 0.93))
    detector = [s for s in signals if s.name == "detector"][0]
    assert detector.says_malicious is True
    assert detector.confidence == 0.93


def test_a_benign_detector_classification_is_a_dissenting_signal():
    signals = collect_signals(detection=Detection("benign", 0.9))
    assert [s for s in signals if s.name == "detector"][0].says_malicious is False


def test_insufficient_data_from_the_reasoner_takes_no_position():
    signals = collect_signals(triage=Triage("insufficient_data", 0.1))
    assert [s for s in signals if s.name == "reasoning"][0].says_malicious is None


def test_a_rule_baseline_verdict_is_a_signal():
    signals = collect_signals(rule_verdict=True)
    assert signals[0].name == "rule_baseline"
    assert signals[0].says_malicious is True


def test_a_final_verdict_attribute_is_read():
    signals = collect_signals(triage=Triage("benign", 0.9, final=True))
    assert [s for s in signals if s.name == "reasoning"][0].says_malicious is False


def test_no_inputs_yields_no_signals():
    assert collect_signals() == []


# ── Reporting ───────────────────────────────────────────────────────────────


def test_every_assessment_carries_a_rationale():
    """An acceptance criterion: the verdict must explain itself."""
    for signals in (
        [Signal("detector", True, 0.95), Signal("reasoning", True, 0.95)],
        [Signal("detector", True, 0.9), Signal("reasoning", False, 0.9)],
        [Signal("reasoning", False, 0.9)],
        [Signal("detector", None)],
    ):
        assessment = assess_verdict(
            evidence=complete_evidence(), signals=signals, detection_confidence=0.9
        )
        assert assessment.rationale, f"no rationale for {assessment.verdict}"


def test_the_assessment_serialises():
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.93), Signal("reasoning", True, 0.9)],
        detection_confidence=0.93, severity="critical",
    )
    payload = assessment.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["verdict"] == "confirmed_malicious"
    assert payload["corroboration"] == 2
    assert payload["evidence"]["completeness"] == pytest.approx(1.0)


def test_the_four_dimensions_are_all_reported_separately():
    """The issue requires them distinguished, not merged into one number."""
    assessment = assess_verdict(
        evidence=complete_evidence(),
        signals=[Signal("detector", True, 0.93), Signal("reasoning", True, 0.9)],
        detection_confidence=0.93, severity="critical",
    )
    payload = assessment.to_dict()
    assert payload["detection_confidence"] == 0.93
    assert "completeness" in payload["evidence"]
    assert payload["corroboration"] == 2
    assert payload["severity"] == "critical"


@pytest.mark.parametrize("verdict,actionable", [
    (Verdict.CONFIRMED_MALICIOUS, True),
    (Verdict.LIKELY_MALICIOUS, True),
    (Verdict.SUSPICIOUS, True),
    (Verdict.BENIGN, False),
    (Verdict.INCONCLUSIVE, False),
    (Verdict.INSUFFICIENT_EVIDENCE, False),
])
def test_which_verdicts_permit_containment(verdict, actionable):
    """Doubt escalates to a human; a genuine conflict is resolved first."""
    assert verdict.is_actionable is actionable


def test_the_high_confidence_bar_matches_the_fallback_threshold():
    """Two policies drawing the line in different places would be confusing."""
    from src.reasoning.fallback import DEFAULT_FALLBACK_THRESHOLD

    assert HIGH_CONFIDENCE == DEFAULT_FALLBACK_THRESHOLD
