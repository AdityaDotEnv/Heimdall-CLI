"""`explain <alertID>` (issue #154, QoL#3).

The requirement that shapes these tests: *clearly distinguish observed facts
from model inference*. An explanation that reads as one body of fact, half of
which is a model's opinion, is worse than no explanation — an analyst cannot
tell which half survives the model being wrong.

So most of what is asserted here is provenance, and the absence of a verdict
when nothing assessed the alert.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.cli.explain import (
    MALICIOUS_CONFIDENCE_FLOOR,
    SEVERITY_MEANING,
    VERDICT_MEANING,
    Origin,
    build_explanation,
    render_explanation,
)
from src.models.alert import Alert, Severity
from src.models.triage_result import TriageResult, TriageVerdict

WHEN = datetime(2026, 2, 2, 3, 14, tzinfo=timezone.utc)


def make_alert(**overrides) -> Alert:
    fields = dict(
        id="alert-00042",
        ts=WHEN,
        severity=Severity.CRITICAL,
        severity_raw=12,
        rule_id="5503",
        rule_description="Multiple authentication failures from 198.51.100.77",
        agent_id="003",
        agent_name="web-01",
        source_ip="198.51.100.77",
        dest_ip="10.20.0.14",
        user="alice",
        mitre_tactics=["Credential Access"],
        mitre_techniques=["T1110"],
        raw_log="sshd[2411]: Failed password for alice from 198.51.100.77",
    )
    fields.update(overrides)
    return Alert(**fields)


def make_triage(verdict=TriageVerdict.ESCALATE, confidence=0.88, **kw) -> TriageResult:
    return TriageResult(
        alert_id="alert-00042",
        verdict=verdict,
        confidence=confidence,
        reasoning_steps=kw.pop("reasoning_steps", ["25 failed logins from one address"]),
        recommended_actions=kw.pop("recommended_actions", ["Block the source address"]),
        **kw,
    )


# ── The six questions the issue requires an answer to ───────────────────────


def test_it_says_what_happened():
    explanation = build_explanation(make_alert())
    text = " ".join(s.text for s in explanation.what_happened)
    assert "Multiple authentication failures" in text
    assert "web-01" in text and "alice" in text
    assert "2026-02-02 03:14" in text


def test_it_says_why_the_event_was_flagged():
    explanation = build_explanation(make_alert())
    text = " ".join(s.text for s in explanation.why_flagged)
    assert "Rule 5503" in text
    assert "level 12" in text


def test_it_lists_the_supporting_evidence():
    explanation = build_explanation(make_alert())
    text = " ".join(s.text for s in explanation.evidence)
    assert "198.51.100.77" in text
    assert "Raw log" in text


def test_it_explains_what_the_severity_means():
    explanation = build_explanation(make_alert(severity=Severity.CRITICAL))
    assert explanation.severity == "critical"
    assert explanation.severity_meaning == SEVERITY_MEANING["critical"]


def test_it_states_a_verdict_from_the_required_categories():
    explanation = build_explanation(make_alert(), triage=make_triage())
    assert explanation.verdict in VERDICT_MEANING
    assert explanation.verdict_meaning


def test_it_says_what_to_investigate_next():
    explanation = build_explanation(make_alert(), triage=make_triage())
    text = " ".join(s.text for s in explanation.next_steps)
    assert "alerts --host web-01" in text
    assert "forensics alert-00042" in text


# ── Provenance: the requirement that matters ────────────────────────────────


def test_observed_statements_come_from_the_alert_not_a_model():
    explanation = build_explanation(make_alert())
    observed = explanation.by_origin(Origin.OBSERVED)
    assert observed, "there must be observed facts even with no model"
    for statement in observed:
        assert statement.origin is Origin.OBSERVED


def test_model_reasoning_is_labelled_as_inference():
    explanation = build_explanation(make_alert(), triage=make_triage())
    inferred = [s.text for s in explanation.by_origin(Origin.INFERRED)]
    assert any("25 failed logins" in text for text in inferred)
    assert any("reasoning service returned" in text for text in inferred)


def test_the_models_recommended_actions_are_labelled_as_inference():
    explanation = build_explanation(make_alert(), triage=make_triage())
    inferred = [s.text for s in explanation.by_origin(Origin.INFERRED)]
    assert "Block the source address" in inferred


def test_the_deterministic_next_steps_are_not_labelled_as_inference():
    """They are queries over observed fields, so a model being absent loses nothing."""
    explanation = build_explanation(make_alert())
    observed_steps = [s.text for s in explanation.next_steps if s.origin is Origin.OBSERVED]
    assert any("alerts --host" in text for text in observed_steps)


def test_detector_output_is_derived_not_observed_and_not_inferred():
    from src.models.threat_classification import ModelFamily, ThreatClassification

    classification = ThreatClassification(
        id="c1", alert_id="alert-00042", model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1", predicted_class="brute_force", confidence=0.93,
    )
    explanation = build_explanation(make_alert(), classification=classification)
    derived = [s.text for s in explanation.by_origin(Origin.DERIVED)]
    assert any("classified this as brute_force" in text for text in derived)


def test_a_caveat_explains_the_labels_when_a_model_was_used():
    explanation = build_explanation(make_alert(), triage=make_triage())
    assert any("not established fact" in caveat for caveat in explanation.caveats)


# ── Verdict mapping ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("verdict,confidence,expected", [
    (TriageVerdict.ESCALATE, 0.95, "malicious"),
    (TriageVerdict.ESCALATE, MALICIOUS_CONFIDENCE_FLOOR, "malicious"),
    (TriageVerdict.ESCALATE, 0.45, "suspicious"),
    (TriageVerdict.MONITOR, 0.9, "suspicious"),
    (TriageVerdict.BENIGN, 0.9, "benign"),
    (TriageVerdict.INSUFFICIENT_DATA, 0.1, "inconclusive"),
])
def test_verdict_mapping(verdict, confidence, expected):
    explanation = build_explanation(make_alert(), triage=make_triage(verdict, confidence))
    assert explanation.verdict == expected


def test_an_uncertain_escalation_is_suspicious_not_malicious():
    """A low-confidence escalation is a reason to look, not a conclusion."""
    explanation = build_explanation(make_alert(), triage=make_triage(confidence=0.3))
    assert explanation.verdict == "suspicious"


def test_an_unassessed_alert_is_inconclusive_with_a_reason():
    explanation = build_explanation(make_alert())
    assert explanation.verdict == "inconclusive"
    assert explanation.is_assessed is False
    basis = " ".join(s.text for s in explanation.verdict_basis)
    assert "Nothing has assessed this alert yet" in basis
    assert any("description of the evidence" in c for c in explanation.caveats)


def test_an_unassessed_alert_suggests_investigating_it():
    explanation = build_explanation(make_alert())
    assert any("investigate alert-00042" in s.text for s in explanation.next_steps)


def test_a_review_flag_is_surfaced():
    class Decision:
        final_verdict = TriageVerdict.ESCALATE
        confidence = 0.9
        needs_review = True
        reasoning_steps: list[str] = []
        recommended_actions: list[str] = []
        findings: list = []

    explanation = build_explanation(make_alert(), triage=Decision())
    basis = " ".join(s.text for s in explanation.verdict_basis)
    assert "flagged for human review" in basis


# ── Degraded inputs ─────────────────────────────────────────────────────────


def test_a_schema_refusal_is_reported_as_a_decision_not_an_absence():
    """"No model output" and "the model refused" are different facts."""
    detection = {
        "status": "insufficient_data",
        "lstm_mapping": {
            "mapping_status": "unsupported", "coverage": 0.0244,
            "min_coverage": 0.9, "schema_id": "nslkdd_41",
        },
    }
    explanation = build_explanation(make_alert(), detection=detection)
    text = " ".join(s.text for s in explanation.why_flagged)
    assert "declined to score" in text
    assert "2.4%" in text and "90.0%" in text
    assert any("schema gap, not a finding" in c for c in explanation.caveats)


def test_an_alert_with_almost_no_fields_still_explains_itself():
    bare = Alert(id="alert-bare", ts=WHEN, severity=Severity.INFO)
    explanation = build_explanation(bare)
    assert explanation.what_happened, "there must be something to print"
    assert explanation.verdict == "inconclusive"
    assert explanation.severity_meaning


def test_an_alert_with_no_severity_says_its_urgency_is_unknown():
    class Bare:
        id = "x"
        ts = WHEN
        severity = None

    explanation = build_explanation(Bare())
    assert "unknown" in explanation.severity_meaning


def test_a_very_long_raw_log_is_truncated():
    explanation = build_explanation(make_alert(raw_log="A" * 5000))
    raw = [s.text for s in explanation.evidence if s.text.startswith("Raw log")][0]
    assert len(raw) < 400
    assert raw.endswith("...")


def test_building_is_pure_and_does_no_io():
    """No store, no model: the builder only formats what it was handed."""
    explanation = build_explanation(make_alert(), triage=make_triage())
    again = build_explanation(make_alert(), triage=make_triage())
    assert explanation.to_dict() == again.to_dict()


def test_it_serialises(tmp_path):
    import json

    payload = build_explanation(make_alert(), triage=make_triage()).to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["verdict"] == "malicious"
    assert payload["what_happened"][0]["origin"] == "observed"


# ── Rendering ───────────────────────────────────────────────────────────────


def _render(explanation) -> str:
    from rich.console import Console

    console = Console(record=True, width=120)
    render_explanation(explanation, console)
    return console.export_text()


def test_the_rendering_labels_every_line_with_its_origin():
    text = _render(build_explanation(make_alert(), triage=make_triage()))
    assert "(observed)" in text
    assert "(model)" in text


def test_the_rendering_shows_the_verdict_and_confidence():
    text = _render(build_explanation(make_alert(), triage=make_triage()))
    assert "MALICIOUS" in text
    assert "88%" in text


def test_the_rendering_names_the_explanation_source():
    explanation = build_explanation(
        make_alert(), triage=make_triage(), provenance="stored investigation"
    )
    assert "stored investigation" in _render(explanation)


def test_the_rendering_of_an_unassessed_alert_does_not_claim_a_verdict():
    text = _render(build_explanation(make_alert()))
    assert "INCONCLUSIVE" in text
    assert "MALICIOUS" not in text
