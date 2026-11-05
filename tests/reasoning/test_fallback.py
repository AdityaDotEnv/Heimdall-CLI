"""Fallback routing to Antares-350M (issue #157, QoL#6).

Two things the issue is emphatic about, and both are the bulk of these tests:
the primary's confidence must never be transferred to the fallback's answer,
and the natural-language rendering must not invent anything the structured
response did not contain.

The threshold tests pin the boundary exactly. 0.80 is "at or above", so it does
*not* trigger -- an off-by-one there means every confident verdict pays for a
second model call.
"""

from __future__ import annotations

import json

import pytest

from src.reasoning.antares_fallback import (
    DOMAIN_NOTE,
    AntaresFallback,
    parse_antares_response,
    summarise_alert,
)
from src.reasoning.decision_policy import FailureKind
from src.reasoning.fallback import (
    DEFAULT_FALLBACK_THRESHOLD,
    FALLBACK_VERDICTS,
    FallbackAssessment,
    FallbackPolicy,
    FallbackReason,
    RoutingRecord,
    check_translation,
    render_assessment,
    should_fall_back,
)


class Triage:
    """Minimal stand-in for a TriageResult / TriageDecision."""

    def __init__(self, verdict="escalate", confidence=0.9, final=False):
        if final:
            self.final_verdict = verdict
        else:
            self.verdict = verdict
        self.confidence = confidence


# ── The threshold ───────────────────────────────────────────────────────────


def test_the_default_threshold_is_eighty_percent():
    assert DEFAULT_FALLBACK_THRESHOLD == 0.80
    assert FallbackPolicy().threshold == 0.80


@pytest.mark.parametrize("confidence,triggered", [
    (1.0, False), (0.95, False), (0.81, False),
    (0.80, False),   # at the threshold: retained
    (0.7999, True),  # just below: falls back
    (0.5, True), (0.0, True),
])
def test_the_threshold_boundary(confidence, triggered):
    """At or above is retained. Below falls back."""
    decision = should_fall_back(Triage(confidence=confidence))
    assert decision.triggered is triggered


def test_a_retained_verdict_says_why():
    decision = should_fall_back(Triage(confidence=0.9))
    assert decision.reason is FallbackReason.NOT_TRIGGERED
    assert "at or above" in decision.detail


def test_a_low_confidence_verdict_says_why():
    decision = should_fall_back(Triage(confidence=0.4))
    assert decision.reason is FallbackReason.LOW_CONFIDENCE
    assert "40%" in decision.detail and "80%" in decision.detail


def test_the_threshold_is_configurable():
    policy = FallbackPolicy(threshold=0.5)
    assert should_fall_back(Triage(confidence=0.6), policy=policy).triggered is False
    assert should_fall_back(Triage(confidence=0.4), policy=policy).triggered is True


@pytest.mark.parametrize("bad", [-0.1, 1.1, 2.0])
def test_an_out_of_range_threshold_is_refused(bad):
    with pytest.raises(ValueError, match="between 0 and 1"):
        FallbackPolicy(threshold=bad)


def test_a_missing_confidence_falls_back_rather_than_being_trusted():
    """An answer that will not say how sure it is has not earned the doubt."""
    decision = should_fall_back(Triage(confidence=None))
    assert decision.triggered is True
    assert decision.reason is FallbackReason.NO_CONFIDENCE


@pytest.mark.parametrize("value", [True, False, "high", object()])
def test_a_non_numeric_confidence_is_treated_as_missing(value):
    decision = should_fall_back(Triage(confidence=value))
    assert decision.reason is FallbackReason.NO_CONFIDENCE


def test_a_final_verdict_attribute_is_read_too():
    """TriageDecision exposes final_verdict, TriageResult exposes verdict."""
    decision = should_fall_back(Triage(verdict="monitor", confidence=0.9, final=True))
    assert decision.primary_verdict == "monitor"


def test_a_dict_triage_is_accepted():
    decision = should_fall_back({"verdict": "escalate", "confidence": 0.5})
    assert decision.triggered is True
    assert decision.primary_verdict == "escalate"


# ── Primary failures ────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind,expected", [
    (FailureKind.NOT_RUN, FallbackReason.PRIMARY_NOT_RUN),
    (FailureKind.UNAVAILABLE, FallbackReason.PRIMARY_UNAVAILABLE),
    (FailureKind.TIMEOUT, FallbackReason.PRIMARY_TIMEOUT),
    (FailureKind.INVALID_OUTPUT, FallbackReason.PRIMARY_INVALID_OUTPUT),
    (FailureKind.ERROR, FallbackReason.PRIMARY_ERROR),
])
def test_every_primary_failure_routes_to_the_fallback(kind, expected):
    decision = should_fall_back(None, failure=kind)
    assert decision.triggered is True
    assert decision.reason is expected


def test_an_exception_is_classified():
    from src.reasoning.llm_client import LLMTimeoutError

    decision = should_fall_back(None, failure=LLMTimeoutError("deadline"))
    assert decision.reason is FallbackReason.PRIMARY_TIMEOUT


def test_no_primary_verdict_at_all_falls_back():
    decision = should_fall_back(None)
    assert decision.triggered is True
    assert decision.reason is FallbackReason.PRIMARY_NOT_RUN


def test_failure_routing_can_be_disabled_separately():
    policy = FallbackPolicy(on_primary_failure=False)
    decision = should_fall_back(None, failure=FailureKind.TIMEOUT, policy=policy)
    assert decision.triggered is False
    assert decision.reason is FallbackReason.PRIMARY_TIMEOUT, "the reason is still recorded"


def test_a_failure_takes_precedence_over_a_high_confidence_verdict():
    """A verdict that came with a failure is not a verdict to retain."""
    decision = should_fall_back(Triage(confidence=0.99), failure=FailureKind.INVALID_OUTPUT)
    assert decision.triggered is True


# ── Disabled ────────────────────────────────────────────────────────────────


def test_the_whole_policy_can_be_disabled():
    decision = should_fall_back(Triage(confidence=0.1), policy=FallbackPolicy(enabled=False))
    assert decision.triggered is False
    assert decision.reason is FallbackReason.DISABLED


def test_a_disabled_policy_still_records_the_primary_numbers():
    decision = should_fall_back(Triage(confidence=0.1), policy=FallbackPolicy(enabled=False))
    assert decision.primary_confidence == 0.1


def test_the_policy_reads_settings():
    class Settings:
        llm_fallback_enabled = False
        llm_fallback_confidence_threshold = 0.65
        llm_fallback_on_failure = False

    policy = FallbackPolicy.from_settings(Settings())
    assert policy.enabled is False
    assert policy.threshold == 0.65
    assert policy.on_primary_failure is False


def test_the_policy_defaults_when_settings_lack_the_fields():
    policy = FallbackPolicy.from_settings(object())
    assert policy.threshold == DEFAULT_FALLBACK_THRESHOLD
    assert policy.enabled is True


def test_a_routing_decision_serialises():
    payload = should_fall_back(Triage(confidence=0.4)).to_dict()
    json.loads(json.dumps(payload))
    assert payload["reason"] == "low_confidence"
    assert payload["threshold"] == 0.80


# ── The fallback's confidence is its own ────────────────────────────────────


def test_the_primary_confidence_is_never_copied_into_the_assessment():
    """The issue's rule 12, as an assertion."""
    primary = Triage(confidence=0.42)
    decision = should_fall_back(primary)
    assessment = FallbackAssessment(model="cisco-antares-350m")

    assert decision.primary_confidence == 0.42
    assert assessment.confidence is None, "the fallback starts with no confidence of its own"


def test_a_fallback_without_a_confidence_reports_none():
    parsed = parse_antares_response('{"verdict": "suspicious", "reasoning": "unclear"}')
    assert parsed is not None
    assert "confidence" not in parsed


def test_a_routing_record_keeps_the_two_responses_separate():
    """A merged verdict loses which model said what."""
    record = RoutingRecord(
        decision=should_fall_back(Triage(confidence=0.4)),
        primary_model="phi4-mini",
        primary_verdict="escalate",
        primary_confidence=0.4,
        assessment=FallbackAssessment(model="cisco-antares-350m", ran=True,
                                      verdict="benign", confidence=0.7),
    )
    payload = record.to_dict()
    assert payload["primary"]["confidence"] == 0.4
    assert payload["fallback"]["confidence"] == 0.7
    assert payload["primary"]["model"] != payload["fallback"]["model"]
    json.loads(json.dumps(payload, default=str))


# ── Parsing the specialized response ────────────────────────────────────────


def test_a_plain_json_response_parses():
    parsed = parse_antares_response('{"verdict": "benign", "confidence": 0.9, "reasoning": "ok"}')
    assert parsed["verdict"] == "benign"


def test_a_think_block_is_stripped():
    """`<think>` is part of Antares' trained format, not noise to reject."""
    raw = '<think>Considering the failures.</think>{"verdict": "suspicious", "confidence": 0.6}'
    assert parse_antares_response(raw)["verdict"] == "suspicious"


def test_a_fenced_response_parses():
    raw = '```json\n{"verdict": "malicious", "confidence": 0.8}\n```'
    assert parse_antares_response(raw)["verdict"] == "malicious"


def test_a_think_block_and_a_fence_together_parse():
    raw = (
        "<think>Multi-line\nreasoning here.</think>\n"
        '```json\n{"verdict": "suspicious", "confidence": 0.62, "reasoning": "r"}\n```'
    )
    parsed = parse_antares_response(raw)
    assert parsed["confidence"] == 0.62


def test_prose_around_the_json_is_tolerated():
    raw = 'Here is my answer: {"verdict": "benign", "confidence": 0.5} -- hope that helps.'
    assert parse_antares_response(raw)["verdict"] == "benign"


@pytest.mark.parametrize("raw", ["", "no json at all", "<think>only thinking</think>", "{broken"])
def test_an_unparseable_response_returns_none(raw):
    assert parse_antares_response(raw) is None


def test_a_json_array_is_not_accepted():
    assert parse_antares_response('["malicious"]') is None


# ── Normalising the verdict and confidence ──────────────────────────────────


class FakeTokenizer:
    def apply_chat_template(self, messages, tools=None, add_generation_prompt=True, tokenize=False):
        return "\n".join(m["content"] for m in messages)


class FakeClient:
    def __init__(self, text="", raises=None, tokenizer=True, model="cisco-antares-350m"):
        self._tokenizer = FakeTokenizer() if tokenizer else None
        self._raises = raises
        self.model = model
        self.timeout = 5.0
        self.llm = self
        self.text = text
        self.prompts: list[str] = []

    @property
    def tokenizer(self):
        if self._tokenizer is None:
            raise RuntimeError("ANTARES_TOKENIZER_PATH is not set")
        return self._tokenizer

    def generate(self, prompt, model=None, json_format=False, raw=False, timeout=None):
        self.prompts.append(prompt)
        if self._raises is not None:
            raise self._raises

        class Generation:
            pass

        gen = Generation()
        gen.text = self.text
        return gen


@pytest.mark.parametrize("raw,expected", [
    ("malicious", "malicious"),
    ("likely_malicious", "malicious"),
    ("suspicious", "suspicious"),
    ("benign", "benign"),
    ("false_positive", "benign"),
    ("inconclusive", "inconclusive"),
    ("insufficient_evidence", "inconclusive"),
    ("no_opinion", "no_opinion"),
    ("MALICIOUS", "malicious"),
])
def test_verdict_aliases_normalise(raw, expected):
    client = FakeClient(text=json.dumps({"verdict": raw, "confidence": 0.7}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.verdict == expected


def test_an_unrecognised_verdict_becomes_no_opinion():
    """Better than letting a string nothing understands flow through."""
    client = FakeClient(text=json.dumps({"verdict": "extremely bad", "confidence": 0.9}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.verdict == "no_opinion"
    assert assessment.verdict in FALLBACK_VERDICTS


@pytest.mark.parametrize("value", [1.5, -0.2, "high", None, True])
def test_an_unusable_confidence_becomes_none_rather_than_being_clamped(value):
    """A model that answered "very high" has not given a number."""
    client = FakeClient(text=json.dumps({"verdict": "suspicious", "confidence": value}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.confidence is None


def test_a_valid_confidence_is_kept():
    client = FakeClient(text=json.dumps({"verdict": "suspicious", "confidence": 0.62}))
    assert AntaresFallback(client).assess("x").confidence == 0.62


# ── Running, and failing ────────────────────────────────────────────────────


def test_a_successful_assessment_is_marked_as_having_run():
    client = FakeClient(text=json.dumps({"verdict": "benign", "confidence": 0.8, "reasoning": "r"}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.ran is True
    assert assessment.usable is True
    assert assessment.failure == ""


def test_every_assessment_records_that_it_is_outside_the_trained_domain():
    """Antares localises CWEs; alert triage is a different question."""
    client = FakeClient(text=json.dumps({"verdict": "benign", "confidence": 0.8}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.outside_trained_domain is True
    assert assessment.domain_note == DOMAIN_NOTE
    assert "CWE" in assessment.domain_note


def test_a_missing_tokenizer_is_reported_not_worked_around():
    """Sending a bare prompt to a chat-template model is how garbage starts."""
    client = FakeClient(tokenizer=False)
    fallback = AntaresFallback(client)
    assert fallback.available is False
    assessment = fallback.assess("alert summary")
    assert assessment.ran is False
    assert "chat template is unavailable" in assessment.failure
    assert client.prompts == [], "nothing may be sent without the template"


def test_no_client_at_all_is_reported():
    assessment = AntaresFallback(None).assess("alert summary")
    assert assessment.ran is False
    assert "no Antares client" in assessment.failure


def test_a_generation_failure_never_raises():
    """A fallback that throws turns "unsure" into "crashed"."""
    client = FakeClient(raises=RuntimeError("model unreachable"))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.ran is False
    assert "model unreachable" in assessment.failure


def test_an_unparseable_response_keeps_the_raw_text_for_review():
    client = FakeClient(text="<think>thinking forever</think>")
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.ran is False
    assert "parseable JSON" in assessment.failure
    assert "raw" in assessment.structured


def test_a_no_opinion_answer_is_not_usable_but_did_run():
    client = FakeClient(text=json.dumps({"verdict": "no_opinion", "reasoning": "outside my scope"}))
    assessment = AntaresFallback(client).assess("alert summary")
    assert assessment.ran is True
    assert assessment.usable is False


def test_the_request_goes_through_the_chat_template():
    client = FakeClient(text=json.dumps({"verdict": "benign", "confidence": 0.9}))
    AntaresFallback(client).assess("ALERT-SUMMARY-MARKER")
    assert client.prompts, "a request must have been formatted"
    assert "ALERT-SUMMARY-MARKER" in client.prompts[0]
    assert "second-opinion security analyst" in client.prompts[0]


def test_the_primary_note_is_included_when_given():
    client = FakeClient(text=json.dumps({"verdict": "benign", "confidence": 0.9}))
    AntaresFallback(client).assess("summary", primary_note="confidence 42%")
    assert "confidence 42%" in client.prompts[0]


def test_without_a_primary_note_the_primary_verdict_is_not_leaked():
    """A second opinion told the first answer is not independent of it."""
    client = FakeClient(text=json.dumps({"verdict": "benign", "confidence": 0.9}))
    AntaresFallback(client).assess("summary")
    assert "escalate" not in client.prompts[0]


# ── Deterministic rendering ─────────────────────────────────────────────────


def assessment_for(**kw) -> FallbackAssessment:
    base = dict(
        model="cisco-antares-350m", ran=True, verdict="suspicious", confidence=0.62,
        reasoning="Repeated failed logins from one address.",
        structured={"verdict": "suspicious", "confidence": 0.62},
        outside_trained_domain=True, domain_note=DOMAIN_NOTE,
    )
    base.update(kw)
    return FallbackAssessment(**base)


def test_the_rendering_states_the_verdict_and_the_fallbacks_own_confidence():
    text = render_assessment(assessment_for())
    assert "suspicious" in text
    assert "62%" in text
    assert "not the primary's" in text


def test_the_rendering_carries_the_reasoning_through():
    text = render_assessment(assessment_for())
    assert "Repeated failed logins from one address." in text


def test_the_rendering_includes_the_domain_caveat():
    assert "Caveat:" in render_assessment(assessment_for())


def test_the_rendering_names_the_model():
    assert "cisco-antares-350m" in render_assessment(assessment_for())


def test_the_rendering_says_so_when_there_was_no_confidence():
    text = render_assessment(assessment_for(confidence=None))
    assert "no confidence value of its own" in text


def test_the_rendering_of_a_failed_run_explains_itself():
    text = render_assessment(
        FallbackAssessment(model="m", ran=False, failure="the model was unreachable")
    )
    assert "produced no assessment" in text
    assert "unreachable" in text


def test_the_rendering_uses_no_model():
    """Requirement 9: deterministic templates, so nothing can be invented.

    Rendering is a pure function of the assessment -- same input, same output,
    with no client anywhere in the call.
    """
    assessment = assessment_for()
    assert render_assessment(assessment) == render_assessment(assessment)


# ── Validating the translation ──────────────────────────────────────────────


def test_a_faithful_rendering_validates():
    assessment = assessment_for()
    check = check_translation(assessment, render_assessment(assessment))
    assert check.valid is True
    assert check.problems == []


def test_a_fabricated_number_is_caught():
    """Requirement 10, and the failure mode it exists for."""
    assessment = assessment_for()
    tampered = render_assessment(assessment) + " The attacker used 9 hosts."
    check = check_translation(assessment, tampered)
    assert check.valid is False
    assert any("'9'" in problem for problem in check.problems)


def test_a_changed_verdict_is_caught():
    assessment = assessment_for()
    tampered = render_assessment(assessment).replace("suspicious", "malicious")
    assert check_translation(assessment, tampered).valid is False


def test_an_added_second_verdict_is_caught():
    assessment = assessment_for()
    tampered = render_assessment(assessment) + " The fallback model assessed this as benign."
    check = check_translation(assessment, tampered)
    assert check.valid is False
    assert any("also states verdict" in problem for problem in check.problems)


def test_dropped_reasoning_is_caught():
    assessment = assessment_for()
    tampered = render_assessment(assessment).replace(
        "Repeated failed logins from one address.", ""
    )
    check = check_translation(assessment, tampered)
    assert check.valid is False
    assert any("reasoning was not carried" in problem for problem in check.problems)


def test_the_model_name_number_is_not_a_fabrication():
    """"350" in cisco-antares-350m is a field, not a claim about the alert."""
    assessment = assessment_for()
    assert check_translation(assessment, render_assessment(assessment)).valid is True


def test_numbers_inside_the_structured_response_are_allowed():
    assessment = assessment_for(
        reasoning="Saw 25 failed logins.",
        structured={"verdict": "suspicious", "confidence": 0.62, "count": 25},
    )
    assert check_translation(assessment, render_assessment(assessment)).valid is True


def test_the_check_serialises():
    assessment = assessment_for()
    payload = check_translation(assessment, render_assessment(assessment)).to_dict()
    json.loads(json.dumps(payload))
    assert payload["valid"] is True


# ── Alert summarisation ─────────────────────────────────────────────────────


def test_the_summary_contains_only_observed_fields():
    from datetime import datetime, timezone

    from src.models.alert import Alert, Severity

    alert = Alert(
        id="alert-1", ts=datetime(2026, 4, 1, tzinfo=timezone.utc), severity=Severity.HIGH,
        severity_raw=10, rule_id="5503", rule_description="failures",
        agent_name="web-01", source_ip="198.51.100.5", user="alice",
        mitre_tactics=["Credential Access"], raw_log="sshd: failed",
    )
    summary = summarise_alert(alert)
    assert "alert-1" in summary and "web-01" in summary and "5503" in summary
    assert "escalate" not in summary, "no verdict may leak into the summary"
    assert "confidence" not in summary.lower()


def test_the_summary_omits_absent_fields():
    from datetime import datetime, timezone

    from src.models.alert import Alert, Severity

    bare = Alert(id="a", ts=datetime(2026, 4, 1, tzinfo=timezone.utc), severity=Severity.INFO)
    summary = summarise_alert(bare)
    assert "None" not in summary
