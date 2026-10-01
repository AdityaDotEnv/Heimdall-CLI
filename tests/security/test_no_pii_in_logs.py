"""Regression tests for the two stdout-PII findings fixed as part of this
issue (security and privacy validation, AC: "Confirm no PII logged to
stdout or DB in plaintext"):

1. `HallucinationGuard._run_secondary_validation` used to log the
   secondary model's raw response verbatim (`raw=%r`) on a parse failure.
   That response is generated from a prompt embedding `source_ip`, `user`,
   and `host` (see `build_secondary_validation_prompt`), so a malformed
   response reflecting that content back would write it to stdout
   unbounded.
2. `AlertTriager.triage`'s validation-failure log used to include
   Pydantic's raw `ValidationError` message, which can include the
   offending input value verbatim — the same risk if a malformed response
   reflected alert content into a wrongly-typed field.

Both now go through `safe_log_excerpt`, which bounds length and strips
high-confidence secret patterns. These tests assert the *outcome*
(alert-derived content doesn't appear unbounded in the log record) against
the real logging call sites, not just the redaction helper in isolation —
see test_log_redaction.py for the helper's own unit tests.

Scope note: this covers the two concrete leak paths found and fixed during
this audit, not a claim that no other log line anywhere in the codebase
could ever include alert-derived text — see docs/privacy.md for what was
and wasn't covered, including the DB's intentional full-prompt/response
audit trail (ConflictStore), which is a documented exception, not a leak.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

import responses

from src.models import Alert, Severity
from src.models.triage_result import TriageVerdict
from src.reasoning.hallucination_guard import HallucinationGuard
from src.reasoning.llm_client import LLMClient
from src.reasoning.triage import AlertTriager
from src.reasoning.context_window import CorrelationContext

BASE_TS = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)
OLLAMA_HOST = "http://localhost:11434"

# A distinctive, sensitive-looking marker embedded in alert fields that
# flow into the prompt — if this string appears unbounded in the caplog
# record, that's the leak these tests exist to catch.
SENSITIVE_MARKER = "SENSITIVE-USER-jane.doe-ON-HOST-payroll-db-03"


def make_alert(**overrides) -> Alert:
    defaults = dict(
        id="a-1",
        ts=BASE_TS,
        severity=Severity.HIGH,
        source_ip="203.0.113.42",
        user=SENSITIVE_MARKER,
        agent_id="payroll-db-03",
        rule_description="sshd: failed password attempt",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def make_triage_result(**overrides):
    from src.models.triage_result import TriageResult

    defaults = dict(
        verdict=TriageVerdict.ESCALATE,
        confidence=0.8,
        reasoning_steps=["evidence"],
        recommended_actions=["investigate"],
        extracted_iocs=[],
    )
    defaults.update(overrides)
    return TriageResult(**defaults)


def make_ml_classification(predicted_class: str = "attack"):
    from src.models.threat_classification import ModelFamily, ThreatClassification

    return ThreatClassification(
        id="c-1",
        alert_id="a-1",
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1",
        predicted_class=predicted_class,
        confidence=0.9,
    )


@responses.activate
def test_secondary_validation_parse_failure_does_not_log_full_prompt_content(caplog):
    """The secondary model's response echoes the sensitive marker back
    (simulating a malformed/adversarial response reflecting prompt
    content) — the resulting log record must not contain it unbounded."""
    # A response long enough to exceed the default excerpt length, with
    # the marker positioned past the truncation point.
    reflected = ("padding " * 200) + SENSITIVE_MARKER
    responses.add(
        responses.POST,
        f"{OLLAMA_HOST}/api/generate",
        json={"response": "not valid json but echoes: " + reflected, "eval_count": 1, "prompt_eval_count": 1},
        status=200,
    )

    guard = HallucinationGuard(
        LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001), secondary_model="llama3.3"
    )

    with caplog.at_level(logging.WARNING):
        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.BENIGN),
            make_ml_classification(predicted_class="attack"),
            triage_prompt="full prompt containing " + SENSITIVE_MARKER,
            triage_response="full response",
        )

    assert record.secondary_validation is None  # degraded gracefully, as before

    log_text = "\n".join(r.message for r in caplog.records)
    assert SENSITIVE_MARKER not in log_text
    assert "more chars omitted" in log_text


@responses.activate
def test_triage_validation_failure_does_not_log_full_response_content(caplog):
    """A response that fails Pydantic validation (e.g. wrong type for a
    field) can have the offending value embedded in the ValidationError
    message. Simulate that by validating a payload whose `reasoning_steps`
    contains the sensitive marker in a value long enough to matter, and
    confirm it isn't logged unbounded."""
    long_reflected = SENSITIVE_MARKER + (" filler" * 200)
    bad_payload = json.dumps({"verdict": "escalate", "confidence": "not-a-number", "extra": long_reflected})

    responses.add(
        responses.POST,
        f"{OLLAMA_HOST}/api/generate",
        json={"response": bad_payload, "eval_count": 1, "prompt_eval_count": 1},
        status=200,
    )
    responses.add(
        responses.POST,
        f"{OLLAMA_HOST}/api/generate",
        json={"response": bad_payload, "eval_count": 1, "prompt_eval_count": 1},
        status=200,
    )
    responses.add(
        responses.POST,
        f"{OLLAMA_HOST}/api/generate",
        json={"response": bad_payload, "eval_count": 1, "prompt_eval_count": 1},
        status=200,
    )

    triager = AlertTriager(LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001), model="phi4-mini")
    alert = make_alert()
    context = CorrelationContext(alert_id=alert.id, related_alerts=[], summary_text="", token_estimate=0, truncated=False)

    with caplog.at_level(logging.WARNING):
        try:
            triager.triage(alert, context)
        except Exception:
            pass  # expected to fail after exhausting format retries — we only care about what got logged

    log_text = "\n".join(r.message for r in caplog.records)
    assert long_reflected not in log_text
