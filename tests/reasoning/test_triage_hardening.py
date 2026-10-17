"""Structured-output hardening and consolidated IOC grounding (issue #135)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
import requests
import responses

from src.models import Alert, Severity
from src.models.triage_result import ExtractedIOC, IOCSupport, TriageResult
from src.reasoning.context_window import CorrelationContext
from src.reasoning.hallucination_guard import collect_alert_text, find_hallucinated_iocs
from src.reasoning.ioc_grounding import (
    EvidenceIndex,
    assess_iocs,
    build_evidence_index,
    collect_input_text,
    ground_result,
)
from src.reasoning.llm_client import LLMClient, LLMClientError, LLMTimeoutError
from src.reasoning.triage import AlertTriager, TriageError, _collect_input_text, _ground_iocs, _parse_and_validate

HOST = "http://localhost:11434"


def _alert(**kw) -> Alert:
    base = dict(
        id="a-1", ts=datetime(2026, 7, 1, tzinfo=timezone.utc), severity=Severity.HIGH, rule_id="5712",
        rule_description="sshd: brute force", source_ip="10.0.0.50", user="root", agent_id="web-01",
        raw_log="Failed password for root from 10.0.0.50 port 22 ssh2",
    )
    base.update(kw)
    return Alert(**base)


def _ctx(summary: str = "") -> CorrelationContext:
    return CorrelationContext(alert_id="a-1", related_alerts=[], summary_text=summary, token_estimate=0, truncated=False)


def _valid(**over) -> dict:
    base = {
        "verdict": "monitor",
        "confidence": 0.7,
        "reasoning_steps": ["Repeated failures from one internal host."],
        "recommended_actions": ["Review the host."],
        "extracted_iocs": [],
    }
    base.update(over)
    return base


# --------------------------------------------------------------------------- #
# Schema validation                                                            #
# --------------------------------------------------------------------------- #


class TestSchema:
    def test_unexpected_top_level_field_rejected(self) -> None:
        with pytest.raises(TriageError, match="unexpected field"):
            _parse_and_validate(json.dumps(_valid(raw_prompt="x")))

    def test_unexpected_ioc_field_rejected(self) -> None:
        bad = _valid(extracted_iocs=[{"ioc_type": "ip", "value": "10.0.0.50", "severity": "high"}])
        with pytest.raises(TriageError, match="unexpected field"):
            _parse_and_validate(json.dumps(bad))

    def test_model_supplied_support_is_ignored(self) -> None:
        payload = _valid(extracted_iocs=[{"ioc_type": "ip", "value": "1.2.3.4", "support": "supported", "evidence_refs": ["alert.raw_log"]}])
        result = _parse_and_validate(json.dumps(payload))
        assert result.extracted_iocs[0].support is None
        assert result.extracted_iocs[0].evidence_refs == []

    @pytest.mark.parametrize(
        "override",
        [
            {"reasoning_steps": []},
            {"reasoning_steps": ["  "]},
            {"confidence": float("nan")},
            {"verdict": "probably_fine"},
            {"verdict": None},
            {"extracted_iocs": [{"ioc_type": "ip", "value": " "}]},
            {"extracted_iocs": [{"ioc_type": "ip", "value": "1.2.3.4", "basis": "guessed"}]},
            {"findings": [{"statement": ""}]},
        ],
    )
    def test_incomplete_or_malformed_output_rejected(self, override) -> None:
        text = json.dumps(_valid(**override)).replace("NaN", "NaN")
        with pytest.raises(TriageError):
            _parse_and_validate(text)

    def test_unknown_verdict_never_defaults_to_benign(self) -> None:
        with pytest.raises(TriageError):
            _parse_and_validate(json.dumps(_valid(verdict="unknown")))

    def test_findings_assumptions_hypotheses_accepted(self) -> None:
        result = _parse_and_validate(json.dumps(_valid(
            findings=[{"statement": "Five failures in 1 min", "evidence_refs": ["alert.raw_log"]}],
            assumptions=["Host is a workstation"],
            hypotheses=["User forgot password"],
        )))
        assert result.findings[0].evidence_refs == ["alert.raw_log"]
        assert result.assumptions and result.hypotheses


# --------------------------------------------------------------------------- #
# IOC grounding                                                                #
# --------------------------------------------------------------------------- #


class TestGrounding:
    def test_whole_token_matching(self) -> None:
        index = EvidenceIndex.from_text("connection from 10.0.0.50 to 110.0.0.5x")
        assessed = assess_iocs(
            [ExtractedIOC(ioc_type="ip", value="10.0.0.5"), ExtractedIOC(ioc_type="ip", value="10.0.0.50")], index
        )
        assert [a.support for a in assessed] == [IOCSupport.UNSUPPORTED, IOCSupport.SUPPORTED]

    def test_sentence_punctuation_still_matches(self) -> None:
        index = EvidenceIndex.from_text("Blocked 203.0.113.7.")
        assert assess_iocs([ExtractedIOC(ioc_type="ip", value="203.0.113.7")], index)[0].support is IOCSupport.SUPPORTED

    def test_hash_matching_is_case_insensitive(self) -> None:
        index = EvidenceIndex.from_text("sha256 ABCDEF0123")
        assert assess_iocs([ExtractedIOC(ioc_type="hash", value="abcdef0123")], index)[0].support is IOCSupport.SUPPORTED

    def test_classification_supported_inferred_unsupported(self) -> None:
        index = build_evidence_index(_alert(), _ctx("prior alert from 198.51.100.4"), ["log: user=mallory"])
        assessed = assess_iocs(
            [
                ExtractedIOC(ioc_type="ip", value="10.0.0.50"),
                ExtractedIOC(ioc_type="ip", value="198.51.100.4"),
                ExtractedIOC(ioc_type="username", value="mallory"),
                ExtractedIOC(ioc_type="domain", value="c2.example", basis="inferred"),
                ExtractedIOC(ioc_type="ip", value="192.0.2.99"),
            ],
            index,
        )
        assert [a.support for a in assessed] == [
            IOCSupport.SUPPORTED, IOCSupport.SUPPORTED, IOCSupport.SUPPORTED, IOCSupport.INFERRED, IOCSupport.UNSUPPORTED,
        ]
        assert "alert.source_ip" in assessed[0].evidence_refs and "alert.raw_log" in assessed[0].evidence_refs
        assert assessed[1].evidence_refs == ["context.related_alerts"]
        assert assessed[2].evidence_refs == ["log_entries[0]"]
        assert assessed[3].evidence_refs == [] and assessed[4].evidence_refs == []

    def test_inferred_iocs_are_not_presented_as_observed(self) -> None:
        result = TriageResult.model_validate(_valid(extracted_iocs=[
            {"ioc_type": "ip", "value": "10.0.0.50"},
            {"ioc_type": "domain", "value": "c2.example", "basis": "inferred"},
            {"ioc_type": "ip", "value": "192.0.2.99"},
        ]))
        grounded = ground_result(result, build_evidence_index(_alert()))
        assert [i.value for i in grounded.extracted_iocs] == ["10.0.0.50"]
        assert [i.value for i in grounded.inferred_iocs] == ["c2.example"]
        assert len(grounded.ioc_assessments) == 3  # audit trail keeps everything

    def test_findings_without_valid_evidence_become_assumptions(self) -> None:
        result = TriageResult.model_validate(_valid(findings=[
            {"statement": "Failures seen", "evidence_refs": ["alert.raw_log"]},
            {"statement": "Attacker is APT29", "evidence_refs": ["threat_report"]},
            {"statement": "Unreferenced claim"},
        ]))
        grounded = ground_result(result, build_evidence_index(_alert()))
        assert [f.statement for f in grounded.findings] == ["Failures seen"]
        assert any("APT29" in a for a in grounded.assumptions)
        assert any("Unreferenced" in a for a in grounded.assumptions)

    def test_triage_and_guard_use_one_definition(self) -> None:
        alert, ctx, logs = _alert(), _ctx("history 198.51.100.4"), ["x 192.0.2.10"]
        assert _collect_input_text(alert, ctx, logs) == collect_input_text(alert, ctx, logs)
        assert collect_alert_text(alert, ctx, logs) == collect_input_text(alert, ctx, logs)

    @pytest.mark.parametrize("value", ["10.0.0.50", "10.0.0.5", "root", "web-01", "192.0.2.10", "nope", "50 port"])
    def test_triage_grounding_and_guard_cannot_disagree(self, value) -> None:
        alert, ctx, logs = _alert(), _ctx(), ["x 192.0.2.10"]
        text = collect_input_text(alert, ctx, logs)
        result = TriageResult.model_validate(_valid(extracted_iocs=[{"ioc_type": "ip", "value": value}]))
        grounded = _ground_iocs(result, text)
        hallucinated = find_hallucinated_iocs(result.extracted_iocs, text)
        assert bool(grounded.extracted_iocs) == (not hallucinated)


# --------------------------------------------------------------------------- #
# Triager end to end                                                           #
# --------------------------------------------------------------------------- #


def _ok(payload: dict) -> dict:
    return {"response": json.dumps(payload), "prompt_eval_count": 1, "eval_count": 1}


class TestTriager:
    @responses.activate
    def test_unsupported_iocs_reach_the_guard(self) -> None:
        """Regression: the triager used to drop hallucinated IOCs before the guard saw them."""
        responses.add(responses.POST, f"{HOST}/api/generate", json=_ok(_valid(extracted_iocs=[
            {"ioc_type": "ip", "value": "10.0.0.50"}, {"ioc_type": "ip", "value": "192.0.2.99"},
        ])))
        triager = AlertTriager(LLMClient(host=HOST, retry_backoff_seconds=0.001), model="m")
        result = triager.triage(_alert(), _ctx())
        assert [i.value for i in result.extracted_iocs] == ["10.0.0.50"]
        hallucinated = find_hallucinated_iocs(result.ioc_assessments, result.input_text)
        assert [h.value for h in hallucinated] == ["192.0.2.99"]

    @responses.activate
    def test_generation_options_are_sent(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", json=_ok(_valid()))
        triager = AlertTriager(LLMClient(host=HOST), model="m", generation_options={"temperature": 0, "seed": 7})
        triager.triage(_alert(), _ctx())
        body = json.loads(responses.calls[0].request.body)
        assert body["options"] == {"temperature": 0, "seed": 7}
        assert triager.last_attempts == 1

    @responses.activate
    def test_no_options_by_default(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", json=_ok(_valid()))
        AlertTriager(LLMClient(host=HOST), model="m").triage(_alert(), _ctx())
        assert "options" not in json.loads(responses.calls[0].request.body)

    @responses.activate
    def test_attempts_counted_across_retries(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", json={"response": "not json"})
        responses.add(responses.POST, f"{HOST}/api/generate", json=_ok(_valid()))
        triager = AlertTriager(LLMClient(host=HOST), model="m")
        triager.triage(_alert(), _ctx())
        assert triager.last_attempts == 2

    @responses.activate
    def test_timeout_raises_typed_error(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", body=requests.exceptions.ReadTimeout("slow"))
        client = LLMClient(host=HOST, max_retries=0)
        with pytest.raises(LLMTimeoutError):
            client.generate("hi", model="m")

    @responses.activate
    def test_connection_failure_is_not_a_timeout(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", body=requests.exceptions.ConnectionError("down"))
        with pytest.raises(LLMClientError) as excinfo:
            LLMClient(host=HOST, max_retries=0).generate("hi", model="m")
        assert not isinstance(excinfo.value, LLMTimeoutError)
