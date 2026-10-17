"""Disagreement and failure behaviour of the triage decision policy (issue #135).

One test per case in the issue's Phase 5 list. None may end in a silent benign.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
import requests
import responses

from src.models import Alert, Severity
from src.models.conflict import ConflictStatus, SecondaryValidation, SecondaryValidationVerdict
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.models.triage_result import TriageResult, TriageVerdict
from src.reasoning.context_window import CorrelationContext
from src.reasoning.decision_policy import FailureKind, classify_failure, resolve_triage
from src.reasoning.hallucination_guard import HallucinationGuard
from src.reasoning.llm_client import LLMClient, LLMClientError, LLMTimeoutError
from src.reasoning.triage import AlertTriager, TriageError

HOST = "http://localhost:11434"


def _triage(verdict: str, confidence: float = 0.9, iocs=None) -> TriageResult:
    return TriageResult(
        verdict=verdict, confidence=confidence, reasoning_steps=["s"], recommended_actions=["a"],
        extracted_iocs=iocs or [],
    )


def _ml(predicted: str, confidence: float = 0.95) -> ThreatClassification:
    return ThreatClassification(
        id="tc", alert_id="a-1", model_family=ModelFamily.CNN_CICIDS2017, model_version="v1",
        predicted_class=predicted, confidence=confidence,
    )


def _alert() -> Alert:
    return Alert(
        id="a-1", ts=datetime(2026, 7, 1, tzinfo=timezone.utc), severity=Severity.HIGH,
        source_ip="10.0.0.50", raw_log="Failed password from 10.0.0.50",
    )


class _Store:
    def __init__(self, fail: bool = False) -> None:
        self.fail, self.saved = fail, []

    def save(self, record) -> None:
        if self.fail:
            raise OSError("database is locked")
        self.saved.append(record)


def _guard(store=None, secondary_text: str | None = None) -> HallucinationGuard:
    client = LLMClient(host=HOST, max_retries=0)
    return HallucinationGuard(
        llm_client=client, secondary_model="validator", store=store,
        secondary_validation_enabled=secondary_text is not None,
    )


class TestDisagreement:
    def test_ml_benign_llm_escalate(self) -> None:
        decision = resolve_triage(_triage("escalate"), _ml("benign"))
        assert decision.final_verdict is TriageVerdict.ESCALATE
        assert decision.needs_review

    def test_ml_malicious_llm_benign_is_escalated(self) -> None:
        decision = resolve_triage(_triage("benign", 0.99), _ml("attack"))
        assert decision.final_verdict is TriageVerdict.ESCALATE
        assert decision.needs_review
        assert not decision.is_benign

    def test_ml_malicious_llm_benign_secondary_sides_with_llm_still_not_benign(self) -> None:
        guard = _guard()
        record = guard.check(_alert(), _triage("benign"), _ml("attack"), triage_prompt="p", triage_response="r")
        record.secondary_validation = SecondaryValidation(
            model_name="v", verdict=SecondaryValidationVerdict.AGREES_WITH_LLM, confidence=0.9, reasoning="x"
        )
        decision = resolve_triage(_triage("benign"), _ml("attack"), record)
        assert decision.final_verdict is TriageVerdict.MONITOR
        assert decision.needs_review

    def test_secondary_validator_disagreement_raises_severity(self) -> None:
        record = _guard().check(_alert(), _triage("monitor"), _ml("attack"), triage_prompt="p", triage_response="r")
        assert record.status is ConflictStatus.AGREEMENT  # monitor counts as not-cleared
        record.secondary_validation = SecondaryValidation(
            model_name="v", verdict=SecondaryValidationVerdict.AGREES_WITH_ML, confidence=0.8, reasoning="x"
        )
        decision = resolve_triage(_triage("monitor"), _ml("attack"), record)
        assert decision.final_verdict is TriageVerdict.ESCALATE

    def test_missing_ml_output(self) -> None:
        decision = resolve_triage(_triage("benign", 0.95), None)
        assert decision.final_verdict is TriageVerdict.BENIGN
        assert decision.ml_says_malicious is None
        assert any("no ML result" in r for r in decision.reasons)

    def test_llm_insufficient_data_is_not_compared(self) -> None:
        decision = resolve_triage(_triage("insufficient_data"), _ml("attack"))
        assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA
        assert decision.needs_review

    def test_unsupported_ioc_downgrades_benign(self) -> None:
        from src.reasoning.ioc_grounding import build_evidence_index, ground_result

        result = ground_result(
            _triage("benign", iocs=[{"ioc_type": "ip", "value": "192.0.2.99"}]), build_evidence_index(_alert())
        )
        decision = resolve_triage(result, None)
        assert decision.final_verdict is TriageVerdict.MONITOR
        assert decision.unsupported_iocs == 1
        assert decision.needs_review


class TestFailures:
    def test_missing_llm_output(self) -> None:
        decision = resolve_triage(None, _ml("benign"))
        assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA
        assert decision.failure is FailureKind.NOT_RUN
        assert decision.needs_review

    @responses.activate
    def test_invalid_json(self) -> None:
        for _ in range(3):
            responses.add(responses.POST, f"{HOST}/api/generate", json={"response": "{not json"})
        with pytest.raises(TriageError) as excinfo:
            AlertTriager(LLMClient(host=HOST), model="m").triage(_alert(), CorrelationContext("a-1", [], "", 0, False))
        decision = resolve_triage(None, None, failure=excinfo.value)
        assert decision.failure is FailureKind.INVALID_OUTPUT
        assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA

    @responses.activate
    def test_pydantic_validation_failure(self) -> None:
        bad = {"verdict": "benign", "confidence": 3.0, "reasoning_steps": ["x"], "recommended_actions": []}
        for _ in range(3):
            responses.add(responses.POST, f"{HOST}/api/generate", json={"response": json.dumps(bad)})
        with pytest.raises(TriageError, match="Pydantic"):
            AlertTriager(LLMClient(host=HOST), model="m").triage(_alert(), CorrelationContext("a-1", [], "", 0, False))

    def test_unclassified_error(self) -> None:
        decision = resolve_triage(None, None, failure=RuntimeError("bug"))
        assert decision.failure is FailureKind.ERROR
        assert decision.final_verdict is TriageVerdict.INSUFFICIENT_DATA

    def test_model_timeout(self) -> None:
        try:
            try:
                raise LLMTimeoutError("read timed out")
            except LLMTimeoutError as inner:
                raise RuntimeError("triage failed") from inner
        except RuntimeError as outer:
            assert classify_failure(outer) is FailureKind.TIMEOUT
            assert resolve_triage(None, None, failure=outer).final_verdict is TriageVerdict.INSUFFICIENT_DATA

    @responses.activate
    def test_model_unavailable(self) -> None:
        responses.add(responses.POST, f"{HOST}/api/generate", body=requests.exceptions.ConnectionError("refused"))
        with pytest.raises(LLMClientError) as excinfo:
            AlertTriager(LLMClient(host=HOST, max_retries=0), model="m").triage(_alert(), CorrelationContext("a-1", [], "", 0, False))
        assert classify_failure(excinfo.value) is FailureKind.UNAVAILABLE

    def test_conflict_store_write_failure_keeps_the_conflict(self) -> None:
        store = _Store(fail=True)
        record = _guard(store).check(_alert(), _triage("benign"), _ml("attack"), triage_prompt="P", triage_response="R")
        assert record.status is ConflictStatus.CONFLICT
        assert record.audit_persisted is False
        assert "database is locked" in record.audit_error
        decision = resolve_triage(_triage("benign"), _ml("attack"), record)
        assert decision.final_verdict is TriageVerdict.ESCALATE
        assert decision.needs_review
        assert any("not persisted" in r for r in decision.reasons)

    def test_conflicts_are_audited_with_full_prompt_and_response(self) -> None:
        store = _Store()
        record = _guard(store).check(
            _alert(), _triage("benign"), _ml("attack"), triage_prompt="FULL PROMPT", triage_response="FULL RESPONSE"
        )
        assert store.saved == [record]
        assert record.audit_persisted is True
        assert record.triage_prompt == "FULL PROMPT" and record.triage_response == "FULL RESPONSE"

    def test_agreement_is_not_persisted(self) -> None:
        store = _Store()
        record = _guard(store).check(_alert(), _triage("escalate"), _ml("attack"), triage_prompt="p", triage_response="r")
        assert record.status is ConflictStatus.AGREEMENT
        assert store.saved == [] and record.audit_persisted is None
