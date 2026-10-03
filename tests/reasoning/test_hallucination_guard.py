"""Tests for the LLM response validation / hallucination guard layer.

Covers:
- Verdict cross-check (LLM vs CNN/LSTM) — agreement, conflict, insufficient_data
- IOC hallucination detection (independent of AlertTriager's own grounding)
- Secondary-model validation call: triggered only on conflict/hallucination,
  parses a valid response, and degrades gracefully on transport/parse failure
- Conflict persistence via ConflictStore (audit log: full prompt + response)
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
import responses

from src.models import Alert, Severity
from src.models.conflict import ConflictStatus, SecondaryValidationVerdict
from src.models.threat_classification import ModelFamily, ThreatClassification
from src.models.triage_result import ExtractedIOC, TriageResult, TriageVerdict
from src.reasoning.conflict_store import ConflictStore
from src.reasoning.hallucination_guard import (
    HallucinationGuard,
    collect_alert_text,
    compare_verdicts,
    find_hallucinated_iocs,
)
from src.reasoning.llm_client import LLMClient

BASE_TS = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)
OLLAMA_HOST = "http://localhost:11434"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_alert(alert_id: str = "a-1", **overrides) -> Alert:
    defaults = dict(
        id=alert_id,
        ts=BASE_TS,
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="sshd: failed password attempt",
        source_ip="203.0.113.42",
        dest_ip="10.0.0.5",
        user="root",
        agent_id="web-01",
        raw_log="Jun 30 12:00:00 web-01 sshd[1234]: Failed password for root from 203.0.113.42 port 22 ssh2",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def make_triage_result(**overrides) -> TriageResult:
    defaults = dict(
        verdict=TriageVerdict.BENIGN,
        confidence=0.8,
        reasoning_steps=["Traffic pattern matches known-benign automation."],
        recommended_actions=["No action needed."],
        extracted_iocs=[ExtractedIOC(ioc_type="ip", value="203.0.113.42", context="source IP")],
    )
    defaults.update(overrides)
    return TriageResult(**defaults)


def make_ml_classification(**overrides) -> ThreatClassification:
    defaults = dict(
        id="cls-1",
        alert_id="a-1",
        model_family=ModelFamily.CNN_CICIDS2017,
        model_version="v1",
        predicted_class="benign",
        confidence=0.9,
    )
    defaults.update(overrides)
    return ThreatClassification(**defaults)


def _ollama_ok(text: str) -> dict:
    return {"response": text, "prompt_eval_count": 10, "eval_count": 5}


def _secondary_json(**overrides) -> str:
    base = {
        "verdict": "agrees_with_ml",
        "confidence": 0.75,
        "reasoning": "The ML model's classification is better supported by the alert data.",
    }
    base.update(overrides)
    return json.dumps(base)


# ===========================================================================
# compare_verdicts
# ===========================================================================


class TestCompareVerdicts:
    def test_both_benign_is_agreement(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.BENIGN),
            make_ml_classification(predicted_class="benign"),
        )
        assert status == ConflictStatus.AGREEMENT
        assert llm_mal is False
        assert ml_mal is False

    def test_both_malicious_is_agreement(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="attack"),
        )
        assert status == ConflictStatus.AGREEMENT
        assert llm_mal is True
        assert ml_mal is True

    def test_monitor_counts_as_malicious_for_comparison(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.MONITOR),
            make_ml_classification(predicted_class="benign"),
        )
        assert status == ConflictStatus.CONFLICT
        assert llm_mal is True
        assert ml_mal is False

    def test_llm_benign_ml_attack_is_conflict(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.BENIGN),
            make_ml_classification(predicted_class="attack"),
        )
        assert status == ConflictStatus.CONFLICT
        assert llm_mal is False
        assert ml_mal is True

    def test_llm_escalate_ml_benign_is_conflict(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="benign"),
        )
        assert status == ConflictStatus.CONFLICT

    def test_lstm_anomaly_class_counts_as_malicious(self):
        status, _, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(model_family=ModelFamily.LSTM_NSLKDD, predicted_class="anomaly"),
        )
        assert ml_mal is True
        assert status == ConflictStatus.AGREEMENT

    def test_insufficient_data_is_not_comparable(self):
        status, llm_mal, ml_mal = compare_verdicts(
            make_triage_result(verdict=TriageVerdict.INSUFFICIENT_DATA),
            make_ml_classification(predicted_class="attack"),
        )
        assert status == ConflictStatus.INSUFFICIENT_DATA
        assert llm_mal is None
        assert ml_mal is True


# ===========================================================================
# IOC hallucination detection
# ===========================================================================


class TestFindHallucinatedIOCs:
    def test_grounded_ioc_not_flagged(self):
        iocs = [ExtractedIOC(ioc_type="ip", value="203.0.113.42")]
        result = find_hallucinated_iocs(iocs, "traffic from 203.0.113.42 was blocked")
        assert result == []

    def test_hallucinated_ioc_is_caught(self):
        """AC: inject a hallucinated IOC -> confirm guard catches it."""
        iocs = [
            ExtractedIOC(ioc_type="ip", value="203.0.113.42"),
            ExtractedIOC(ioc_type="ip", value="198.51.100.99", context="fabricated by the model"),
        ]
        input_text = "traffic from 203.0.113.42 was blocked"

        result = find_hallucinated_iocs(iocs, input_text)

        assert len(result) == 1
        assert result[0].value == "198.51.100.99"
        assert result[0].ioc_type == "ip"

    def test_empty_ioc_list_returns_empty(self):
        assert find_hallucinated_iocs([], "some text") == []

    def test_all_hallucinated(self):
        iocs = [ExtractedIOC(ioc_type="domain", value="totally-invented.example")]
        result = find_hallucinated_iocs(iocs, "nothing relevant here")
        assert len(result) == 1


class TestCollectAlertText:
    def test_includes_alert_fields(self):
        alert = make_alert()
        text = collect_alert_text(alert)
        assert alert.source_ip in text
        assert alert.raw_log in text
        assert alert.user in text

    def test_includes_log_entries(self):
        alert = make_alert()
        text = collect_alert_text(alert, log_entries=["extra correlated log line"])
        assert "extra correlated log line" in text


# ===========================================================================
# HallucinationGuard.check — agreement / conflict / insufficient_data
# ===========================================================================


class TestGuardAgreement:
    def test_agreement_no_secondary_call_no_persistence(self, tmp_path):
        store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST), secondary_model="llama3.3", store=store
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.BENIGN),
            make_ml_classification(predicted_class="benign"),
            triage_prompt="prompt text",
            triage_response="response text",
        )

        assert record.status == ConflictStatus.AGREEMENT
        assert record.secondary_validation is None
        assert record.hallucinated_iocs == []
        assert store.count() == 0

    def test_insufficient_data_no_secondary_call_no_persistence(self, tmp_path):
        store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST), secondary_model="llama3.3", store=store
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.INSUFFICIENT_DATA),
            make_ml_classification(predicted_class="attack"),
            triage_prompt="prompt text",
            triage_response="response text",
        )

        assert record.status == ConflictStatus.INSUFFICIENT_DATA
        assert record.secondary_validation is None
        assert store.count() == 0


class TestGuardConflict:
    @responses.activate
    def test_conflict_triggers_secondary_validation_and_persists(self, tmp_path):
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(_secondary_json()),
            status=200,
        )
        store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
            store=store,
        )

        alert = make_alert()
        record = guard.check(
            alert,
            make_triage_result(verdict=TriageVerdict.BENIGN),
            make_ml_classification(predicted_class="attack"),
            triage_prompt="full prompt sent to primary LLM",
            triage_response="full raw response from primary LLM",
        )

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is not None
        assert record.secondary_validation.verdict == SecondaryValidationVerdict.AGREES_WITH_ML
        assert record.secondary_validation.model_name == "llama3.3"

        # Persisted for audit, with the full prompt/response intact.
        assert store.count() == 1
        stored = store.list_for_alert(alert.id)
        assert len(stored) == 1
        assert stored[0].triage_prompt == "full prompt sent to primary LLM"
        assert stored[0].triage_response == "full raw response from primary LLM"

    @responses.activate
    def test_secondary_validation_transport_failure_degrades_gracefully(self, tmp_path):
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            status=500,
            body="internal error",
        )
        store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, max_retries=0, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
            store=store,
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="benign"),
            triage_prompt="p",
            triage_response="r",
        )

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is None
        # Still persisted — the primary/ML conflict itself is actionable
        # even without a secondary opinion.
        assert store.count() == 1

    @responses.activate
    def test_secondary_validation_unparseable_response_degrades_gracefully(self, tmp_path):
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("not valid json"),
            status=200,
        )
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="benign"),
            triage_prompt="p",
            triage_response="r",
        )

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is None

    def test_secondary_validation_disabled_skips_llm_call(self):
        """No responses registered at all — if the guard tried to call
        Ollama, `responses` would raise ConnectionError; the absence of
        `@responses.activate` here means a real call would error loudly."""
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST),
            secondary_model="llama3.3",
            secondary_validation_enabled=False,
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="benign"),
            triage_prompt="p",
            triage_response="r",
        )

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is None

    @responses.activate
    def test_antares_client_absent_fallback_to_llama_only(self):
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok('{"verdict": "agrees_with_llm", "confidence": 0.9, "reasoning": "llama says so"}'),
            status=200,
        )
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
            antares_client=None,
        )

        record = guard.check(
            make_alert(),
            make_triage_result(verdict=TriageVerdict.ESCALATE),
            make_ml_classification(predicted_class="benign"),
            triage_prompt="p",
            triage_response="r",
        )

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is not None
        assert record.secondary_validation.verdict == SecondaryValidationVerdict.AGREES_WITH_LLM
        assert record.antares_validation is None

    @responses.activate
    def test_antares_validation_runs_concurrently_with_llama(self):
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok('{"verdict": "agrees_with_llm", "confidence": 0.9, "reasoning": "llama says so"}'),
            status=200,
        )

        class MockAntaresClient:
            pass

        import unittest.mock
        from src.models.conflict import SecondaryValidation, SecondaryValidationVerdict

        antares_mock_result = SecondaryValidation(
            model_name="cisco-antares-350m",
            verdict=SecondaryValidationVerdict.AGREES_WITH_ML,
            confidence=0.99,
            reasoning="antares says so",
        )

        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
            antares_client=MockAntaresClient(),
        )

        with unittest.mock.patch("src.reasoning.antares_secondary_adapter.AntaresSecondaryAdapter.validate", return_value=antares_mock_result) as mock_validate:
            record = guard.check(
                make_alert(),
                make_triage_result(verdict=TriageVerdict.ESCALATE),
                make_ml_classification(predicted_class="benign"),
                triage_prompt="p",
                triage_response="r",
            )
            mock_validate.assert_called_once()

        assert record.status == ConflictStatus.CONFLICT
        assert record.secondary_validation is not None
        assert record.secondary_validation.verdict == SecondaryValidationVerdict.AGREES_WITH_LLM
        assert record.antares_validation is not None
        assert record.antares_validation.verdict == SecondaryValidationVerdict.AGREES_WITH_ML



class TestGuardHallucinatedIOCTriggersReview:
    @responses.activate
    def test_hallucinated_ioc_triggers_secondary_validation_even_on_agreement(self, tmp_path):
        """Even when the verdicts agree, a hallucinated IOC alone should
        still trigger review — AC: 'inject a hallucinated IOC -> confirm
        guard catches it'."""
        responses.add(
            responses.POST,
            f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(_secondary_json(verdict="inconclusive")),
            status=200,
        )
        store = ConflictStore(dsn=f"sqlite:///{tmp_path / 'conflicts.db'}")
        guard = HallucinationGuard(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            secondary_model="llama3.3",
            store=store,
        )

        alert = make_alert()
        triage_result = make_triage_result(
            verdict=TriageVerdict.BENIGN,
            extracted_iocs=[
                ExtractedIOC(ioc_type="ip", value="203.0.113.42"),
                ExtractedIOC(ioc_type="domain", value="totally-invented.example"),
            ],
        )

        record = guard.check(
            alert,
            triage_result,
            make_ml_classification(predicted_class="benign"),
            triage_prompt="p",
            triage_response="r",
            input_text="traffic seen from 203.0.113.42",
        )

        assert record.status == ConflictStatus.AGREEMENT
        assert len(record.hallucinated_iocs) == 1
        assert record.hallucinated_iocs[0].value == "totally-invented.example"
        assert record.secondary_validation is not None
        assert store.count() == 1
