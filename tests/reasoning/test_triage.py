"""Tests for the chain-of-thought triage layer.

Covers:
- Prompt construction (all 4 triage stages present)
- TriageResult Pydantic schema validation (valid, invalid, edge cases)
- Format retry semantics (exact call counts, retry prompt content)
- Integration through LLMClient mock (full flow)
"""

import json
from datetime import datetime, timedelta, timezone

import pytest
import responses

from src.models import Alert, Severity
from src.models.triage_result import ExtractedIOC, TriageResult, TriageVerdict
from src.reasoning.context_window import ContextWindow, CorrelationContext
from src.reasoning.llm_client import LLMClient
from src.reasoning.triage import AlertTriager, TriageError, _parse_and_validate
from src.reasoning.triage_prompts import build_retry_prompt, build_triage_prompt
from src.wazuh.storage import AlertStore

BASE_TS = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)
OLLAMA_HOST = "http://localhost:11434"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_alert(alert_id: str = "a-1", minutes: int = 0, **overrides) -> Alert:
    defaults = dict(
        id=alert_id,
        ts=BASE_TS + timedelta(minutes=minutes),
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="sshd: failed password attempt",
        source_ip="203.0.113.42",
        dest_ip="10.0.0.5",
        user="root",
        agent_id="web-01",
        agent_name="web-server-01",
        mitre_tactics=["TA0006"],
        mitre_techniques=["T1110"],
        raw_log="Jun 30 12:00:00 web-01 sshd[1234]: Failed password for root from 203.0.113.42 port 22 ssh2",
        source="wazuh",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def _valid_triage_json(**overrides) -> dict:
    """Return a valid TriageResult-compatible dict."""
    base = {
        "verdict": "escalate",
        "confidence": 0.85,
        "reasoning_steps": [
            "Alert involves a privileged account (root).",
            "Source IP 203.0.113.42 has prior failed-login alerts.",
        ],
        "recommended_actions": [
            "Block source IP 203.0.113.42 at the firewall.",
            "Review authentication logs for the root account.",
        ],
        "extracted_iocs": [
            {"ioc_type": "ip", "value": "203.0.113.42", "context": "source IP in SSH brute-force attempt"},
        ],
    }
    base.update(overrides)
    return base


def _empty_context(alert_id: str = "a-1") -> CorrelationContext:
    return CorrelationContext(
        alert_id=alert_id,
        related_alerts=[],
        summary_text="",
        token_estimate=0,
        truncated=False,
    )


def _ollama_ok(text: str) -> dict:
    """Wrap text as an Ollama /api/generate 200 response body."""
    return {"response": text, "prompt_eval_count": 10, "eval_count": 5}


# ===========================================================================
# Prompt tests
# ===========================================================================


class TestTriagePrompt:
    """Verify the generated prompt includes all four triage stages."""

    def test_prompt_includes_relevance_indicators(self):
        alert = make_alert()
        prompt = build_triage_prompt(alert, _empty_context())
        assert "Relevance Indicators" in prompt
        assert alert.severity.value in prompt
        assert alert.source_ip in prompt
        assert alert.user in prompt
        assert "TA0006" in prompt
        assert "T1110" in prompt

    def test_prompt_includes_alert_history(self):
        alert = make_alert()
        prompt = build_triage_prompt(alert, _empty_context())
        assert "Alert History" in prompt
        assert "no related alerts found" in prompt

    def test_prompt_includes_alert_history_with_context(self, tmp_path):
        store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")
        related = make_alert("a-0", -5, source_ip="203.0.113.42")
        trigger = make_alert("a-1", 0, source_ip="203.0.113.42")
        store.save_all([related, trigger])

        context = ContextWindow(store).build(trigger)
        prompt = build_triage_prompt(trigger, context)

        assert "Alert History" in prompt
        assert "a-0" in prompt

    def test_prompt_includes_log_correlation(self):
        alert = make_alert()
        extra_logs = ["Jun 30 12:01:00 web-01 sshd: accepted password for admin"]
        prompt = build_triage_prompt(alert, _empty_context(), log_entries=extra_logs)
        assert "Log Correlation" in prompt
        assert alert.raw_log in prompt
        assert extra_logs[0] in prompt

    def test_prompt_includes_ioc_extraction(self):
        alert = make_alert()
        prompt = build_triage_prompt(alert, _empty_context())
        assert "IOC Extraction" in prompt
        assert "Never invent" in prompt
        assert "fabricate" in prompt


class TestRetryPrompt:
    """Verify the retry/format-reminder prompt."""

    def test_retry_prompt_contains_schema_reminder(self):
        prompt = build_retry_prompt("bad response", "JSON parse error")
        assert "verdict" in prompt
        assert "confidence" in prompt
        assert "reasoning_steps" in prompt
        assert "recommended_actions" in prompt
        assert "extracted_iocs" in prompt
        assert "escalate" in prompt
        assert "JSON parse error" in prompt
        assert "bad response" in prompt


# ===========================================================================
# Schema tests
# ===========================================================================


class TestTriageResultSchema:
    """Pydantic validation of TriageResult."""

    def test_valid_result(self):
        result = TriageResult.model_validate(_valid_triage_json())
        assert result.verdict == TriageVerdict.ESCALATE
        assert result.confidence == 0.85
        assert len(result.reasoning_steps) == 2
        assert len(result.recommended_actions) == 2
        assert len(result.extracted_iocs) == 1
        assert result.extracted_iocs[0].ioc_type == "ip"

    def test_valid_result_without_iocs(self):
        data = _valid_triage_json()
        del data["extracted_iocs"]
        result = TriageResult.model_validate(data)
        assert result.extracted_iocs == []

    def test_missing_verdict_raises(self):
        data = _valid_triage_json()
        del data["verdict"]
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_missing_confidence_raises(self):
        data = _valid_triage_json()
        del data["confidence"]
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_missing_reasoning_steps_raises(self):
        data = _valid_triage_json()
        del data["reasoning_steps"]
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_missing_recommended_actions_raises(self):
        data = _valid_triage_json()
        del data["recommended_actions"]
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_wrong_type_confidence_raises(self):
        data = _valid_triage_json(confidence="high")
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_invalid_verdict_raises(self):
        data = _valid_triage_json(verdict="danger")
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_confidence_below_zero_raises(self):
        data = _valid_triage_json(confidence=-0.1)
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_confidence_above_one_raises(self):
        data = _valid_triage_json(confidence=1.5)
        with pytest.raises(Exception):
            TriageResult.model_validate(data)

    def test_confidence_boundary_zero(self):
        result = TriageResult.model_validate(_valid_triage_json(confidence=0.0))
        assert result.confidence == 0.0

    def test_confidence_boundary_one(self):
        result = TriageResult.model_validate(_valid_triage_json(confidence=1.0))
        assert result.confidence == 1.0

    def test_malformed_json_raises_triage_error(self):
        with pytest.raises(TriageError):
            _parse_and_validate("this is not json at all")

    def test_json_array_raises_triage_error(self):
        with pytest.raises(TriageError):
            _parse_and_validate("[1, 2, 3]")

    def test_insufficient_data_verdict_accepted(self):
        result = TriageResult.model_validate(
            _valid_triage_json(verdict="insufficient_data")
        )
        assert result.verdict == TriageVerdict.INSUFFICIENT_DATA

    def test_monitor_verdict_accepted(self):
        result = TriageResult.model_validate(_valid_triage_json(verdict="monitor"))
        assert result.verdict == TriageVerdict.MONITOR

    def test_benign_verdict_accepted(self):
        result = TriageResult.model_validate(_valid_triage_json(verdict="benign"))
        assert result.verdict == TriageVerdict.BENIGN

    def test_code_fence_stripping(self):
        raw = "```json\n" + json.dumps(_valid_triage_json()) + "\n```"
        result = _parse_and_validate(raw)
        assert result.verdict == TriageVerdict.ESCALATE


# ===========================================================================
# Retry tests
# ===========================================================================


class TestTriageRetry:
    """Format/schema retry semantics.

    Retry semantics:
        Initial LLM call → invalid → Format retry #1 → invalid →
        Format retry #2 → invalid → TriageError

    Max 3 total LLM calls for one triage.  This is separate from
    LLMClient's HTTP-level retries.
    """

    @responses.activate
    def test_valid_first_response_no_retry(self):
        """Valid response on first try → no retry, 1 total LLM call."""
        valid = json.dumps(_valid_triage_json())
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(valid), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.verdict == TriageVerdict.ESCALATE
        assert len(responses.calls) == 1

    @responses.activate
    def test_malformed_json_triggers_retry(self):
        """Malformed JSON on first try → retry with format reminder → valid."""
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("not json"), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(_valid_triage_json())), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.verdict == TriageVerdict.ESCALATE
        assert len(responses.calls) == 2

    @responses.activate
    def test_pydantic_validation_failure_triggers_retry(self):
        """JSON that parses but fails Pydantic → retry → valid."""
        bad_data = json.dumps({"verdict": "escalate"})  # missing required fields
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(bad_data), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(_valid_triage_json())), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.verdict == TriageVerdict.ESCALATE
        assert len(responses.calls) == 2

    @responses.activate
    def test_invalid_then_valid_one_retry(self):
        """One invalid → one valid → succeeds, 2 total LLM calls."""
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("bad"), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(_valid_triage_json())), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.verdict == TriageVerdict.ESCALATE
        assert len(responses.calls) == 2

    @responses.activate
    def test_two_invalid_then_valid_two_retries(self):
        """Two invalid → one valid → succeeds, 3 total LLM calls."""
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("bad1"), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("bad2"), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(_valid_triage_json())), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.verdict == TriageVerdict.ESCALATE
        assert len(responses.calls) == 3

    @responses.activate
    def test_three_invalid_raises_triage_error(self):
        """All 3 calls invalid → TriageError, exactly 3 LLM calls."""
        for _ in range(3):
            responses.add(
                responses.POST, f"{OLLAMA_HOST}/api/generate",
                json=_ollama_ok("bad"), status=200,
            )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        with pytest.raises(TriageError):
            triager.triage(make_alert(), _empty_context())

        assert len(responses.calls) == 3

    @responses.activate
    def test_no_unlimited_retry_loop(self):
        """Even with many bad responses queued, at most 3 LLM calls happen."""
        for _ in range(10):
            responses.add(
                responses.POST, f"{OLLAMA_HOST}/api/generate",
                json=_ollama_ok("garbage"), status=200,
            )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        with pytest.raises(TriageError):
            triager.triage(make_alert(), _empty_context())

        # Must be exactly 3: 1 initial + 2 retries.
        assert len(responses.calls) == 3

    @responses.activate
    def test_retry_prompt_contains_format_reminder(self):
        """The retry prompt should include the schema and the error."""
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok("broken json!!"), status=200,
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(_valid_triage_json())), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        triager.triage(make_alert(), _empty_context())

        # The second call is the retry — its prompt should contain schema keywords.
        retry_body = json.loads(responses.calls[1].request.body)
        retry_prompt = retry_body["prompt"]
        assert "verdict" in retry_prompt
        assert "confidence" in retry_prompt
        assert "reasoning_steps" in retry_prompt
        assert "escalate" in retry_prompt
        assert "broken json!!" in retry_prompt


# ===========================================================================
# IOC grounding tests
# ===========================================================================


class TestIOCGrounding:
    """Verify that extracted IOCs not present in input data are dropped."""

    @responses.activate
    def test_hallucinated_ioc_dropped(self):
        """IOC value not in input → dropped by grounding check."""
        data = _valid_triage_json(
            extracted_iocs=[
                {"ioc_type": "ip", "value": "203.0.113.42", "context": "source IP"},
                {"ioc_type": "ip", "value": "198.51.100.99", "context": "fabricated"},
            ]
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(data)), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        # 203.0.113.42 is in the alert's source_ip, so it stays.
        # 198.51.100.99 is not in any input data, so it's dropped.
        assert len(result.extracted_iocs) == 1
        assert result.extracted_iocs[0].value == "203.0.113.42"

    @responses.activate
    def test_grounded_ioc_kept(self):
        """IOC value present in input → kept."""
        data = _valid_triage_json(
            extracted_iocs=[
                {"ioc_type": "ip", "value": "203.0.113.42", "context": "source IP"},
            ]
        )
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(data)), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert len(result.extracted_iocs) == 1

    @responses.activate
    def test_empty_iocs_pass_grounding(self):
        """No IOCs extracted → no grounding errors."""
        data = _valid_triage_json(extracted_iocs=[])
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(data)), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(make_alert(), _empty_context())

        assert result.extracted_iocs == []


# ===========================================================================
# Integration test
# ===========================================================================


class TestTriageIntegration:
    """Full flow through LLMClient mock — build prompt, call LLM, validate."""

    @responses.activate
    def test_triage_full_flow(self, tmp_path):
        """End-to-end: store alerts, build context, triage, validate."""
        store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")

        related = make_alert("a-0", -5, source_ip="203.0.113.42", user="root")
        trigger = make_alert("a-1", 0, source_ip="203.0.113.42", user="root")
        store.save_all([related, trigger])

        context = ContextWindow(store).build(trigger)

        valid_response = _valid_triage_json()
        responses.add(
            responses.POST, f"{OLLAMA_HOST}/api/generate",
            json=_ollama_ok(json.dumps(valid_response)), status=200,
        )

        triager = AlertTriager(
            LLMClient(host=OLLAMA_HOST, retry_backoff_seconds=0.001),
            model="phi4-mini",
        )
        result = triager.triage(trigger, context)

        assert result.verdict == TriageVerdict.ESCALATE
        assert 0.0 <= result.confidence <= 1.0
        assert len(result.reasoning_steps) > 0
        assert len(result.recommended_actions) > 0

        # Verify the prompt that was actually sent.
        sent_body = json.loads(responses.calls[0].request.body)
        prompt = sent_body["prompt"]
        assert "Relevance Indicators" in prompt
        assert "Alert History" in prompt
        assert "Log Correlation" in prompt
        assert "IOC Extraction" in prompt
        assert trigger.source_ip in prompt

    def test_prompt_without_explanation(self):
        from src.reasoning.triage_prompts import build_triage_prompt
        from src.models import Alert
        from src.reasoning.context_window import CorrelationContext
        
        from datetime import datetime, timezone
        from src.models import Severity
        alert = Alert(id="test", ts=datetime(2024, 1, 1, tzinfo=timezone.utc), rule_id="1", severity=Severity.LOW)
        ctx = CorrelationContext(alert_id="test", related_alerts=[], summary_text="", token_estimate=0, truncated=False)
        prompt = build_triage_prompt(alert, ctx)
        assert "Detection Explanation" not in prompt

    def test_prompt_with_explanation(self):
        from src.reasoning.triage_prompts import build_triage_prompt
        from src.models import Alert
        from src.reasoning.context_window import CorrelationContext
        
        from datetime import datetime, timezone
        from src.models import Severity
        alert = Alert(id="test", ts=datetime(2024, 1, 1, tzinfo=timezone.utc), rule_id="1", severity=Severity.LOW)
        ctx = CorrelationContext(alert_id="test", related_alerts=[], summary_text="", token_estimate=0, truncated=False)
        explanation = {
            "explanation": "Because of src bytes",
            "feature_attributions": [{"feature_name": "src_bytes", "attribution": 0.42}]
        }
        prompt = build_triage_prompt(alert, ctx, explanation=explanation)
        assert "Detection Explanation" in prompt
        assert "Because of src bytes" in prompt
        assert "src_bytes=+0.42" in prompt
