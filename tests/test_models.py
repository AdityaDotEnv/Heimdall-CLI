import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from src.models import (
    IOC,
    Alert,
    FeatureAttribution,
    ForensicReport,
    InvestigationStatus,
    LLMResponse,
    ModelFamily,
    ReasoningStep,
    Severity,
    ThreatClassification,
    TimelineEvent,
    ToolCall,
)


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------
def make_alert(**overrides) -> Alert:
    defaults = dict(
        id="alert-001",
        ts=datetime(2026, 6, 30, 12, 0, 0, tzinfo=timezone.utc),
        severity=Severity.HIGH,
        severity_raw=10,
        rule_id="5710",
        rule_description="sshd: brute force attempt",
        agent_id="001",
        agent_name="web-01",
        source_ip="10.0.0.5",
        raw_log="Jun 30 12:00:00 sshd[123]: Failed password",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def test_alert_round_trip_serialisation():
    alert = make_alert()
    dumped = alert.model_dump(mode="json")
    restored = Alert.model_validate(dumped)
    assert restored == alert


def test_alert_json_round_trip():
    alert = make_alert()
    raw_json = alert.model_dump_json()
    parsed = json.loads(raw_json)
    restored = Alert.model_validate_json(raw_json)
    assert parsed["id"] == "alert-001"
    assert restored.severity == Severity.HIGH


def test_alert_rejects_blank_id():
    with pytest.raises(ValidationError):
        make_alert(id="   ")


def test_alert_defaults_for_optional_fields():
    alert = Alert(id="a1", ts=datetime.now(timezone.utc), severity=Severity.LOW)
    assert alert.mitre_tactics == []
    assert alert.mitre_techniques == []
    assert alert.source == "wazuh"
    assert alert.ingested_at is not None


# ---------------------------------------------------------------------------
# ForensicReport
# ---------------------------------------------------------------------------
def test_forensic_report_round_trip():
    report = ForensicReport(
        report_id="fr-1",
        alert_id="alert-001",
        investigator="llm-agent",
        status=InvestigationStatus.COMPLETE,
        volatility_plugins_run=["windows.pslist", "windows.netscan"],
        findings=["Suspicious process 'evil.exe' found"],
        iocs=[IOC(ioc_type="hash", value="deadbeef", context="dropped binary")],
        timeline=[
            TimelineEvent(
                timestamp=datetime.now(timezone.utc),
                description="Process created",
                source_tool="volatility3",
            )
        ],
        summary="Host compromised via SSH brute force, dropper executed.",
    )
    dumped = report.model_dump(mode="json")
    restored = ForensicReport.model_validate(dumped)
    assert restored.status == InvestigationStatus.COMPLETE
    assert restored.iocs[0].value == "deadbeef"


# ---------------------------------------------------------------------------
# ThreatClassification
# ---------------------------------------------------------------------------
def test_threat_classification_confidence_bounds():
    with pytest.raises(ValidationError):
        ThreatClassification(
            id="tc-1",
            alert_id="alert-001",
            model_family=ModelFamily.CNN_CICIDS2017,
            model_version="v1",
            predicted_class="dos",
            confidence=1.5,  # invalid: > 1.0
        )


def test_threat_classification_round_trip():
    tc = ThreatClassification(
        id="tc-1",
        alert_id="alert-001",
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v2",
        predicted_class="probe",
        confidence=0.87,
        class_probabilities={"probe": 0.87, "benign": 0.13},
        feature_attributions=[FeatureAttribution(feature_name="dst_bytes", value=1200.0, attribution=0.31)],
    )
    restored = ThreatClassification.model_validate(tc.model_dump(mode="json"))
    assert restored.confidence == pytest.approx(0.87)
    assert restored.feature_attributions[0].feature_name == "dst_bytes"


# ---------------------------------------------------------------------------
# LLMResponse
# ---------------------------------------------------------------------------
def test_llm_response_round_trip():
    resp = LLMResponse(
        id="llm-1",
        alert_id="alert-001",
        model_name="phi4:14b",
        prompt="Triage this alert...",
        response_text="This looks like a brute force attempt.",
        reasoning_steps=[
            ReasoningStep(step_number=1, thought="Check source IP reputation", action="lookup_ip"),
            ReasoningStep(step_number=2, thought="High failed-login count confirms brute force"),
        ],
        tool_calls=[ToolCall(tool_name="lookup_ip", arguments={"ip": "10.0.0.5"}, result_summary="Known scanner")],
        tokens_prompt=120,
        tokens_completion=45,
        latency_ms=812.4,
    )
    restored = LLMResponse.model_validate(resp.model_dump(mode="json"))
    assert len(restored.reasoning_steps) == 2
    assert restored.tool_calls[0].tool_name == "lookup_ip"
