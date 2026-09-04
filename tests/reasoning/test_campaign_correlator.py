import json
from datetime import datetime, timedelta, timezone

import pytest
import responses

from src.models import Alert, Severity
from src.reasoning.campaign_correlator import (
    CampaignCorrelationError,
    CampaignCorrelator,
    parse_campaign_response,
)
from src.reasoning.context_window import ContextWindow
from src.reasoning.ollama_client import OllamaClient
from src.reasoning.prompts import CAMPAIGN_QUESTION, build_campaign_prompt
from src.wazuh.storage import AlertStore

BASE_TS = datetime(2026, 6, 30, 12, 0, 0, tzinfo=timezone.utc)
OLLAMA_HOST = "http://localhost:11434"


def make_alert(alert_id: str, minutes: int, **overrides) -> Alert:
    defaults = dict(
        id=alert_id,
        ts=BASE_TS + timedelta(minutes=minutes),
        severity=Severity.MEDIUM,
        rule_description="sshd: failed password",
        raw_log="test log line",
    )
    defaults.update(overrides)
    return Alert(**defaults)


# ---------------------------------------------------------------------------
# build_campaign_prompt
# ---------------------------------------------------------------------------
def test_build_campaign_prompt_includes_question_and_alert_details(tmp_path):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")
    alert = make_alert("a-1", 0, source_ip="10.0.0.5")
    store.save_all([alert])

    context = ContextWindow(store).build(alert)
    prompt = build_campaign_prompt(alert, context)

    assert CAMPAIGN_QUESTION in prompt
    assert alert.id in prompt
    assert "10.0.0.5" in prompt
    assert "campaign_flag" in prompt
    assert "related_alert_ids" in prompt


# ---------------------------------------------------------------------------
# parse_campaign_response
# ---------------------------------------------------------------------------
def test_parse_campaign_response_parses_valid_json():
    raw = json.dumps({"campaign_flag": True, "related_alert_ids": ["a-1", "a-2"], "reasoning": "brute force"})

    result = parse_campaign_response(raw, alert_id="a-3", known_related_ids={"a-1", "a-2"})

    assert result.alert_id == "a-3"
    assert result.campaign_flag is True
    assert result.related_alert_ids == ["a-1", "a-2"]
    assert result.reasoning == "brute force"


def test_parse_campaign_response_strips_code_fences():
    raw = "```json\n" + json.dumps({"campaign_flag": False, "related_alert_ids": []}) + "\n```"

    result = parse_campaign_response(raw, alert_id="a-3")

    assert result.campaign_flag is False


def test_parse_campaign_response_filters_hallucinated_ids():
    raw = json.dumps({"campaign_flag": True, "related_alert_ids": ["a-1", "made-up-id"]})

    result = parse_campaign_response(raw, alert_id="a-3", known_related_ids={"a-1"})

    assert result.related_alert_ids == ["a-1"]


def test_parse_campaign_response_raises_on_malformed_json():
    with pytest.raises(CampaignCorrelationError):
        parse_campaign_response("not json at all", alert_id="a-3")


def test_parse_campaign_response_raises_on_missing_campaign_flag():
    with pytest.raises(CampaignCorrelationError):
        parse_campaign_response(json.dumps({"related_alert_ids": []}), alert_id="a-3")


# ---------------------------------------------------------------------------
# Acceptance test: multi-stage SSH brute-force sequence -> campaign_flag=True
# ---------------------------------------------------------------------------
@responses.activate
def test_multi_stage_ssh_brute_force_flags_campaign(tmp_path):
    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")

    # A classic multi-stage SSH brute-force sequence from a single attacker:
    # repeated failed logins against one user, escalating severity, then a
    # final successful login — all from the same source IP / host.
    stages = [
        make_alert("ssh-1", 0, rule_description="sshd: authentication failure", severity=Severity.LOW,
                    source_ip="203.0.113.9", user="root", agent_id="web-01"),
        make_alert("ssh-2", 1, rule_description="sshd: authentication failure", severity=Severity.LOW,
                    source_ip="203.0.113.9", user="root", agent_id="web-01"),
        make_alert("ssh-3", 2, rule_description="sshd: multiple authentication failures", severity=Severity.MEDIUM,
                    source_ip="203.0.113.9", user="root", agent_id="web-01"),
        make_alert("ssh-4", 3, rule_description="sshd: multiple authentication failures", severity=Severity.MEDIUM,
                    source_ip="203.0.113.9", user="root", agent_id="web-01"),
        make_alert("ssh-5", 4, rule_description="sshd: possible brute force attack detected", severity=Severity.HIGH,
                    source_ip="203.0.113.9", user="root", agent_id="web-01"),
    ]
    trigger = make_alert(
        "ssh-6", 5, rule_description="sshd: authentication success after multiple failures",
        severity=Severity.CRITICAL, source_ip="203.0.113.9", user="root", agent_id="web-01",
    )
    store.save_all([*stages, trigger])

    llm_response = {
        "campaign_flag": True,
        "related_alert_ids": [s.id for s in stages],
        "reasoning": "Escalating failed logins from the same source IP and user, culminating in a successful "
        "login, is a classic SSH brute-force campaign.",
    }
    responses.add(
        responses.POST,
        f"{OLLAMA_HOST}/api/generate",
        json={"response": json.dumps(llm_response)},
        status=200,
    )

    llm_client = OllamaClient(host=OLLAMA_HOST, model="phi4:14b")
    correlator = CampaignCorrelator(store=store, llm_client=llm_client)

    result = correlator.correlate(trigger)

    assert result.campaign_flag is True
    assert result.alert_id == "ssh-6"
    assert set(result.related_alert_ids) == {s.id for s in stages}
    assert result.context_alert_count == len(stages)
    assert result.model_name == "phi4:14b"

    # The request Ollama actually received should carry the correlation context.
    sent_body = json.loads(responses.calls[0].request.body)
    assert CAMPAIGN_QUESTION in sent_body["prompt"]
    for stage in stages:
        assert stage.id in sent_body["prompt"]
