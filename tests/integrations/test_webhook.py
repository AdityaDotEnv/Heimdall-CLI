"""Outbound SOAR webhooks (issue #121, TG#6).

Publishing incident data is a disclosure, so most of these tests are about the
publisher declining to do it: unsigned, unconfigured, or off-network. The
signature tests matter for the same reason from the other side -- a receiver
that cannot authenticate the sender will happily act on a forged incident.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.integrations.webhook import (
    EVENT_APPROVAL_REQUESTED,
    EVENT_HEADER,
    EVENT_INCIDENT_DETECTED,
    SIGNATURE_HEADER,
    PublishResult,
    WebhookDeliveryError,
    WebhookPublisher,
    approval_requested_event,
    incident_event,
    incident_event_from_state,
    sign_payload,
    verify_signature,
)
from src.models.alert import Alert, Severity
from src.models.approval import ApprovalRequest
from src.models.response_action import ActionType, RecommendedAction, RiskTier

SECRET = "s3cret-signing-key"


class FakeResponse:
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code


class FakeSession:
    """Captures posts instead of making them."""

    def __init__(self, status_code: int = 200, raise_exc: Exception | None = None) -> None:
        self.status_code = status_code
        self.raise_exc = raise_exc
        self.posts: list[dict] = []

    def post(self, url, data=None, headers=None, timeout=None):
        if self.raise_exc:
            raise self.raise_exc
        self.posts.append({"url": url, "data": data, "headers": headers, "timeout": timeout})
        return FakeResponse(self.status_code)


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="alert-1",
        ts=datetime(2026, 1, 5, 10, 0, tzinfo=timezone.utc),
        severity=Severity.CRITICAL,
        severity_raw=14,
        rule_id="5503",
        rule_description="Multiple authentication failures",
        agent_id="003",
        agent_name="web-01",
        source_ip="198.51.100.7",
        user="alice",
        full_log={"secret": "the entire original SIEM document"},
    )


@pytest.fixture
def publisher():
    session = FakeSession()
    return WebhookPublisher(
        url="http://127.0.0.1:9000/hook", secret=SECRET, session=session
    )


# ── Signing ─────────────────────────────────────────────────────────────────


def test_signature_is_stable_and_verifiable():
    body = b'{"a":1}'
    signature = sign_payload(body, SECRET)
    assert signature.startswith("sha256=")
    assert verify_signature(body, SECRET, signature)


def test_signature_fails_on_a_tampered_body():
    signature = sign_payload(b'{"a":1}', SECRET)
    assert not verify_signature(b'{"a":2}', SECRET, signature)


def test_signature_fails_under_the_wrong_secret():
    signature = sign_payload(b'{"a":1}', SECRET)
    assert not verify_signature(b'{"a":1}', "other-key", signature)


def test_signing_with_an_empty_secret_is_refused():
    with pytest.raises(WebhookDeliveryError, match="empty secret"):
        sign_payload(b"{}", "")


def test_verify_rejects_a_missing_signature():
    assert not verify_signature(b"{}", SECRET, "")


def test_the_signature_covers_the_bytes_actually_sent(publisher):
    """A receiver re-serialising the parsed body would check a different string."""
    publisher.publish(incident_event(investigation_id="INV-1", alert=None, verdict="escalate"))
    post = publisher.session.posts[-1]
    assert verify_signature(post["data"], SECRET, post["headers"][SIGNATURE_HEADER])


# ── Envelopes ───────────────────────────────────────────────────────────────


def test_incident_envelope_shape(alert):
    envelope = incident_event(
        investigation_id="INV-1",
        alert=alert,
        verdict="escalate",
        confidence=0.9,
        mitre_tactics=["TA0006"],
        mitre_techniques=["T1110"],
        recommended_actions=[
            RecommendedAction(
                action=ActionType.ISOLATE_HOST, target="web-01", risk_tier=RiskTier.HIGH,
                rationale="post-compromise activity", requires_approval=True,
                approval_reasons=["high risk tier"],
            )
        ],
    )
    assert envelope["event"] == EVENT_INCIDENT_DETECTED
    assert envelope["schema_version"]
    assert envelope["source"] == "heimdall"
    payload = envelope["payload"]
    assert payload["investigation_id"] == "INV-1"
    assert payload["alert"]["source_ip"] == "198.51.100.7"
    assert payload["mitre"]["techniques"] == ["T1110"]
    assert payload["proposed_actions"][0]["action"] == "isolate_host"
    assert payload["proposed_actions"][0]["requires_approval"] is True


def test_incident_envelope_omits_the_raw_siem_document(alert):
    """Shipping full_log to another system is a privacy decision, not a default."""
    envelope = incident_event(investigation_id="INV-1", alert=alert, verdict="escalate")
    assert "full_log" not in envelope["payload"]["alert"]
    assert "the entire original SIEM document" not in json.dumps(envelope, default=str)


def test_incident_envelope_does_not_claim_the_action_ran(alert):
    envelope = incident_event(investigation_id="INV-1", alert=alert, verdict="escalate")
    assert "proposed_actions" in envelope["payload"]
    assert "executed_actions" not in envelope["payload"]


def test_completed_state_builds_a_minimal_incident_event(alert):
    state = {
        "investigation_id": "INV-1",
        "alert": alert.model_dump(mode="json"),
        "triage_decision": {
            "verdict": "suspicious",
            "meaning": "evidence supports further review",
            "detection_confidence": 0.72,
        },
        "response": {
            "pending_approval": [{
                "action": "isolate_host",
                "target": "web-01",
                "risk_tier": "high",
                "rationale": "lateral movement",
            }],
            "executed": [],
        },
    }

    envelope = incident_event_from_state(state)

    assert envelope is not None
    assert envelope["event"] == EVENT_INCIDENT_DETECTED
    assert envelope["payload"]["verdict"] == "suspicious"
    assert envelope["payload"]["proposed_actions"][0]["requires_approval"] is True
    assert "full_log" not in envelope["payload"]["alert"]


def test_state_without_a_verdict_does_not_emit_an_incident_event():
    assert incident_event_from_state({"investigation_id": "INV-1"}) is None


def test_approval_envelope_carries_the_id_to_decide_against():
    request = ApprovalRequest(
        id="req-abc",
        investigation_id="INV-1",
        alert_id="alert-1",
        action=ActionType.ISOLATE_HOST,
        target="web-01",
        risk_tier=RiskTier.HIGH,
        rationale="lateral movement observed",
        approval_reasons=["high risk tier"],
    )
    envelope = approval_requested_event(request)
    assert envelope["event"] == EVENT_APPROVAL_REQUESTED
    payload = envelope["payload"]
    assert payload["request_id"] == "req-abc"
    assert payload["action"] == "isolate_host"
    assert payload["risk_tier"] == "high"
    assert "decision" in payload["decide_at"]


def test_envelopes_are_json_serialisable(alert):
    for envelope in (
        incident_event(investigation_id="INV-1", alert=alert, verdict="escalate"),
        approval_requested_event(
            ApprovalRequest(
                id="r", action=ActionType.BLOCK_IP, target="198.51.100.7",
                risk_tier=RiskTier.LOW, rationale="x",
            )
        ),
    ):
        json.loads(json.dumps(envelope, default=str))


# ── Delivery and its refusals ───────────────────────────────────────────────


def test_delivery_sets_the_event_and_signature_headers(publisher):
    result = publisher.publish(
        incident_event(investigation_id="INV-1", alert=None, verdict="escalate")
    )
    assert result.delivered is True
    headers = publisher.session.posts[-1]["headers"]
    assert headers[EVENT_HEADER] == EVENT_INCIDENT_DETECTED
    assert headers[SIGNATURE_HEADER].startswith("sha256=")
    assert headers["Content-Type"] == "application/json"


def test_an_unconfigured_publisher_is_a_reporting_noop():
    publisher = WebhookPublisher(session=FakeSession())
    assert publisher.enabled is False
    result = publisher.publish(incident_event(investigation_id="I", alert=None, verdict="escalate"))
    assert not result
    assert "SOAR_WEBHOOK_URL" in result.reason
    assert publisher.session.posts == []


def test_publishing_without_a_secret_is_refused():
    """An unsigned incident feed is an injection point for the SOAR."""
    session = FakeSession()
    publisher = WebhookPublisher(url="http://127.0.0.1:9000/hook", session=session)
    result = publisher.publish(incident_event(investigation_id="I", alert=None, verdict="escalate"))
    assert not result
    assert "SOAR_WEBHOOK_SECRET" in result.reason
    assert session.posts == []


def test_an_off_network_destination_is_refused():
    """Integrating a SOAR must not widen the external allowlist."""
    session = FakeSession()
    publisher = WebhookPublisher(
        url="https://soar.example.com/hook", secret=SECRET, session=session
    )
    result = publisher.publish(incident_event(investigation_id="I", alert=None, verdict="escalate"))
    assert not result
    assert "private-network boundary" in result.reason
    assert session.posts == []


def test_an_off_network_destination_can_be_allowed_explicitly():
    """Escape hatch for a deployment that has made that decision knowingly."""
    session = FakeSession()
    publisher = WebhookPublisher(
        url="https://soar.example.com/hook", secret=SECRET, session=session,
        require_on_premises=False,
    )
    assert publisher.publish(
        incident_event(investigation_id="I", alert=None, verdict="escalate")
    ).delivered is True


def test_an_unsupported_scheme_is_refused():
    session = FakeSession()
    publisher = WebhookPublisher(url="ftp://127.0.0.1/hook", secret=SECRET, session=session)
    assert "scheme" in publisher.publish(
        incident_event(investigation_id="I", alert=None, verdict="escalate")
    ).reason
    assert session.posts == []


def test_a_receiver_error_is_reported_not_raised(publisher):
    publisher.session.status_code = 500
    result = publisher.publish(
        incident_event(investigation_id="I", alert=None, verdict="escalate")
    )
    assert not result
    assert result.status_code == 500


def test_a_connection_failure_never_breaks_the_response_path():
    """A SOAR being down is not a reason to stop containing an intrusion."""
    session = FakeSession(raise_exc=OSError("connection refused"))
    publisher = WebhookPublisher(url="http://127.0.0.1:9000/hook", secret=SECRET, session=session)
    result = publisher.publish(incident_event(investigation_id="I", alert=None, verdict="escalate"))
    assert not result
    assert "connection refused" in result.reason


def test_raise_on_error_is_opt_in(publisher):
    publisher.session.raise_exc = OSError("down")
    with pytest.raises(WebhookDeliveryError):
        publisher.publish(
            incident_event(investigation_id="I", alert=None, verdict="escalate"),
            raise_on_error=True,
        )


def test_publish_result_is_falsy_when_not_delivered():
    assert not PublishResult(delivered=False, event="x")
    assert PublishResult(delivered=True, event="x")


# ── Settings wiring ─────────────────────────────────────────────────────────


def test_from_settings_reads_the_configured_values():
    class FakeSettings:
        soar_webhook_url = "http://127.0.0.1:9000/hook"
        soar_webhook_secret = SECRET
        soar_webhook_timeout = 2.5

    publisher = WebhookPublisher.from_settings(FakeSettings(), session=FakeSession())
    assert publisher.enabled
    assert publisher.timeout == 2.5


def test_from_settings_on_an_unconfigured_deployment_is_disabled():
    class FakeSettings:
        soar_webhook_url = ""
        soar_webhook_secret = ""
        soar_webhook_timeout = 5.0

    assert WebhookPublisher.from_settings(FakeSettings()).enabled is False
