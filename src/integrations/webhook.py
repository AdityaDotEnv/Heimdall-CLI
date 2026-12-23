"""Outbound webhook publishing for a SOAR (issue #121, TG#6).

A SOAR's job is to be told things. This emits two event types as JSON:

* ``incident.detected`` -- an investigation reached a verdict, with the alert,
  the verdict, the ATT&CK mapping and the containment proposed.
* ``approval.requested`` -- a high-impact action is waiting for a human, with
  everything needed to decide and the id to decide against.

The envelope is deliberately generic. Shuffle, TheHive and n8n all consume
"POST me a JSON body with a type and a payload", so the schema commits to that
shape rather than to any one product's object model. ``docs/integrations.md``
documents it with an example.

Three decisions worth knowing about:

**Signed, or not sent.** Delivery refuses to run without a signing secret
rather than publishing incident data a receiver cannot authenticate. An
unsigned webhook is an open invitation to inject fake incidents into whatever
the SOAR does next.

**On-premises destinations only.** The publisher checks the destination against
the private-network boundary before connecting, so integrating a SOAR does not
widen the external allowlist (see ``src.security.network_policy``). This also
means ``NetworkGuard`` will not block a correctly configured destination, and a
misconfigured one fails with a reason instead of a socket error.

**A failed publish never breaks the response path.** ``publish`` returns a
result object and logs; it raises only when asked to via ``raise_on_error``.
A SOAR being down is not a reason to stop containing an intrusion, and an
exception propagating out of a notification would do exactly that.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import requests

from src.security.network_policy import is_on_premises_host

logger = logging.getLogger(__name__)

#: Header carrying the HMAC-SHA256 of the raw request body.
SIGNATURE_HEADER = "X-Heimdall-Signature"
#: Header carrying the event type, so a receiver can route without parsing.
EVENT_HEADER = "X-Heimdall-Event"
#: Bumped when the envelope changes shape in a way a receiver would notice.
SCHEMA_VERSION = "1.0"

EVENT_INCIDENT_DETECTED = "incident.detected"
EVENT_APPROVAL_REQUESTED = "approval.requested"


class WebhookDeliveryError(RuntimeError):
    """The webhook could not be delivered."""


# ── Signing ─────────────────────────────────────────────────────────────────


def sign_payload(body: bytes, secret: str) -> str:
    """HMAC-SHA256 of `body` under `secret`, as ``sha256=<hex>``.

    Signs the exact bytes that go on the wire, not a re-serialisation of the
    payload: a receiver that verifies against its own JSON dump of the parsed
    body would be checking a different string whenever key order or separators
    differ. The prefix names the algorithm so this can change without the
    header becoming ambiguous.
    """
    if not secret:
        raise WebhookDeliveryError("refusing to sign with an empty secret")
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(body: bytes, secret: str, signature: str) -> bool:
    """Whether `signature` matches `body`. Constant-time.

    Provided so a receiver written against this module -- and the tests -- use
    the same comparison, rather than a ``==`` that leaks timing.
    """
    try:
        expected = sign_payload(body, secret)
    except WebhookDeliveryError:
        return False
    return hmac.compare_digest(expected, signature or "")


# ── Event envelopes ─────────────────────────────────────────────────────────


def _envelope(event: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "event": event,
        "emitted_at": datetime.now(timezone.utc).isoformat(),
        "source": "heimdall",
        "payload": payload,
    }


def incident_event(
    *,
    investigation_id: str,
    alert: Any,
    verdict: str,
    confidence: Optional[float] = None,
    mitre_tactics: Optional[list[str]] = None,
    mitre_techniques: Optional[list[str]] = None,
    recommended_actions: Optional[list[Any]] = None,
    guard_status: Optional[str] = None,
    summary: str = "",
) -> dict[str, Any]:
    """An ``incident.detected`` envelope.

    Carries the proposed containment but never claims it ran: a SOAR reading
    this must not conclude the host is isolated. Execution is reported by the
    audit trail, which is the record that knows.
    """
    return _envelope(
        EVENT_INCIDENT_DETECTED,
        {
            "investigation_id": investigation_id,
            "summary": summary,
            "verdict": verdict,
            "confidence": confidence,
            "guard_status": guard_status,
            "alert": _alert_view(alert),
            "mitre": {
                "tactics": list(mitre_tactics or []),
                "techniques": list(mitre_techniques or []),
            },
            "proposed_actions": [_action_view(a) for a in (recommended_actions or [])],
        },
    )


def approval_requested_event(request: Any) -> dict[str, Any]:
    """An ``approval.requested`` envelope for one pending action.

    ``request_id`` is the value the inbound approval endpoint expects back, so
    a SOAR can present the decision and return it without a second lookup.
    """
    return _envelope(
        EVENT_APPROVAL_REQUESTED,
        {
            "request_id": _attr(request, "id"),
            "investigation_id": _attr(request, "investigation_id"),
            "alert_id": _attr(request, "alert_id"),
            "action": _enum_value(_attr(request, "action")),
            "target": _attr(request, "target"),
            "risk_tier": _enum_value(_attr(request, "risk_tier")),
            "rationale": _attr(request, "rationale"),
            "approval_reasons": list(_attr(request, "approval_reasons") or []),
            "mitre_refs": list(_attr(request, "mitre_refs") or []),
            "verdict": _attr(request, "verdict"),
            "confidence": _attr(request, "confidence"),
            "guard_status": _attr(request, "guard_status"),
            "alert_summary": _attr(request, "alert_summary"),
            "created_at": _isoformat(_attr(request, "created_at")),
            "expires_at": _isoformat(_attr(request, "expires_at")),
            "decide_at": "POST /approvals/{request_id}/decision",
        },
    )


def incident_event_from_state(state: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Build the minimal SOAR incident event from a completed graph state."""
    decision = state.get("triage_decision") or {}
    verdict = decision.get("verdict") or decision.get("final_verdict")
    if not verdict:
        return None

    response = state.get("response") or {}
    actions = [
        {**item, "requires_approval": True}
        for item in response.get("pending_approval", [])
    ]
    actions.extend(
        {**item, "requires_approval": False}
        for item in response.get("executed", [])
    )
    alert = state.get("alert") or {}
    conflict = state.get("conflict") or {}
    return incident_event(
        investigation_id=str(state.get("investigation_id") or "unknown"),
        alert=alert,
        verdict=str(getattr(verdict, "value", verdict)),
        confidence=decision.get("detection_confidence", decision.get("confidence")),
        mitre_tactics=alert.get("mitre_tactics") or [],
        mitre_techniques=alert.get("mitre_techniques") or [],
        recommended_actions=actions,
        guard_status=conflict.get("status"),
        summary=str(decision.get("meaning") or ""),
    )


def _alert_view(alert: Any) -> dict[str, Any]:
    """The alert fields a SOAR needs, and not the whole raw payload.

    ``full_log`` is left out on purpose: it is the entire original SIEM
    document, it can be large, and shipping it to another system by default is
    a privacy decision nobody made deliberately.
    """
    if alert is None:
        return {}
    if isinstance(alert, dict):
        get = alert.get
    else:
        def get(key, default=None):
            return getattr(alert, key, default)

    return {
        "id": get("id"),
        "timestamp": _isoformat(get("ts")),
        "severity": _enum_value(get("severity")),
        "severity_raw": get("severity_raw"),
        "rule_id": get("rule_id"),
        "rule_description": get("rule_description"),
        "agent_id": get("agent_id"),
        "agent_name": get("agent_name"),
        "source_ip": get("source_ip"),
        "dest_ip": get("dest_ip"),
        "user": get("user"),
    }


def _action_view(action: Any) -> dict[str, Any]:
    return {
        "action": _enum_value(_attr(action, "action")),
        "target": _attr(action, "target"),
        "risk_tier": _enum_value(_attr(action, "risk_tier")),
        "rationale": _attr(action, "rationale"),
        "requires_approval": bool(_attr(action, "requires_approval")),
        "approval_reasons": list(_attr(action, "approval_reasons") or []),
        "mitre_refs": list(_attr(action, "mitre_refs") or []),
    }


def _attr(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _isoformat(value: Any) -> Optional[str]:
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


# ── Delivery ────────────────────────────────────────────────────────────────


@dataclass
class PublishResult:
    """What happened to one publish attempt."""

    delivered: bool
    event: str
    status_code: Optional[int] = None
    reason: str = ""

    def __bool__(self) -> bool:
        return self.delivered


class WebhookPublisher:
    """Posts signed event envelopes to a SOAR endpoint.

    Constructed with an empty URL it becomes a no-op that reports why, so
    callers do not need to branch on whether an integration is configured.
    """

    def __init__(
        self,
        url: str = "",
        secret: str = "",
        *,
        timeout: float = 5.0,
        session: Optional[requests.Session] = None,
        require_on_premises: bool = True,
    ) -> None:
        self.url = (url or "").strip()
        self.secret = secret or ""
        self.timeout = timeout
        self.session = session or requests.Session()
        self.require_on_premises = require_on_premises

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    @classmethod
    def from_settings(cls, settings: Any, **kwargs: Any) -> "WebhookPublisher":
        return cls(
            url=getattr(settings, "soar_webhook_url", "") or "",
            secret=getattr(settings, "soar_webhook_secret", "") or "",
            timeout=float(getattr(settings, "soar_webhook_timeout", 5.0) or 5.0),
            **kwargs,
        )

    def publish(self, envelope: dict[str, Any], *, raise_on_error: bool = False) -> PublishResult:
        """Deliver one envelope. Returns a result rather than raising.

        Refusal reasons are checked before the request is built, so a
        misconfigured integration never opens a socket.
        """
        event = str(envelope.get("event", "unknown"))

        reason = self._refusal_reason()
        if reason:
            logger.warning("webhook not published (%s): %s", event, reason)
            result = PublishResult(delivered=False, event=event, reason=reason)
            if raise_on_error:
                raise WebhookDeliveryError(reason)
            return result

        # Serialised once: the bytes that are signed are the bytes that are sent.
        body = json.dumps(envelope, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            EVENT_HEADER: event,
            SIGNATURE_HEADER: sign_payload(body, self.secret),
        }

        try:
            response = self.session.post(
                self.url, data=body, headers=headers, timeout=self.timeout
            )
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
            logger.warning("webhook delivery failed (%s): %s", event, reason)
            if raise_on_error:
                raise WebhookDeliveryError(reason) from exc
            return PublishResult(delivered=False, event=event, reason=reason)

        if response.status_code >= 400:
            reason = f"receiver returned {response.status_code}"
            logger.warning("webhook rejected (%s): %s", event, reason)
            if raise_on_error:
                raise WebhookDeliveryError(reason)
            return PublishResult(
                delivered=False, event=event, status_code=response.status_code, reason=reason
            )

        logger.info("webhook delivered: %s -> %s", event, response.status_code)
        return PublishResult(delivered=True, event=event, status_code=response.status_code)

    def _refusal_reason(self) -> str:
        """Why this publish will not happen, or an empty string."""
        if not self.url:
            return "no SOAR_WEBHOOK_URL is configured"
        if not self.secret:
            return (
                "no SOAR_WEBHOOK_SECRET is configured; refusing to publish incident data "
                "a receiver cannot authenticate"
            )

        parsed = urlparse(self.url)
        if parsed.scheme not in ("http", "https"):
            return f"unsupported webhook scheme {parsed.scheme!r}"
        host = parsed.hostname or ""
        if not host:
            return f"webhook URL {self.url!r} has no host"
        if self.require_on_premises and not is_on_premises_host(host):
            return (
                f"webhook host {host!r} is outside the private-network boundary. A SOAR is "
                "expected to be on-premises; sending incident data off-network would "
                "contradict the on-premises design and NetworkGuard would block it. See "
                "src/security/network_policy.py."
            )
        return ""
