"""Outbound and inbound integration points (issue #121, TG#6).

Heimdall sits between a SIEM and the people who act on it, so it has three
edges, and this package owns two of them:

    Wazuh (SIEM/EDR)  --alerts in-->  Heimdall  --webhook out-->  SOAR
                      <--active response--          <--approval in--

* ``webhook`` publishes incident and approval-request events as JSON a SOAR
  such as Shuffle or TheHive can consume, signed with HMAC-SHA256.
* The inbound approval endpoint lives in ``src.api.approvals``, because it
  belongs to the FastAPI service rather than to a client of it.
* Active response out is ``src.response.backend.WazuhActiveResponseBackend``,
  which keeps it behind the same interface as every other containment path.

A SOAR is treated as on-premises infrastructure, like Wazuh and Ollama. The
publisher refuses a destination outside the private-network boundary rather
than widening ``src.security.network_policy.ALLOWED_EXTERNAL_HOSTS``, which
stays what it says it is: the threat-intel providers, and nothing else.
"""

from src.integrations.webhook import (
    WebhookDeliveryError,
    WebhookPublisher,
    approval_requested_event,
    incident_event,
    sign_payload,
)

__all__ = [
    "WebhookDeliveryError",
    "WebhookPublisher",
    "approval_requested_event",
    "incident_event",
    "sign_payload",
]
