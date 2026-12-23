# Integrations — SIEM, SOAR, EDR

*Issue #121 (TG#6). Architecture context and the data-flow diagram:
`docs/architecture.md`, "Integration points".*

Heimdall has four integration edges. This covers how to configure each one, the
exact payloads, and what each edge does **not** guarantee.

## Configuration

All optional. Every one of them is off by default, and an unconfigured edge
refuses rather than falling back to something permissive.

| Setting | Default | Effect |
|---|---|---|
| `WAZUH_ACTIVE_RESPONSE_ENABLED` | `false` | Opt in to real containment. Off means `SimulatedBackend`. |
| `WAZUH_ACTIVE_RESPONSE_TIMEOUT` | `15.0` | Seconds to wait on the manager. |
| `WAZUH_ENFORCEMENT_AGENT_ID` | *empty* | Wazuh agent ID for IP blocking/unblocking; those actions are refused until configured. |
| `WAZUH_IDENTITY_AGENT_ID` | *empty* | Wazuh agent ID for account enable/disable; those actions are refused until configured. |
| `SOAR_WEBHOOK_URL` | *empty* | Where to publish events. Empty disables publishing. |
| `SOAR_WEBHOOK_SECRET` | *empty* | HMAC-SHA256 signing key. Empty **refuses to publish**. |
| `SOAR_WEBHOOK_TIMEOUT` | `5.0` | Seconds to wait on the receiver. |
| `APPROVAL_API_TOKEN` | *empty* | Bearer token for inbound approvals. Empty **refuses everything**. |

---

## (2) Outbound webhooks

`src/integrations/webhook.py`. Signed JSON over HTTP POST, to an on-premises
SOAR such as Shuffle, TheHive or n8n.

When `SOAR_WEBHOOK_URL` and `SOAR_WEBHOOK_SECRET` are configured, the running
agent publishes `incident.detected` after an investigation completes and
`approval.requested` when an action is queued for a human. Delivery failures
are logged and do not interrupt the investigation or approval flow. Incident
payloads omit the raw SIEM document.

### Envelope

Every event shares one envelope, so a receiver can route on `event` without
parsing the payload:

```json
{
  "schema_version": "1.0",
  "event": "incident.detected",
  "emitted_at": "2026-01-05T10:00:20+00:00",
  "source": "heimdall",
  "payload": { }
}
```

### Headers

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |
| `X-Heimdall-Event` | the `event` value, for routing without parsing |
| `X-Heimdall-Signature` | `sha256=<hex>` — HMAC-SHA256 of the raw request body |

### Verifying the signature

The signature covers **the exact bytes of the request body**, not a
re-serialisation of the parsed JSON. A receiver that dumps the parsed body back
to JSON and signs that will compute a different digest whenever key order or
separators differ. Verify against the raw body, and compare in constant time:

```python
import hashlib
import hmac

def verify(raw_body: bytes, signature: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
```

`src.integrations.webhook.verify_signature` is the same function, if the
receiver is Python.

### `incident.detected`

Emitted when an investigation reaches a verdict.

```json
{
  "schema_version": "1.0",
  "event": "incident.detected",
  "emitted_at": "2026-01-05T10:00:20+00:00",
  "source": "heimdall",
  "payload": {
    "investigation_id": "INV-0001",
    "summary": "Brute-force entry followed by lateral movement from 198.51.100.77",
    "verdict": "escalate",
    "confidence": 0.88,
    "guard_status": "clean",
    "alert": {
      "id": "apt-intrusion-s1-00004",
      "timestamp": "2026-01-05T10:00:00+00:00",
      "severity": "critical",
      "severity_raw": 14,
      "rule_id": "5503",
      "rule_description": "Multiple authentication failures from 198.51.100.77",
      "agent_id": "003",
      "agent_name": "web-01",
      "source_ip": "198.51.100.77",
      "dest_ip": "10.20.0.14",
      "user": "alice"
    },
    "mitre": {
      "tactics": ["TA0006", "TA0008"],
      "techniques": ["T1110", "T1021"]
    },
    "proposed_actions": [
      {
        "action": "isolate_host",
        "target": "web-01",
        "risk_tier": "high",
        "rationale": "web-01 shows post-compromise activity (TA0008)",
        "requires_approval": true,
        "approval_reasons": ["high risk tier"],
        "mitre_refs": ["T1021"]
      }
    ]
  }
}
```

**`proposed_actions` is a proposal, not a record.** Nothing in this event ran.
A receiver must not conclude the host is isolated; execution is reported by the
audit trail, which is the record that knows.

**`full_log` is excluded.** It is the entire original SIEM document, it can be
large, and forwarding it to another system by default would be a privacy
decision nobody made deliberately. A receiver that needs it should fetch it
from the SIEM, which already has it.

### `approval.requested`

Emitted when an action needs a human. `request_id` is what the inbound
endpoint expects back.

```json
{
  "schema_version": "1.0",
  "event": "approval.requested",
  "emitted_at": "2026-01-05T10:00:20+00:00",
  "source": "heimdall",
  "payload": {
    "request_id": "apr-9f2c41ab07",
    "investigation_id": "INV-0001",
    "alert_id": "apt-intrusion-s1-00004",
    "action": "isolate_host",
    "target": "web-01",
    "risk_tier": "high",
    "rationale": "web-01 shows post-compromise activity (TA0008)",
    "approval_reasons": ["high risk tier"],
    "mitre_refs": ["T1021"],
    "verdict": "escalate",
    "confidence": 0.88,
    "guard_status": "clean",
    "alert_summary": "Lateral movement from a brute-forced account",
    "created_at": "2026-01-05T10:00:20+00:00",
    "expires_at": "2026-01-05T10:15:20+00:00",
    "decide_at": "POST /approvals/{request_id}/decision"
  }
}
```

`expires_at` matters. The gate **fails closed**: a request nobody answers is
expired and the action does not run. A SOAR that sits on a decision past that
deadline gets a `409` and has to start a new investigation.

### Delivery behaviour

| Condition | Result |
|---|---|
| No `SOAR_WEBHOOK_URL` | Not published; reported as unconfigured. |
| No `SOAR_WEBHOOK_SECRET` | **Refused.** An unsigned incident feed is an injection point for whatever the SOAR does next. |
| Destination outside the private network | **Refused.** See below. |
| Scheme is not `http`/`https` | Refused. |
| Receiver returns 4xx/5xx | Reported as undelivered. Not retried. |
| Connection fails | Reported as undelivered. Not raised. |

A failed publish never propagates into the response path. A SOAR being
unreachable is not a reason to stop containing an intrusion, and an exception
escaping a notification would do exactly that. Pass `raise_on_error=True` when
a caller genuinely wants delivery to be mandatory.

**Why on-premises only.** `src/security/network_policy.py` names the three
threat-intel providers as the only destinations outside the local network this
system contacts, and a test keeps that set exhaustive. A SOAR is infrastructure
like Wazuh or Ollama, not a third party, so integrating one does not widen that
set — the publisher checks the destination against the private-network boundary
and refuses otherwise. `NetworkGuard` would block it regardless; refusing here
makes the reason legible instead of surfacing as a socket error mid-publish.
`require_on_premises=False` exists for a deployment that has made that decision
knowingly, and it is not reachable from configuration.

---

## (3) Inbound approval decisions

`src/api/approvals.py`, mounted on the existing FastAPI service so a deployment
configures one port and one TLS certificate.

```http
POST /approvals/apr-9f2c41ab07/decision
Authorization: Bearer <APPROVAL_API_TOKEN>
Content-Type: application/json

{"decision": "approve", "actor": "akshay", "reason": "confirmed with host owner"}
```

```json
{
  "request_id": "apr-9f2c41ab07",
  "status": "approved",
  "executed": true,
  "action": "isolate_host",
  "target": "web-01",
  "execution_status": "succeeded",
  "decided_by": "akshay",
  "detail": "action executed"
}
```

`GET /approvals/pending` lists what is waiting, expiring anything overdue first
so a caller is never offered a request it cannot act on.

| Status | Meaning |
|---|---|
| `200` | Decision recorded. Check `executed` — an approval can be recorded and still not run, because the allow-list refuses the action on a protected asset. |
| `401` | Missing, malformed or wrong bearer token. |
| `404` | No such `request_id`. |
| `409` | Already decided, or expired between the listing and the decision. |
| `422` | Malformed body — `actor` is required, `decision` must be `approve` or `reject`. |
| `503` | `APPROVAL_API_TOKEN` is unset, so this endpoint accepts nothing. |

Three deliberate choices:

- **Unset token means closed, not open.** An unconfigured deployment cannot be
  remotely approved against.
- **`503` for unconfigured, `401` for wrong.** An operator needs to tell "I
  forgot to set the token" from "the caller sent the wrong one". Neither
  response tells an attacker anything they could not learn by trying.
- **`actor` is required.** It lands verbatim in the hash-chained audit log, so
  it should name a person or a named service account — not the integration.

---

## (4) Wazuh active response

`WazuhActiveResponseBackend` in `src/response/backend.py`, behind the same
`ResponseBackend` interface as the default `SimulatedBackend`.

The application selects this backend through `WAZUH_ACTIVE_RESPONSE_ENABLED=true`.
With the default `false`, it uses the simulated backend. When enabled, the
CLI builds the Wazuh client from `WAZUH_API_URL`, `WAZUH_API_USER`,
`WAZUH_API_PASSWORD`, `WAZUH_VERIFY_TLS`, and `WAZUH_ACTIVE_RESPONSE_TIMEOUT`.
An enabled but incomplete connection configuration fails closed during
startup; it never falls back to simulation. TLS verification defaults to on;
for a private CA, set `REQUESTS_CA_BUNDLE` to its PEM file instead of disabling
verification.

```python
from src.response.backend import WazuhActiveResponseBackend
from src.response.actions import ResponseExecutor
from src.wazuh.client import WazuhClient

backend = WazuhActiveResponseBackend(
    WazuhClient(base_url=..., username=..., password=...),
    enforcement_agent_id="001",   # the firewall or gateway agent
    identity_agent_id="002",      # the directory server agent
)
executor = ResponseExecutor(backend=backend)
```

### Agent routing

The manager addresses active response to an *agent*; a containment target is
whatever the alert named. So each verb needs to know who should act:

| Verb | Acts on | If unavailable |
|---|---|---|
| `isolate_host` | the agent registered under that hostname, resolved through the manager | **Refused** — an unknown hostname is not a reason to pick a different agent |
| `block_ip` | `enforcement_agent_id` | **Refused** — a firewall command must not land on an arbitrary workstation |
| `disable_account` | `identity_agent_id` | **Refused** |

Refusing rather than guessing is the point. Running a firewall-drop on whatever
agent happened to be available is precisely the class of mistake the approval
gate exists to prevent, and it should not be reachable by accident.

### Command mapping

Commands are names as configured in the manager's `ossec.conf`. The `!` prefix
tells the Wazuh API to run the command directly rather than matching a rule.

| Verb | Apply | Roll back | Ships with Wazuh? |
|---|---|---|---|
| `block_ip` | `!firewall-drop0` | `!firewall-drop-delete0` | yes |
| `isolate_host` | `!heimdall-isolate0` | `!heimdall-restore0` | **no — you must add it** |
| `disable_account` | `!disable-account0` | `!enable-account0` | yes |

Host isolation has no bundled Wazuh script. A deployment that wants it adds one
to `ossec.conf`; until then the verb is refused rather than mapped onto
something that looks close. Passing `commands={}` disables every verb — an
explicitly empty mapping means "nothing permitted", distinct from `None`, which
means "use the defaults".

### What a success means

`PUT /active-response` returns once the manager has **queued** the command. It
does not report what the agent did, or whether the agent was online. So:

- A `True` from `apply` means *the manager accepted the command and we recorded
  the containment* — never *the host is off the network*.
- Idempotency is answered from local containment state, because the API has no
  "is this host isolated?" query. The remote command is the side effect; the
  local record is the source of truth.
- State is written **after** the manager accepts, so a failed send leaves no
  containment on the books that was never sent.
- A failed rollback leaves the containment **in place**, because as far as
  anyone knows it is still in force. Dropping local state would claim a
  rollback that never reached the host.
- The manager's response is kept in the containment record so a reviewer can
  see exactly what came back.

### Testing

`tests/response/test_wazuh_backend.py` and
`tests/test_wazuh_active_response.py` run against a mocked manager. **This
backend has not been exercised against a live Wazuh manager**, and that is the
honest status: the request shapes follow the documented API, the agent routing
and refusal logic are tested, and the round trip to a real agent is not.

---

## Related

- `docs/architecture.md` — the data-flow diagram and where these edges sit
- `docs/approval_audit.md` — the approval gate and the hash-chained log (#117)
- `docs/response.md` — containment actions and risk tiers (#116)
- `docs/privacy.md` — the on-premises boundary these choices follow from
