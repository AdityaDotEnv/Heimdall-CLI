# Response Actions

> Implements issue #116 (TG#1). The approval gate that governs when these run is issue #117 (TG#2); the Wazuh active-response backend is issue #121 (TG#6).

Heimdall's response layer turns a triage verdict into containment. It is the first part of the system that changes the world rather than describing it, so the defaults are deliberately conservative: **every action runs against a simulated backend unless a deployment explicitly configures otherwise**, and a small set of assets can never be acted on at all.

## Actions

| Action | Rollback | Risk tier | Target |
|---|---|---|---|
| `block_ip` | `unblock_ip` | **LOW** external / **HIGH** internal | IP address |
| `isolate_host` | `restore_host` | **HIGH** | Agent name or ID |
| `disable_account` | `enable_account` | **HIGH** | Username |

Rollbacks are always **LOW** tier. The failure mode of an unnecessary rollback is a containment that has to be re-applied; the failure mode of an unnecessary containment is an outage.

### Why `block_ip` has two tiers

The tier belongs to the *action plus its target*, not the verb. Blocking an external scanner is routine. Blocking `10.0.0.5` can sever a production host from the network and cause exactly the outage the containment was meant to prevent, so an internal address is treated as a high-impact decision and routed to a human.

An address that does not parse is also **HIGH**: an unrecognised target is not evidence that the action is safe.

## Outcomes

`ActionResult.status` distinguishes four outcomes, and the distinctions matter for the audit trail:

| Status | Meaning |
|---|---|
| `succeeded` | State changed. This is the only status that produces a `rollback_ref`. |
| `noop` | Already in the requested state. The action ran; nothing changed. |
| `refused` | Policy declined — protected asset, or an invalid target. |
| `failed` | The backend could not carry it out. |

**`refused` is not `failed`.** Declining to isolate the domain controller is the system working correctly, not breaking. A reviewer reading the audit log needs to tell "we protected a critical asset" apart from "the firewall was unreachable", and a single error status makes that impossible after the fact.

**`noop` is not `succeeded`.** Actions are idempotent, but an audit reader needs to know whether *this* decision changed anything, so a no-op says so rather than claiming a containment it did not perform.

## Protected assets

The allow-list is enforced in the action layer — **below the LLM and below the approval gate**. A human approving a HIGH-tier action cannot override it: an approval says "this containment is warranted", not "ignore the safety rules". Changing the protected set is a configuration change, which leaves a trace; a runtime override would not.

The failure this prevents is specific and well known in SOC automation: an attacker who can get a protected asset named in an alert gets the SOC's own tooling to take it offline. That is reachable by anyone who can influence a log field.

Defaults:

| Kind | Protected by default |
|---|---|
| Hosts | `dc01`, `dc-01`, `domain-controller`, `localhost`, and the machine Heimdall runs on |
| Accounts | `root`, `administrator`, `admin`, `svc-backup` |
| Networks | `127.0.0.0/8`, `::1/128` |

Matching is defensive: case-insensitive, matched against both the bare label and any fully-qualified form (`dc01.corp.example` is caught by `dc01`), and account names are compared after stripping a `DOMAIN\` prefix or a `@domain` suffix.

Extend via settings or environment — entries **add to** the defaults rather than replacing them, so a deployment cannot accidentally unprotect loopback:

```bash
PROTECTED_HOSTS=jump-01,backup-01
PROTECTED_ACCOUNTS=svc-sql,break-glass
PROTECTED_NETWORKS=10.0.0.0/24
```

## Recommendation mapping

`recommend_actions(alert, decision)` proposes containment. It never executes it.

Three rules shape the mapping:

**Only `escalate` proposes containment.** `monitor` means "keep watching", and a system that contains things it is merely monitoring will be turned off by its operators within a week.

**Targets come from structured alert fields, never from model prose.** The LLM's output is not a source of IP addresses, so a prompt-injected "block 10.0.0.1" has no field to arrive in.

**Doubt escalates to a human; it does not suppress the action.** A low-confidence or guard-flagged verdict still proposes containment — it just marks it as requiring approval even at LOW tier. Failing safe means asking, not quietly doing nothing about a possible intrusion.

What each signal selects:

| Signal | Proposed action | Why |
|---|---|---|
| `source_ip` present | `block_ip` | Cut off the source |
| Tactic in TA0008, TA0010, TA0011, TA0040, or severity `critical` | `isolate_host` | The attacker already has a foothold; blocking an address does not contain them |
| Tactic in TA0001, TA0004, TA0006 | `disable_account` | A stolen credential is not contained by blocking one address |

Approval is required when the tier is HIGH, when confidence is below `LOW_CONFIDENCE_THRESHOLD` (0.6), or when the decision policy or hallucination guard flagged the verdict for review.

## Backends

`ResponseBackend` is the seam between deciding to contain something and touching a real system.

- **`SimulatedBackend`** (default) records containment in a local SQLAlchemy store and touches nothing else. A demo, a test and a CI run can exercise the whole path — including rollback — with no firewall, domain controller or Wazuh manager present, and with no possibility of acting on a real host by accident.
- **`WazuhActiveResponseBackend`** — issue #121.

Backends are expected to be idempotent: `apply` on an already-contained target returns `False` rather than raising, which the action layer turns into `noop`.

State lives at `sqlite:///response_state.db` by default, and works against Postgres by changing the DSN, like `ConflictStore` and `AlertStore`.

## Usage

```python
from src.response import ResponseExecutor, recommend_actions

executor = ResponseExecutor()                      # simulated backend, default allow-list

for rec in recommend_actions(alert, triage_decision):
    if rec.requires_approval:
        continue                                   # issue #117 handles these
    result = executor.block_ip(rec.target, investigation_id=inv_id)

# undo, driven from the result itself
executor.rollback(result)
```

`ResponseExecutor` is the only supported entry point: it enforces the allow-list and idempotency that individual backends do not.

## Tests

`tests/response/` — 65 tests covering risk tiers, allow-list evasion attempts (FQDN, case, domain-qualified account names), target validation, idempotency, backend failure handling, every rollback path, and the recommendation mapping against both a test double and the real `TriageDecision`.
