# Approval Gate & Decision Audit Trail

> Implements issue #117 (TG#2). Builds on the response actions from issue #116 (TG#1).

Containment changes the world. This layer decides **who** gets to authorise that, and keeps a record a reviewer can trust afterwards.

## The gate

Nothing executes a containment action except through `ApprovalGate`. For each recommendation it does one of three things:

| Situation | Outcome |
|---|---|
| LOW tier, confident verdict, guard clean | **auto-approved and executed** |
| HIGH tier | **pending** — waits for a human |
| LOW tier but flagged (low confidence, guard concern) | **pending** |
| Rejected, or nobody answered in time | **not executed** |

### The guarantee

A HIGH-risk action cannot run without an approval recorded in the audit log.

`execute()` re-checks permission against the **log**, not against the request object it was handed. A caller holding a request it mutated in memory cannot talk its way past the gate — there is a test for exactly that. An attempt is recorded as a `BLOCKED` event rather than silently refused, because a bypass attempt is precisely what a reviewer needs to see.

### Expiry fails closed

A request nobody answers becomes `EXPIRED` and the action does **not** run. Silence from an unattended console is not consent to take a host off the network. Configure with `APPROVAL_TIMEOUT_SECONDS` (default 900).

## Where it sits in the graph

```
ingest → enrich → detect → explain → reason → forensics → respond → report
                                           └──────────────────┘
                                        (benign also routes via respond)
```

`respond` sits after forensics, so recommendations are made on full evidence, and before report, so the report can state what was contained.

Both branches pass through `respond`. It skips itself when no containment is warranted, so routing the benign path through it costs nothing — and it makes "every escalation passes the gate" a property of the graph's **shape** rather than of the routing function staying correct.

The node never blocks. HIGH-risk actions become pending approvals and the investigation finishes, because stalling the graph on a console that may be unattended would queue every later alert behind it.

## Commands

| Command | Does |
|---|---|
| `pending` | Actions waiting for approval, with evidence and a countdown |
| `approve <id> [reason]` | Approve and execute immediately |
| `reject <id> [reason]` | Refuse; nothing executes |
| `audit [alert_id]` | The decision trail |
| `audit verify` | Recompute the hash chain |

IDs accept an unambiguous prefix. Natural-language equivalents route through `src/cli/intents.py`: *"what is waiting for approval?"*, *"who approved isolating web-01?"*

A pending entry shows what an analyst needs to decide without going to look it up:

```
apr-e93e977496  [HIGH]  isolate_host web-01  (14m54s left)
    why     : web-01 shows post-compromise activity (TA0008)
    impact  : removes the host from the network; running services become unreachable
    verdict : escalate @ 90%
    ATT&CK  : T1021.002
    flagged : verdict was flagged for review by the hallucination guard
```

## The audit trail

Every decision lands in `audit.db`: what was recommended, whether policy or a human allowed it, who that human was, what they said, and what happened when it ran.

**Append-only** is enforced by there being no other way in — `AuditLog` has no update or delete method. A change of mind is a new record, so the history keeps both.

**Tamper-evident** comes from chaining: each record's hash covers its own content *plus* the previous record's hash. Editing or removing any entry invalidates every hash after it, and `verify()` names the first break.

```
audit chain BROKEN after 6 record(s): record 6 content does not match its hash
audit chain BROKEN after 3 record(s): sequence gap: expected 3, found 4 (record removed or inserted)
```

This is **not** tamper-proof. Anyone with database access can still edit a row; the chain makes the edit *detectable*. That is the honest claim, and the one the acceptance criteria ask for.

Sequence numbers and hashes are assigned by the log, never by the caller, so a writer cannot choose its own position in the chain.

### Export

`AuditLog.export(investigation_id=...)` produces a reviewable report of every decision for a case, including whether the chain verified at export time.

## Identity

Approvals are attributed to `HEIMDALL_ANALYST` if set, otherwise the OS user. This is attribution for a local console, **not authentication** — authenticating an external approver is the integration work in TG#6.

## Tests

`tests/response/test_approval.py` — 32 tests, one section per acceptance criterion: the bypass attempt and the mutated-request attempt, rejection and timeout paths, chain verification against both edits and deletions, export completeness, and doubt-requires-approval at LOW tier.
