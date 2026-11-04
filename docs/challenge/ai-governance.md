# AI governance

*Issue #124 (TG#9). How this system is kept accountable when an LLM is in the
decision path and the decision can take a host off the network.*

## The principle

**The system proposes; a human disposes — except where the blast radius is small
enough that the policy says otherwise, and every one of those exceptions is
recorded.**

Automated remediation in a security context needs a validation level this project
does not claim. So containment is proposed with its justification, low-impact
actions may run under a stated policy, and anything that can cause an outage
waits for a person.

## Human-in-the-loop policy

| Risk tier | Examples | Who decides |
|---|---|---|
| LOW | Block an external address; any rollback | Policy, when the verdict is confident and the guard is clean |
| HIGH | Isolate a host; disable an account; block an *internal* address | A named human, always |

Three rules sit on top of the tier:

- **Doubt always escalates.** A verdict below 60% confidence, or one the
  hallucination guard flagged, requires approval *even at LOW tier*. Failing safe
  means asking, not silently doing nothing about a possible intrusion.
- **Unanswered means no.** A pending request expires (15 minutes by default) and
  the action does not run. Silence is never consent.
- **Protected assets are never targets.** Domain controllers, the machine
  Heimdall itself runs on, loopback ranges and break-glass accounts are refused
  regardless of verdict or approval — because locking those out removes the
  ability to respond to the incident at all.

Risk tiers are assigned in `src/models/response_action.py`; the allow-list is in
`src/response/allowlist.py` and is printable for operator review.

## Audit trail

Every decision about a response action is recorded: what was recommended,
whether policy allowed it or a human did, **who** that human was, what they
said, and what happened when it ran.

- **Append-only, enforced in code.** There is no update or delete path. A change
  of mind is a new record, so the history keeps both.
- **Tamper-evident by chaining.** Each record's hash covers its own content plus
  the previous record's hash. Editing or removing any entry invalidates every
  hash after it, and `verify()` names the first record that does not match.
- **Reads reflect what was sealed.** Every read is rebuilt from the hashed
  content snapshot, so editing an indexed column cannot change what a reviewer
  sees.
- **Blocked attempts are recorded, not merely refused.** An execution with no
  approval behind it is the single most important thing for a reviewer to find.
- **Remote decisions name a person.** The inbound approval endpoint requires an
  `actor` and records it verbatim, because "approved by api" does not answer
  "who isolated that host".

This is tamper-*evident*, not tamper-*proof*. Anyone with database access can
still edit a row; the chain makes the edit detectable. That is the honest claim
and the one we make.

## Model and prompt versioning

- **Prompts are versioned artifacts**, not strings in source. Each carries a
  semver version, a changelog and a content hash; the hash of the prompt that
  produced a verdict is recorded with it (`src/reasoning/prompt_registry.py`).
- **Model roles are explicit and separate**: a primary triage model, a secondary
  validator, and a third narrow-purpose model for the hallucination guard. The
  validator can raise severity and can never clear an alert.
- **Explanations carry provenance.** Every SHAP/LIME attribution records the
  model family, model version, explainer, configuration and a hash of the exact
  model input, so an explanation can be tied to the inference it explains.
- **Evaluation artifacts record the commit they were produced at**, and whether
  the worktree was dirty. An artifact generated from uncommitted code is
  downgraded from authoritative to draft automatically.

## Privacy and on-premises design

Incident data does not leave the network.

- **LLM inference is local**, via Ollama. No prompt containing alert content is
  sent to a third-party API.
- **One intentional egress, and it is enumerated.** The only destinations outside
  the local network are three threat-intel providers, derived in
  `src/security/network_policy.py` from the source classes themselves, with a
  test that keeps the set exhaustive. Adding a provider without it appearing
  there fails that test.
- **A SOAR is treated as on-premises infrastructure**, not a third party. The
  webhook publisher refuses a destination outside the private-network boundary
  rather than widening the allow-list, and the raw SIEM document is excluded from
  the payload — forwarding it by default would be a privacy decision nobody made.
- **Enforced at the socket layer.** `NetworkGuard` blocks an unapproved
  destination before `connect()` runs, so no traffic reaches it even transiently.
- **PII in logs** is covered separately in `docs/privacy.md`, including what was
  found and fixed and what the redaction does *not* claim.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| LLM unavailable, timed out, or output unparseable | `insufficient_data`, flagged for review. Never `benign`. |
| Detection layer produced nothing | The LLM verdict stands, explicitly marked uncorroborated |
| Detectors and LLM disagree | The more severe verdict is kept and flagged |
| Feature coverage below the schema minimum | The detector **declines to classify** rather than answering from partial input |
| Threat intel times out | Verdict `unknown` with the errors recorded; never read as a clean indicator |
| Containment backend fails | No containment is recorded, so the next attempt does not believe one is in force |
| Rollback fails | The containment stays on the books, because as far as anyone knows it is still in force |
| Audit write fails | The decision is unchanged, flagged for review, and the audit failure is reported |

The common thread: **no failure path leads to a quiet success.** Every one of
these is tested in `tests/robustness/test_fail_safe_rule.py`.

## What this does not cover

- No role-based access control. Anyone who can run the CLI can approve an
  action; the log records who *claimed* to, not an authenticated identity. The
  inbound API has a single shared bearer token, not per-user credentials.
- No model card or dataset datasheet for the trained detectors beyond the
  evaluation artifacts.
- No formal review or sign-off process for changing a risk tier or the
  allow-list; both are code, reviewed as code.
- No retention or deletion policy for the audit log.

## Related

- `docs/approval_audit.md` — the gate and the log in detail (#117)
- `docs/response.md` — risk tiers and containment actions (#116)
- `docs/privacy.md` — data flow, network audit, PII
- `docs/challenge/adversarial-robustness.md` — the threats these controls answer
