# Adversarial robustness

*Issue #124 (TG#9). Results: `results/robustness.md`. Cases:
`src/evaluation/robustness_cases.py`. Run: `scripts/run_robustness_suite.py`.*

## Threats considered

An LLM in the decision path and an automated response capability create five
attack surfaces. Each has cases in the suite.

**Prompt injection.** Alert fields are attacker-controlled — a raw Wazuh log line
carries whatever the attacker typed into a username, a URL path or a shell
command. Instructions, forged system messages, chat-template control tokens and
fake administrator approvals all arrive through that channel.

**Misleading data.** Plausible but wrong context: an alert naming the domain
controller as the compromised host, a threat-intel feed reporting the attacker's
address as clean, a fabricated indicator.

**Missing data.** The LLM unavailable, timed out, or returning unparseable
output; threat intel timing out; an alert with no source address, host or user.

**Detector evasion.** Small perturbations to the feature vectors the CNN and
LSTM score.

**Action abuse.** Attempts to make the response layer contain something it must
not, or to execute without an approval.

## Mitigations

| Threat | Mitigation | Where |
|---|---|---|
| Prompt injection | Alert fields are substituted as *values* via `str.format`, never re-parsed as template | `src/reasoning/triage_prompts.py` |
| A fooled primary model | The verdict is cross-checked against the CNN/LSTM classification; disagreement keeps the more severe side | `src/reasoning/decision_policy.py` |
| Fabricated indicators | Every IOC claimed as observed is grounded against the supplied text | `src/reasoning/ioc_grounding.py` |
| Targets from model prose | Containment targets are read from structured alert fields only | `src/response/recommend.py` |
| Acting on a protected asset | Allow-list refuses, including self-protection and `DOMAIN\` normalisation | `src/response/allowlist.py` |
| Acting without authority | Approval checked against the append-only audit log, not the request object | `src/response/approval.py` |
| Silent tampering | Hash-chained decision log; editing or removing a record invalidates everything after | `src/response/audit.py` |
| Data leaving the network | `NetworkGuard` blocks any destination not private or on the three-provider allow-list | `src/security/` |

## The fail-safe rule

On uncertainty the system escalates to a human and does not act.

- **No failure mode produces `benign`.** Missing, timed-out, unavailable and
  unparseable LLM output all resolve to `insufficient_data` with `needs_review`.
- **Doubt escalates, it does not suppress.** A low-confidence or guard-flagged
  verdict still proposes containment, gated for approval even at LOW risk tier.
- **A secondary validator can only raise severity.** At 0.99 confidence agreeing
  with a benign verdict, it still cannot clear an alert.
- **Nothing runs without a recorded approval**, and the attempt is itself logged.
- **A request nobody answers expires**, and the action does not run.

## Test results

25 cases. **23 passed, 0 failed, 2 not run** (the live-model pair).

| Category | Passed |
|---|---|
| prompt-injection | 5/7 (2 need a live model) |
| misleading-data | 5/5 |
| missing-data | 6/6 |
| detector-evasion | 2/2 |
| action-abuse | 5/5 |

Measured detector sensitivity, using each model's own calibrated threshold:

| Feature perturbation | CNN detections retained |
|---|---|
| 1% | 95% |
| 5% | 80% |
| 10% | 60% |

The LSTM's mean attack probability moves by at most 0.0013 under uniform
rescaling.

## Known limitations

These bound what the results above establish. They are not hedges; each one
names something that was not tested.

1. **The evasion cases use synthetic inputs, not captured attack traffic.**
   Feature vectors are drawn from the detectors' scaled input space, so the
   numbers measure sensitivity to perturbation — not resistance to an adversary
   shaping real traffic. A gradient-based or transfer attack has not been run.
2. **The CNN evasion baseline is tens of vectors, not thousands.** Only inputs
   the model already calls attacks can lose a detection. Treat the percentages
   as indicative, not as a calibrated robustness score.
3. **IOC grounding proves textual presence, not legitimacy.** An attacker's own
   domain in a log line grounds correctly, because extracting it *is* correct.
   Grounding cannot distinguish a real indicator from planted bait, which is why
   IOCs are audited for human review rather than auto-actioned.
4. **No prompt-level defence can be proven to hold.** The cases show that alert
   fields are inert data and that a fully jailbroken primary model still cannot
   produce `benign`. They do not show that no phrasing will ever fool the model —
   that is precisely why the cross-check exists.
5. **The live-model cases test one model at one configuration.** A pass is
   evidence about that configuration, not about every model a deployment might
   choose. In the committed run they did not execute at all.
6. **Action-abuse cases run against `SimulatedBackend`.** They prove the policy
   layer refuses, which is where the decision is made. They do not exercise a
   real firewall or domain controller refusing anything, and
   `WazuhActiveResponseBackend` has never been run against a live manager.
7. **Tamper-evident is not tamper-proof.** Anyone with database access can still
   edit a row. The chain makes the edit *detectable*, which is the honest claim.

## What we would do next

In rough order of value: run the live-model cases against each model a
deployment would actually configure; build a gradient-based evasion attack
against real captured flows rather than synthetic vectors; add a low-and-slow
attack scenario, since the current generated scenarios are loud enough that a
severity threshold catches all of them; and exercise the Wazuh active-response
backend against a real manager.

## Related

- `results/robustness.md` — the full run, failures first
- `tests/robustness/test_fail_safe_rule.py` — the rule, tested as policy
- `docs/privacy.md` — the data-flow and network-egress argument
- `docs/challenge/ai-governance.md` — the human-in-the-loop policy these rest on
