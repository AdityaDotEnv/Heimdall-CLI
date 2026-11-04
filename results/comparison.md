# Baseline vs Heimdall — quantified comparison

Generated 2026-11-04T06:48:57.460367+00:00 · schema `heimdall.comparison.v1`

> **These are synthetic-data results, not production accuracy.** Every event was
> produced by the repository's own scenario generator against a simulated
> enterprise network. Nothing here was measured on real traffic, against a real
> adversary, or with a real analyst. The numbers compare two code paths on the
> same generated streams; they do not predict field performance.

> **Detection quality for the Heimdall arm is provisional.** The `stub`
> triage oracle is a documented stand-in for the LLM reasoning path, used so this
> harness runs without Ollama. Its precision and recall restate its configured
> error rates rather than measuring the product. Alert reduction, MTTD, MTTR and
> analyst effort *are* exercised end to end, because they depend on correlation,
> queueing and approval policy rather than on the verdict source.

## Summary

Mean ± standard deviation across 3 seeds (1, 2, 3).

| Stream | Arm | Cases presented | Alert-level F1 | Incident recall | MTTD | MTTR | Recovery | Analyst steps |
|---|---|---|---|---|---|---|---|---|
| apt-intrusion | baseline | 45.7 ± 6.0 | 0.958 ± 0.005 | 1.000 ± 0.000 | 240 s ± 0 | 305 s ± 0 | 11,055 s ± 1,447 | 62 ± 6 |
| apt-intrusion | heimdall | 7.3 ± 1.5 | 0.889 ± 0.018 | 1.000 ± 0.000 | 20 s ± 0 | 305 s ± 0 | 1,287 s ± 170 | 37 ± 9 |
| phishing-credential | baseline | 15.3 ± 2.5 | 1.000 ± 0.000 | 1.000 ± 0.000 | 240 s ± 0 | 305 s ± 0 | 4,916 s ± 1,247 | 27 ± 3 |
| phishing-credential | heimdall | 4.7 ± 1.5 | 0.665 ± 0.024 | 1.000 ± 0.000 | 444 s ± 243 | 431 s ± 219 | 2,545 s ± 863 | 22 ± 3 |
| ransomware | baseline | 9.0 ± 0.0 | 1.000 ± 0.000 | 1.000 ± 0.000 | 240 s ± 0 | 305 s ± 0 | 2,255 s ± 0 | 20 ± 1 |
| ransomware | heimdall | 6.7 ± 2.1 | 0.520 ± 0.091 | 1.000 ± 0.000 | 36 s ± 6 | 305 s ± 0 | 420 s ± 39 | 28 ± 4 |
| benign-only | baseline | 0.0 ± 0.0 | 0.000 ± 0.000 | n/a | n/a | n/a | n/a | 0 ± 0 |
| benign-only | heimdall | 7.7 ± 5.1 | 0.000 ± 0.000 | n/a | n/a | n/a | n/a | 17 ± 12 |

### Head to head

| Stream | Alert reduction | Analyst-step reduction | MTTD speedup | MTTR speedup |
|---|---|---|---|---|
| apt-intrusion | 0.838 ± 0.034 | 0.393 ± 0.142 | 12.00× ± 0.00 | 1.00× ± 0.00 |
| phishing-credential | 0.683 ± 0.131 | 0.186 ± 0.157 | 0.72× ± 0.51 | 0.82× ± 0.32 |
| ransomware | 0.259 ± 0.231 | -0.388 ± 0.303 | 6.79× ± 1.15 | 1.00× ± 0.00 |
| benign-only | n/a | n/a | n/a | n/a |

A reduction of 0.95 means Heimdall put 95% fewer items in front of the analyst for
the same input stream. A speedup of 2× means it got there in half the time.

## What these numbers also say

### Every containment Heimdall proposed required human approval, so the risk-tiered auto-approval path contributed nothing to MTTR.

*Severity: high*

**Why.** The simulated attacker addresses are in the TEST-NET-2/TEST-NET-3 documentation ranges (198.51.100.0/24, 203.0.113.0/24). Python's ipaddress module reports those as private, and ip_risk_tier treats private addresses as internal and therefore HIGH risk. Blocking an external scanner is consequently tiered as if it would cut off one of our own hosts.

**So.** The MTTR figures below understate Heimdall: both arms pay the analyst approval delay on every action, so MTTR parity here is an artefact of address classification and not a property of the response policy.

### The baseline detected every synthetic incident, so its disadvantage here is cost and latency rather than blindness.

*Severity: info*

**Why.** The generated scenarios are loud: they contain high-level Wazuh alerts and addresses on the threat-intel feed, which a severity threshold catches by construction.

**So.** Do not read these streams as evidence that Heimdall finds attacks a rule engine misses. They measure alert volume, latency and effort. A low-and-slow scenario would be needed to test detection coverage.

### The Heimdall arm opened 2-12 cases on the attack-free stream, against none for the baseline.

*Severity: info*

**Why.** Those are the stand-in triage oracle's configured false-alarm rate landing on background events, not a measured property of the reasoning path. The baseline scores zero here because no benign event in the generated noise crosses a severity threshold or matches a static rule.

**So.** Read this row as a check that the harness measures false alarms at all. It says nothing about Heimdall's real false-alarm rate; use --triage-replay with a recording of a live run for that.

## Assumptions

Every latency below the detection point depends on these. They are modelled.

| Assumption | Value |
|---|---|
| `analyst_response_seconds` | 300.0 |
| `baseline_triage_seconds_per_alert` | 240.0 |
| `heimdall_triage_seconds` | 20.0 |
| `execution_seconds` | 5.0 |
| `rollback_seconds` | 30.0 |
| `baseline_analysts` | 1 |

- All values are modelled, not observed. No human was timed.
- The baseline pays manual triage per alert because it does not correlate; tickets are worked first-in-first-out by the configured number of analysts.
- Both arms pay the same analyst_response_seconds for an approval, so any MTTR difference comes from how many approvals each arm needs, not from a cheaper human.
- Heimdall auto-approves LOW risk-tier containment only; HIGH tier waits for a human in both arms.

Harness normalisations:

- All stream timestamps re-based so the first event is 2026-01-05T09:00:00+00:00, preserving event spacing, so the baseline's off-hours rule does not depend on what time the harness ran.
- The baseline is given the simulated network's known-malicious addresses as a threat-intel feed, modelling a reputation subscription. This strengthens the control arm.
- 300 background benign events are mixed into each scenario stream, so a false-positive rate is measured against realistic traffic rather than against an all-attack stream.
- Approval turnaround is a fixed delay in both arms rather than a second queue. This favours the baseline, which needs far more approvals.
- Alert ids are reassigned deterministically from the stream name, seed and event position, because the generator mints them with an unseeded uuid4(). Without this, the same seed would produce different ids and a different set of modelled triage misses on every run.
- The baseline's triage queue starts empty, so the first malicious ticket is worked immediately and its MTTD is one triage interval. A real queue carries a backlog, which would raise baseline MTTD; the empty queue is the conservative choice and is kept deliberately.

## The baseline

A deliberately simple rule engine: severity thresholds, static rules, a
threat-intel feed, no correlation, and manual approval for every action.
Listed in full so the comparison can be reproduced or disputed.

**`severity-threshold`** — Escalate any alert whose Wazuh rule level is >= the configured threshold (default 10).

  The default posture of almost every Wazuh deployment. It catches loud attacks immediately and says nothing about quiet ones, and it fires once per alert, so a noisy multi-stage attack arrives as a pile of separate tickets.

**`failed-login-burst`** — Escalate when one source IP produces >= N failed-authentication alerts within a sliding window (default 5 in 300s).

  The canonical hand-written SOC rule. It is a count, not a correlation: it links failed logins to each other but not to whatever the attacker does after one succeeds.

**`known-bad-ip`** — Escalate when the source or destination IP appears in the configured threat-intel feed.

  Models a SOC subscribing to an IP reputation feed. Strong on known infrastructure and blind to anything not already on a list, which is the usual failure mode.

**`off-hours-login`** — Escalate successful authentication outside configured business hours (default 08:00-18:00 UTC, Monday to Friday).

  A cheap proxy for 'this looks unusual'. It is also the baseline's main source of false positives, because legitimate out-of-hours work looks identical to it.

Baseline configuration:

- `level_threshold`: 10
- `failed_login_threshold`: 5
- `failed_login_window_seconds`: 300
- `business_hours`: 08:00:00-18:00:00 UTC, Monday to Friday
- `isolation_level`: 12
- `threat_intel_feed`: simulated network's known-malicious externals

## Plots

Generated alongside this report. `results/*.png` is gitignored, so the images are
not tracked in version control -- rerun the harness to produce them locally.

![comparison_cases_presented](comparison_cases_presented.png)

![comparison_analyst_steps](comparison_analyst_steps.png)

![comparison_mttd](comparison_mttd.png)

![comparison_mttr](comparison_mttr.png)

## Provenance

- commit `4d3d76af87e5df3c2d1e105cdb6e2fa960a7ba85` on `feat/tg4-baseline-metrics`
- audit chains verified: 24
- seeds: 1, 2, 3

Every latency in this report was recomputed by reading timestamps back out of the
hash-chained decision log each arm wrote while it ran. The chain was verified after
each run; a tampered or truncated log would have failed that check rather than
quietly producing a nicer number.
