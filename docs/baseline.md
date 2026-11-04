# The rule-based baseline and the comparison harness

*Issue #119 (TG#4).*

The challenge asks for quantified results against a simple rule-based or manual
baseline: detection quality, false alarms, investigation time, response time and
analyst effort. This describes the baseline we compare against, the harness that
replays the same streams through both, and — importantly — what the resulting
numbers do and do not support.

## Why a baseline at all

"Heimdall detects the attack in twenty seconds" is not a result. Twenty seconds
compared to *what*, measured *how*, on *whose* data? Without a control, every
number is an assertion.

So the control is the thing a competent small SOC actually runs: Wazuh with its
default severity threshold, a few hand-written rules, an IP reputation feed, and
a policy that an analyst approves every containment action. It is deliberately
ordinary, and deliberately not weakened.

## The baseline

`src/baseline/rules.py`. Four rules, each a real pattern rather than a strawman:

| Rule | Fires when | What it approximates |
|---|---|---|
| `severity-threshold` | Wazuh rule level ≥ 10 | The default posture of most deployments. Catches loud attacks, says nothing about quiet ones. |
| `failed-login-burst` | ≥ 5 failed-auth alerts from one source IP within 300 s | The canonical hand-written SOC rule. A count, not a correlation. |
| `known-bad-ip` | Source or destination IP on the threat-intel feed | A reputation subscription. Strong on known infrastructure, blind to the rest. |
| `off-hours-login` | Successful auth outside 08:00–18:00 UTC, Mon–Fri | A cheap "this looks unusual" proxy, and the baseline's main false-positive source. |

Thresholds are configurable via `BaselineConfig`; the defaults above are what the
committed results use. The rule catalogue is data (`BASELINE_RULES`), not prose,
so the generated report prints it rather than restating it — a listing and the
code cannot drift apart.

Three properties are intentional, because they are what makes the comparison
mean anything:

- **No correlation.** Every alert is its own ticket. Twenty-five failed logins
  from one address are twenty-five queue items. This is where alert-reduction
  numbers come from, and it is a genuine cost of not correlating.
- **No ML, and no access to the labels.** The rules see exactly the normalised
  `Alert` fields Heimdall sees. Ground truth lives under a separate key that is
  stripped before either arm runs.
- **Every action needs a human.** The baseline has no risk tier it will act on
  alone, so analyst response time lands on the critical path of every
  containment.

The baseline imports nothing from `src/detection` or `src/reasoning`; a test
enforces that, because a control arm that quietly benefits from the system it
controls for is not a control.

## The harness

`src/evaluation/comparison.py` (replay, scoring) and `scripts/run_comparison.py`
(CLI, stream construction, reporting).

```bash
.venv/bin/python scripts/run_comparison.py
.venv/bin/python scripts/run_comparison.py --seeds 1 2 3 4 5 --noise 400
.venv/bin/python scripts/run_comparison.py --triage-replay recorded_triage.jsonl
```

Both arms replay the same labelled stream, built from the repository's own
scenario generator: `apt-intrusion`, `phishing-credential`, `ransomware`, plus an
attack-free control stream, each with background benign traffic mixed in.

**Every latency is written, then read back.** Each arm plays out its workflow
against a simulated clock and records what happened to the real hash-chained
decision log (`src/response/audit.py`, TG#2). Metrics are then recomputed by
reading that log. The chain is verified after every run, and a run whose chain
fails verification aborts rather than reporting. Nothing is hand-entered, so any
number in the report traces back to the two records that produced it.

Metrics produced, per arm and per stream:

- Precision, recall, F1 and false-positive rate, per alert and per incident
- Cases presented to the analyst, and alerts per case (alert reduction)
- MTTD — first malicious event to first incident-level detection
- MTTR — detection to containment executed
- Time to recovery — detection to rollback complete
- Analyst effort — manual steps and decisions, counted from the log
- Action mix — proposals, risk tiers, and the share of decisions reaching a human

Results are reported as mean ± standard deviation over seeds. A single seed
reports a deviation of 0.0 rather than omitting it, so a one-seed run is visibly
a one-seed run.

### CI-safe mode

The Heimdall arm needs a triage verdict per alert. The default is
`StubTriageOracle`: a documented stand-in applying a plain feature rule with
configured miss and false-alarm rates, so the harness runs in seconds without
Ollama.

**It does not measure detection quality.** Any precision or recall derived from
it restates its configured error rates. The harness knows this — the oracle
carries a `measures_detection_quality` flag, and when it is false the report
labels quality numbers `provisional` and says why. What CI mode *does* exercise
honestly is correlation, queueing, approval policy and effort, which is where the
alert-reduction, MTTD and analyst-effort figures come from.

For measured quality numbers, record a live run and replay it with
`--triage-replay` (JSONL of `{alert_id, verdict, confidence, needs_review}`). A
recording with a gap raises rather than defaulting to `monitor`, because quietly
treating an unrecorded alert as benign would understate alert volume.

## Assumptions

Everything downstream of the detection point depends on modelled human timing.
No human was timed. The defaults, all overridable:

| Assumption | Default | Note |
|---|---|---|
| `analyst_response_seconds` | 300 | Approval turnaround. Paid by **both** arms. |
| `baseline_triage_seconds_per_alert` | 240 | Manual triage of one ticket. Paid per alert, since the baseline does not correlate. |
| `heimdall_triage_seconds` | 20 | Automated triage latency, concurrent with the stream. |
| `baseline_analysts` | 1 | Servers working the baseline triage queue FIFO. |

Choices that favour the baseline, kept deliberately:

- Both arms pay the same approval delay, so any MTTR difference comes from how
  many approvals each needs — not from a cheaper human.
- Approval turnaround is a fixed delay rather than a second queue. The baseline
  needs far more approvals, so queueing them would widen the gap.
- The baseline's triage queue starts empty, so its first malicious ticket is
  worked immediately. A real queue carries a backlog, which would raise baseline
  MTTD.

Normalisations applied to the generated streams, for reproducibility:

- **Timestamps re-based** so the first event is a fixed Monday 09:00 UTC, event
  spacing preserved. The generator anchors on `datetime.now()`, which would make
  the off-hours rule depend on what time the harness ran.
- **Alert ids reassigned** deterministically from stream name, seed and event
  position. The generator mints them with an unseeded `uuid4()`, so the same seed
  would otherwise yield different ids and a different set of modelled misses.
- **The baseline is given the simulated network's known-malicious addresses** as
  its threat-intel feed. This strengthens the control arm.

## Reading the results

`results/comparison.json` (full, machine-readable, with provenance) and
`results/comparison.md` (summary tables, assumptions, rule listing, plots).

**These are synthetic-data results, not production accuracy.** Every event came
from the repository's scenario generator against a simulated network. Nothing was
measured on real traffic, a real adversary, or a real analyst.

The report also surfaces findings it derives from the numbers rather than
asserting — so a caveat disappears when the behaviour it describes changes. At
the time of writing these include:

- **Auto-approval never applied.** Every attacker address in the generated
  scenarios falls in the TEST-NET-2/TEST-NET-3 documentation ranges
  (`198.51.100.0/24`, `203.0.113.0/24`). Python's `ipaddress` reports those as
  private, and `ip_risk_tier` treats private addresses as internal and therefore
  HIGH risk. So blocking an external scanner is tiered as if it would cut off one
  of our own hosts, every action waits for a human, and the MTTR figures
  *understate* Heimdall. MTTR parity in the current results is an artefact of
  address classification, not a property of the response policy.
- **The baseline detects every synthetic incident.** The generated scenarios are
  loud — high-level Wazuh alerts and addresses on the feed — so a severity
  threshold catches them by construction. These streams measure alert volume,
  latency and effort, *not* detection coverage. A low-and-slow scenario would be
  needed for that, and does not exist yet.

Both are reasons to read the comparison narrowly. The defensible claims from the
current run are about alert reduction, detection latency and analyst effort. The
claim "Heimdall finds attacks a rule engine misses" is **not** supported by this
evidence.

## Related

- `docs/response.md` — the containment action module (TG#1)
- `docs/approval_audit.md` — the approval gate and decision log (TG#2)
- `docs/eval_methodology.md` — evaluation conventions across the repository
