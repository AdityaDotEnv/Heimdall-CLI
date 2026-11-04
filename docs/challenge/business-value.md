# Business value

*Issue #124 (TG#9). Every number here traces to `results/comparison.json` or to
an assumption stated on this page. Nothing is estimated from experience or
quoted from a vendor.*

> **These are synthetic-data results.** Every event came from
> `scripts/enterprise_event_generator` against a simulated enterprise network.
> Nothing was measured on real traffic, against a real adversary, or with a real
> analyst. They compare two code paths on identical generated streams; they do
> not predict field performance.

## What was measured

Three seeds, mean reported. Baseline is a deliberately ordinary rule engine —
severity thresholds, four static rules, a threat-intel feed, no correlation,
manual approval for every action (`docs/baseline.md`).

| Stream | Cases presented to the analyst | Alert reduction | Analyst-step change | MTTD |
|---|---|---|---|---|
| APT intrusion | 45.7 → **7.3** | **−83.8%** | **−39.3%** | 240s → **20s** (12.0×) |
| Phishing credential | 15.3 → **4.7** | **−68.3%** | **−18.6%** | 240s → **444s** (0.72×, *slower*) |
| Ransomware | 9.0 → **6.7** | **−25.9%** | **+38.8%** (*worse*) | 240s → **36s** (6.8×) |
| Attack-free control | 0.0 → **7.7** (*worse*) | n/a | **+17.0 steps** (*worse*) | n/a |

**This is not a uniform win, and the note would be worthless if it pretended
otherwise.** Alert reduction holds on every stream that contains an attack. The
other three columns do not: detection is slower on the phishing stream, analyst
effort is higher on ransomware, and on a day with no attack in it the system
opens cases where the baseline opens none.

Two of those are artefacts of how the comparison had to be run, and one is real:

- The phishing MTTD and the ransomware effort figures come from the **CI-safe
  triage stand-in**, not the LLM reasoning path, and are labelled *provisional*
  in the source report. They are not measurements of the product.
- The attack-free false alarms are that stand-in's **configured** false-alarm
  rate landing on background events — an input to the harness, not a finding.
- The alert-reduction, correlation and effort-structure results **are** real:
  they depend on correlation and approval policy, not on where the verdict came
  from.

## Analyst time

Derived, not measured. The derivation and its assumption:

> **Assumption.** An analyst spends the same 240 seconds reviewing one
> correlated incident as triaging one raw alert. That is the baseline manual
> triage time the harness already uses, applied to both arms. It is conservative
> towards Heimdall: a correlated incident arrives with its timeline, ATT&CK
> mapping and explanation attached, so it should be faster to review than a bare
> alert — but we have not measured that, so we do not claim it.

Cases × 240s, per incident of each kind:

| Stream | Baseline | Heimdall | Difference |
|---|---|---|---|
| APT intrusion | 3.04 h | 0.49 h | **2.56 h saved** |
| Phishing credential | 1.02 h | 0.31 h | **0.71 h saved** |
| Ransomware | 0.60 h | 0.44 h | **0.16 h saved** |
| Attack-free control | 0.00 h | 0.51 h | **0.51 h added** |

A deployment's actual saving depends entirely on its mix of these. An
organisation seeing mostly attack-free days would, on these figures and with
this stand-in, **lose** analyst time. That is the number to fix before claiming
a saving, and it is tracked: it is the stand-in's false-alarm rate, and
replacing it with a measured one is the first thing a real evaluation needs.

## Response time

**MTTR is unchanged — 1.00× on every stream.** Not because the response layer
adds nothing, but because of a defect the harness itself surfaced: every
simulated attacker address sits in the TEST-NET documentation ranges
(`198.51.100.0/24`, `203.0.113.0/24`), which Python's `ipaddress` reports as
private, so `ip_risk_tier` treats them as internal and tiers every containment
HIGH. Both arms therefore pay the analyst approval delay on every action.

This **understates** Heimdall: the risk-tiered auto-approval path, which is the
mechanism that would shorten MTTR, never ran once. No MTTR claim should be made
from these results until that is fixed. The report derives this finding from the
numbers rather than asserting it, so it will disappear when the behaviour changes.

## Cost of local deployment against cloud AI APIs

**No dollar figure is given, deliberately.** Two inputs are missing and one is
unstable:

- Token volume per investigation **has not been measured.** We know the call
  *count* — one triage call per investigated alert, plus an optional validator
  call and an optional guard call — but not the tokens per call.
- Published per-token prices change, and a figure written here would be stale
  before it was read.

What can be stated:

| | Local (Ollama, as built) | Cloud API |
|---|---|---|
| Marginal cost per investigation | Electricity only | Per token, recurring |
| Measured latency per triage call | **~15 s** (`phi4-mini`, the demo machine) | Network-bound, typically faster |
| Fixed cost | One-off hardware able to run the model | None |
| Incident data leaves the network | **No** | Yes |
| Cost scales with alert volume | No | Yes, linearly |

The comparison a deployment should run:

```
cloud cost/month = alerts/month × calls/alert × tokens/call × price/token
local cost/month = amortised hardware + (power draw × hours × tariff)
```

`calls/alert` is 1 to 3 and is in the code. The other three terms are the
deployment's own, and the latency figure above is the only one we measured.

The structural point does not need a price: **local cost does not scale with
alert volume and cloud cost does.** A SOC whose alert volume grows tenfold pays
ten times as much for cloud inference and nothing more for local inference. That
is an argument about shape, not about today's rates.

## Compliance

These follow from the design rather than from a certification, and none of them
is a legal opinion.

- **Incident data does not leave the network.** LLM inference is local; the only
  enumerated egress is three threat-intel providers, enforced at the socket
  layer and kept exhaustive by a test. For a regulated environment this removes
  the processor-agreement and cross-border-transfer questions a cloud API
  raises, rather than answering them.
- **Every response decision is attributable and tamper-evident.** An append-only
  hash-chained log records what was proposed, who approved it, why, and what
  happened — including attempts that were blocked. This is what an auditor asks
  for six weeks later.
- **A human authorises anything with a blast radius.** Automated action is
  confined to a stated low-impact tier, and the exceptions are recorded.
- **Decisions are reproducible.** Prompts are versioned artifacts with content
  hashes, explanations carry the model version and a hash of their exact input,
  and evaluation artifacts record the commit they were produced at.

Not claimed: no certification, no audit has been performed, no retention policy
exists for the log, and the audit trail records who *claimed* to approve an
action rather than an authenticated identity (`docs/challenge/ai-governance.md`
lists the gaps).

## What would make this case stronger

1. Replace the CI-safe triage stand-in with a recorded live run, so the quality
   and MTTD figures become measurements instead of provisional.
2. Fix the internal-range classification so the auto-approval path runs, then
   re-measure MTTR — currently the headline response-time claim is unsupported.
3. Measure tokens per investigation, so the cost comparison has a number.
4. Time a real analyst reviewing a correlated incident against a raw alert, which
   is the single assumption the entire analyst-time table rests on.
5. Run the comparison against a stream mix that reflects a real SOC's
   attack-to-quiet-day ratio, since that ratio decides whether the saving is
   positive at all.

## Related

- `results/comparison.md` — the source of every measured number here
- `docs/baseline.md` — what the baseline is, and why the comparison is fair
- `docs/challenge/adversarial-robustness.md`
- `docs/challenge/ai-governance.md`
